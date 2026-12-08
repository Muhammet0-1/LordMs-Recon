"""End-to-end CLI tests against fake tools. No network traffic is possible here."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from lordms_recon.cli import EXIT_BLOCKED, EXIT_CHANGES, EXIT_ERROR, EXIT_OK, entrypoint
from fakes import FIXTURES, FakeTools, httpx_line

AUTH = str(FIXTURES / "scope-authorized.yaml")
LAB = str(FIXTURES / "scope-lab.yaml")
SUBFINDER = "\n".join([
    "api.example.com", "admin.example.com", "deep.dev.example.com", "dev.example.com",
    "evil.example.net", "https://not-a-host", "vpn.corp.example.com",
]) + "\n"


def cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = entrypoint(list(argv))
    return code, out.getvalue(), err.getvalue()


def run_folder(root: Path) -> Path:
    folders = sorted(p for p in root.glob("recon_*/*") if p.is_dir())
    assert len(folders) >= 1, list(root.rglob("*"))
    return folders[-1]


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_legacy_invocation_explains_migration(self):
        code, _, err = cli("-d", "example.com")
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("subcommands", err)

    def test_scope_command_sends_nothing(self):
        with FakeTools() as tools:
            code, out, _ = cli("scope", "--scope", AUTH, "--active", "--rate-limit", "3",
                               "api.example.com", "admin.example.com", "cdn.vendor.net")
            self.assertEqual(tools.calls(), [])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("State: ACTIVE-AUTHORIZED", out)
        self.assertRegex(out, r"OUT_OF_SCOPE\s+admin\.example\.com")
        self.assertRegex(out, r"THIRD_PARTY_OR_UNKNOWN\s+cdn\.vendor\.net")

    def test_passive_run_never_probes(self):
        with FakeTools() as tools:
            tools.output("subfinder", SUBFINDER)
            code, out, _ = cli("run", "--scope", AUTH, "--output-root", str(self.root))
            self.assertEqual(code, EXIT_OK, out)
            self.assertEqual([c["tool"] for c in tools.calls()], ["subfinder"])
            self.assertEqual(tools.calls("subfinder")[0]["argv"][:2], ["-d", "example.com"])
        folder = run_folder(self.root)
        hosts = {h["host"]: h["status"] for h in json.loads((folder / "hosts.json").read_text())}
        self.assertEqual(hosts["api.example.com"], "IN_SCOPE")
        self.assertEqual(hosts["admin.example.com"], "OUT_OF_SCOPE")
        self.assertEqual(hosts["vpn.corp.example.com"], "OUT_OF_SCOPE")
        self.assertEqual(hosts["deep.dev.example.com"], "THIRD_PARTY_OR_UNKNOWN")
        self.assertNotIn("evil.example.net", hosts)  # subfinder noise outside the root is dropped
        manifest = json.loads((folder / "run.json").read_text())
        self.assertEqual(manifest["activity"]["state"], "PASSIVE")
        self.assertEqual(manifest["outcome"], "completed")
        self.assertEqual(cli("verify", str(folder))[0], EXIT_OK)

    def test_active_without_rate_limit_is_blocked_before_any_traffic(self):
        with FakeTools() as tools:
            tools.output("subfinder", SUBFINDER)
            code, out, err = cli("run", "--scope", AUTH, "--active", "--output-root", str(self.root))
            self.assertEqual(code, EXIT_BLOCKED)
            self.assertEqual(tools.calls(), [])
        self.assertIn("Decision: STOP", out)
        self.assertIn("No traffic was sent", err)
        manifest = json.loads((run_folder(self.root) / "run.json").read_text())
        self.assertEqual(manifest["outcome"], "blocked")

    def test_active_without_scope_is_blocked(self):
        with FakeTools() as tools:
            code, _, _ = cli("run", "-d", "example.com", "--active", "--rate-limit", "2",
                             "--output-root", str(self.root))
            self.assertEqual(code, EXIT_BLOCKED)
            self.assertEqual(tools.calls(), [])

    def test_active_run_probes_only_in_scope_hosts(self):
        httpx = "\n".join([
            httpx_line("https://api.example.com", status_code=403, title="Swagger UI"),
            httpx_line("https://dev.example.com", status_code=500, location="https://sso.vendor.net/"),
            httpx_line("https://admin.example.com", status_code=200),  # injected out-of-scope line
            "not json",
        ])
        with FakeTools() as tools:
            tools.output("subfinder", SUBFINDER)
            tools.output("httpx", httpx)
            code, out, err = cli("run", "--scope", AUTH, "--active", "--rate-limit", "3", "--threads", "9",
                                 "--output-root", str(self.root))
            self.assertEqual(code, EXIT_OK, err)
            probe = tools.calls("httpx")
            self.assertEqual(len(probe), 1)
            sent = set(probe[0]["stdin"].split())
            argv = probe[0]["argv"]
        self.assertEqual(sent, {"api.example.com", "dev.example.com"})
        self.assertNotIn("-fr", argv)
        self.assertEqual(argv[argv.index("-rl") + 1], "3")
        folder = run_folder(self.root)
        report = json.loads((folder / "report.json").read_text())
        self.assertEqual([t["host"] for t in report["targets"]], ["api.example.com", "dev.example.com"])
        self.assertEqual(report["targets"][0]["research_value"], "HIGH")
        self.assertIn("outside the probed scope", err)
        self.assertIn("Skipped httpx line 4", err)
        self.assertTrue((folder / "active" / "httpx.jsonl").is_file())
        manifest = json.loads((folder / "run.json").read_text())
        self.assertEqual(manifest["tool_versions"]["httpx"], "v9.9.9-fake")
        self.assertEqual(len(manifest["scope"]["sha256"]), 64)
        self.assertEqual(cli("verify", str(folder))[0], EXIT_OK)

    def test_url_only_host_is_never_probed(self):
        with FakeTools() as tools:
            code, out, err = cli("run", "--scope", AUTH, "--no-discovery", "--host", "portal.example.org:8080",
                                 "--active", "--rate-limit", "3", "--output-root", str(self.root))
            self.assertEqual(code, EXIT_OK, err)
            self.assertEqual(tools.calls("httpx"), [])
        report = json.loads((run_folder(self.root) / "report.json").read_text())
        self.assertEqual([h["status"] for h in report["hosts"]], ["URL_SCOPE_ONLY"])

    def test_lab_run_with_explicit_hosts_and_thread_cap(self):
        with FakeTools() as tools:
            tools.output("httpx", httpx_line("http://127.0.0.1:8080", status_code=200))
            code, out, err = cli("run", "--scope", LAB, "--no-discovery", "--host", "127.0.0.1:8080",
                                 "--host", "10.9.9.9", "--active", "--rate-limit", "2", "--threads", "8",
                                 "--output-root", str(self.root))
            self.assertEqual(code, EXIT_OK, err)
            self.assertEqual([c["tool"] for c in tools.calls()], ["httpx"])
            call = tools.calls("httpx")[0]
        self.assertIn("State: LAB", out)
        self.assertEqual(call["stdin"].split(), ["127.0.0.1:8080"])
        self.assertEqual(call["argv"][call["argv"].index("-t") + 1], "2")  # capped by max_concurrency

    def test_tool_failure_is_reported_and_recorded(self):
        with FakeTools() as tools:
            tools.output("subfinder", "boom", exit_code=1)
            code, _, err = cli("run", "--scope", AUTH, "--output-root", str(self.root))
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("exited with status 1", err)
        manifest = json.loads((run_folder(self.root) / "run.json").read_text())
        self.assertEqual(manifest["outcome"], "failed")

    def test_triage_uses_reviewed_templates_on_in_scope_targets_only(self):
        httpx = "\n".join([
            httpx_line("https://api.example.com", status_code=403, title="Swagger UI"),
            httpx_line("https://www.example.com", status_code=200),
        ])
        nuclei = '{"template-id":"synthetic-header-check","info":{"name":"S","severity":"info"},"matched-at":"https://api.example.com/"}\n'
        with FakeTools() as tools:
            tools.output("subfinder", "api.example.com\nwww.example.com\n")
            tools.output("httpx", httpx)
            tools.output("nuclei", nuclei)
            self.assertEqual(cli("run", "--scope", AUTH, "--active", "--rate-limit", "3",
                                 "--output-root", str(self.root))[0], EXIT_OK)
            source = run_folder(self.root)

            refused = cli("triage", str(source), "--scope", AUTH, "--rate-limit", "1",
                          "-t", str(FIXTURES / "template-oast.yaml"))
            self.assertEqual(refused[0], EXIT_ERROR)
            self.assertEqual(tools.calls("nuclei"), [])

            code, out, err = cli("triage", str(source), "--scope", AUTH, "--rate-limit", "1",
                                 "-t", str(FIXTURES / "template-ok.yaml"))
            self.assertEqual(code, EXIT_OK, err)
            call = tools.calls("nuclei")[0]
        targets_file = Path(call["argv"][call["argv"].index("-l") + 1])
        self.assertTrue(targets_file.name.endswith("nuclei-targets.txt"))
        triage = sorted(self.root.glob("recon_*/*-triage"))[0]
        self.assertEqual((triage / "nuclei-targets.txt").read_text().split(), ["https://api.example.com"])
        candidates = json.loads((triage / "candidates.json").read_text())
        self.assertEqual(candidates[0]["status"], "CANDIDATE")
        self.assertIn("not validated", out)
        self.assertEqual(cli("verify", str(source))[0], EXIT_OK)  # source run untouched

    def test_diff_between_runs(self):
        with FakeTools() as tools:
            tools.output("subfinder", "api.example.com\n")
            tools.output("httpx", httpx_line("https://api.example.com", status_code=200))
            cli("run", "--scope", AUTH, "--active", "--rate-limit", "3", "--output-root", str(self.root))
            first = run_folder(self.root)
            tools.output("httpx", httpx_line("https://api.example.com", status_code=401))
            cli("run", "--scope", AUTH, "--active", "--rate-limit", "3", "--output-root", str(self.root))
            second = run_folder(self.root)
        self.assertNotEqual(first, second)
        code, out, _ = cli("diff", str(first), str(second), "--exit-code")
        self.assertEqual(code, EXIT_CHANGES)
        self.assertIn("status_code: `200` → `401`", out)
        self.assertEqual(cli("diff", str(first), str(first), "--exit-code")[0], EXIT_OK)

    def test_verify_detects_tampering(self):
        with FakeTools() as tools:
            tools.output("subfinder", "api.example.com\n")
            cli("run", "--scope", AUTH, "--output-root", str(self.root))
        folder = run_folder(self.root)
        (folder / "hosts.json").write_text("[]", encoding="utf-8")
        code, out, _ = cli("verify", str(folder))
        self.assertEqual(code, EXIT_CHANGES)
        self.assertIn("changed: hosts.json", out)


if __name__ == "__main__":
    unittest.main()
