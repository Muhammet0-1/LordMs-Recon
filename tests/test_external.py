import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lordms_recon.external import (
    ReviewedTemplate, ToolError, httpx_command, nuclei_command, parse_nuclei_candidates, resolve_binary,
    review_template, run_command, subfinder_command, verify_projectdiscovery,
)
from fakes import FIXTURES, FakeTools


class CommandTests(unittest.TestCase):
    @patch("lordms_recon.external.subprocess.run")
    def test_surfaces_nonzero_exit_and_stderr(self, run_mock):
        run_mock.return_value = subprocess.CompletedProcess(["tool"], 2, stdout="", stderr="bad flag")
        with self.assertRaisesRegex(ToolError, "bad flag"):
            run_command(["tool"])

    @patch("lordms_recon.external.subprocess.run")
    def test_stdin_is_closed_when_no_input(self, run_mock):
        run_mock.return_value = subprocess.CompletedProcess(["tool"], 0, stdout="", stderr="")
        run_command(["tool"])
        self.assertIs(run_mock.call_args.kwargs["stdin"], subprocess.DEVNULL)

    def test_missing_binary(self):
        with self.assertRaisesRegex(ToolError, "not found"):
            resolve_binary("definitely-not-a-real-tool-xyz", ("x",))


class SafeFlagTests(unittest.TestCase):
    def test_subfinder_is_passive(self):
        command = subfinder_command("subfinder", "Example.com")
        self.assertEqual(command[1:3], ["-d", "example.com"])
        self.assertNotIn("-active", command)
        self.assertNotIn("-recursive", command)

    def test_httpx_never_follows_redirects_and_sets_limits(self):
        command = httpx_command("httpx-pd", rate_limit=3, threads=2, timeout=7)
        for flag in ("-fr", "-follow-redirects", "-fhr", "-follow-host-redirects"):
            self.assertNotIn(flag, command)
        self.assertEqual(command[command.index("-rl") + 1], "3")
        self.assertEqual(command[command.index("-t") + 1], "2")
        self.assertEqual(command[command.index("-retries") + 1], "0")
        self.assertIn("-location", command)
        with self.assertRaises(ValueError):
            httpx_command("httpx-pd", rate_limit=0, threads=1, timeout=1)

    def test_nuclei_flags_are_conservative(self):
        template = ReviewedTemplate("/t/a.yaml", "0" * 64, "a")
        command = nuclei_command("nuclei", targets_file=Path("/x/t.txt"), templates=[template],
                                 rate_limit=2, output_file=Path("/x/o.jsonl"))
        pairs = {command[i]: command[i + 1] for i in range(len(command) - 1)}
        self.assertEqual((pairs["-c"], pairs["-bs"], pairs["-retries"], pairs["-rl"]), ("1", "1", "0", "2"))
        for flag in ("-ni", "-dr", "-duc", "-jsonl"):
            self.assertIn(flag, command)
        for flag in ("-headless", "-code", "-dast", "-fr", "-severity", "-as"):
            self.assertNotIn(flag, command)
        self.assertEqual(command.count("-t"), 1)


class TemplateReviewTests(unittest.TestCase):
    def test_accepts_plain_http_template(self):
        reviewed = review_template(FIXTURES / "template-ok.yaml")
        self.assertEqual(reviewed.template_id, "synthetic-header-check")
        self.assertEqual(len(reviewed.sha256), 64)

    def test_refuses_risky_templates_and_directories(self):
        for path in [FIXTURES / "template-headless.yaml", FIXTURES / "template-oast.yaml", FIXTURES, FIXTURES / "scope-lab.yaml.missing"]:
            with self.subTest(path=path.name), self.assertRaises(ToolError):
                review_template(path)


class IdentityTests(unittest.TestCase):
    def test_rejects_same_named_impostor(self):
        with FakeTools() as tools:
            impostor = tools.impostor("httpx")
            with self.assertRaisesRegex(ToolError, "does not identify"):
                verify_projectdiscovery(str(impostor))
            verify_projectdiscovery(str(tools.bin / "httpx-pd"))


class NucleiParsingTests(unittest.TestCase):
    def test_matches_are_candidates_and_out_of_scope_is_dropped(self):
        lines = "\n".join([
            '{"template-id":"a","info":{"name":"A","severity":"critical"},"matched-at":"https://api.example.com/x"}',
            '{"template-id":"b","info":{"name":"B"},"matched-at":"https://elsewhere.net/"}',
            "garbage",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "n.jsonl"
            path.write_text(lines, encoding="utf-8")
            candidates, warnings = parse_nuclei_candidates(path, {"api.example.com"})
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["status"], "CANDIDATE")
        self.assertEqual(candidates[0]["template_severity_label"], "critical")
        self.assertEqual(len(warnings), 2)


if __name__ == "__main__":
    unittest.main()
