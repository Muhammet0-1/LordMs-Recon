import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from lordms_recon.dashboard import make_server
from lordms_recon.diff import compare, has_changes, load_report, render_markdown
from lordms_recon.models import Target
from lordms_recon.reporting import build_report, write_reports
from lordms_recon.runs import create_run, finalize_run, verify_sums
from lordms_recon.scope import decide_activity
from lordms_recon.scoring import score_target


def make_report(targets, hosts=None, label="lab"):
    hosts = hosts or [{"host": t.host or "x", "status": "IN_SCOPE", "matched": "domain:x", "reason": "r"} for t in targets]
    return build_report(label, hosts, targets, decide_activity(None, active=False, rate_limit=None).to_dict())


class ReportTests(unittest.TestCase):
    def test_html_escapes_untrusted_values_and_sets_csp(self):
        hostile = score_target(Target(url='https://x.example.com/"><script>alert(1)</script>',
                                      title="<img src=x onerror=alert(1)>", technologies=["<svg/onload=1>"]))
        with tempfile.TemporaryDirectory() as tmp:
            run = create_run(Path(tmp), "lab")
            paths = write_reports(run, make_report([hostile]))
            document = (run.folder / paths["html"]).read_text(encoding="utf-8")
        self.assertNotIn("<script>alert", document)
        self.assertNotIn("<img src=x", document)
        self.assertNotIn("<svg/onload", document)
        self.assertIn("Content-Security-Policy", document)
        self.assertIn("default-src 'none'", document)

    def test_review_queue_groups_by_research_value(self):
        high = score_target(Target(url="https://admin.example.com", status_code=403, title="Swagger"))
        low = score_target(Target(url="https://www.example.com", status_code=200))
        hosts = [{"host": "admin.example.com", "status": "IN_SCOPE", "matched": "m", "reason": "r"},
                 {"host": "cdn.vendor.net", "status": "THIRD_PARTY_OR_UNKNOWN", "matched": None, "reason": "no match"}]
        with tempfile.TemporaryDirectory() as tmp:
            run = create_run(Path(tmp), "lab")
            paths = write_reports(run, make_report([high, low], hosts))
            queue = (run.folder / paths["review_queue"]).read_text(encoding="utf-8")
        self.assertLess(queue.index("## HIGH"), queue.index("admin.example.com"))
        self.assertIn("## Not probed (scope)", queue)
        self.assertIn("cdn.vendor.net", queue)
        self.assertNotIn("CRITICAL", queue)


class RunFolderTests(unittest.TestCase):
    def test_sums_detect_tampering_and_paths_cannot_escape(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = create_run(Path(tmp), "Lab Program!")
            self.assertEqual(run.folder.parent.name, "recon_lab-program")
            run.write_text("a.txt", "one")
            with self.assertRaises(ValueError):
                run.write_text("../outside.txt", "x")
            finalize_run(run, outcome="completed")
            self.assertEqual(verify_sums(run.folder), [])
            (run.folder / "a.txt").write_text("two", encoding="utf-8")
            self.assertEqual(verify_sums(run.folder), ["changed: a.txt"])
            manifest = json.loads((run.folder / "run.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["outcome"], "completed")

    def test_same_second_runs_get_distinct_folders(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = create_run(Path(tmp), "lab")
            second = create_run(Path(tmp), "lab", now=first.started)
            self.assertNotEqual(first.folder, second.folder)


class DiffTests(unittest.TestCase):
    def test_detects_added_removed_and_changed(self):
        a = score_target(Target(url="https://a.example.com", status_code=200, title="A", content_length=100))
        b = score_target(Target(url="https://b.example.com", status_code=200))
        a2 = score_target(Target(url="https://a.example.com", status_code=403, title="A", content_length=105))
        c = score_target(Target(url="https://c.example.com", status_code=200))
        old, new = make_report([a, b]), make_report([a2, c])
        result = compare(old, new)
        self.assertEqual(result["added_targets"], ["https://c.example.com"])
        self.assertEqual(result["removed_targets"], ["https://b.example.com"])
        self.assertEqual(list(result["changed_targets"][0]["changes"]), ["status_code"])  # 100→105 is noise
        self.assertTrue(has_changes(result))
        self.assertIn("status_code: `200` → `403`", render_markdown(result))
        self.assertFalse(has_changes(compare(old, old)))

    def test_detects_disappeared_hosts(self):
        host = {"host": "api.example.com", "status": "IN_SCOPE", "matched": "domain:x", "reason": "r"}
        old = make_report([], hosts=[host])
        new = build_report("lab", [], [], decide_activity(None, active=False, rate_limit=None).to_dict())
        result = compare(old, new)
        self.assertEqual(result["removed_hosts"], ["api.example.com"])
        self.assertTrue(has_changes(result))
        self.assertIn("Disappeared hosts (1)", render_markdown(result))

    def test_rejects_foreign_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            path.write_text('{"domain": "x", "targets": []}', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_report(tmp)


class DashboardTests(unittest.TestCase):
    def test_serves_only_report_files_on_loopback(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = create_run(Path(tmp), "lab")
            write_reports(run, make_report([]))
            run.write_text("active/httpx.jsonl", "raw")
            server = make_server(run.folder, 0)
            self.assertEqual(server.server_address[0], "127.0.0.1")
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{server.server_address[1]}"
            try:
                with urllib.request.urlopen(base + "/") as response:
                    self.assertIn(b"LordMs Recon", response.read())
                    self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
                for path in ("/active/httpx.jsonl", "/active/", "/../", "/hosts.json"):
                    with self.subTest(path=path), self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(base + path)
                    self.assertEqual(ctx.exception.code, 404)
                    ctx.exception.close()
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
