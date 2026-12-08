import unittest

from lordms_recon.models import DERIVED, OBSERVED, Target
from lordms_recon.scoring import apply_content_length_anomalies, score_target


class TargetModelTests(unittest.TestCase):
    def test_normalizes_httpx_record(self):
        target = Target.from_httpx({
            "url": "https://API.example.com", "status_code": "403", "content_length": "42", "tech": "nginx",
            "a": ["192.0.2.1"], "cname": ["x.cloudfront.net"], "cdn": True, "cdn_name": "cloudfront",
            "location": "https://login.example.net/",
        })
        self.assertEqual((target.host, target.status_code, target.content_length), ("api.example.com", 403, 42))
        self.assertEqual(target.technologies, ["nginx"])
        self.assertEqual((target.ips, target.cnames, target.cdn), (["192.0.2.1"], ["x.cloudfront.net"], "cloudfront"))

    def test_rejects_bad_records(self):
        for record in [{"status_code": 200}, {"url": "javascript:alert(1)"}, {"url": "ftp://x.example.com"}]:
            with self.subTest(record=record), self.assertRaises(ValueError):
                Target.from_httpx(record)

    def test_round_trip(self):
        target = score_target(Target(url="https://dev.example.com", status_code=500))
        again = Target.from_dict(target.to_dict())
        self.assertEqual(again.to_dict(), target.to_dict())


class ScoringTests(unittest.TestCase):
    def test_signals_are_explained_and_labelled(self):
        target = score_target(Target(url="https://admin.example.com", status_code=403, title="Swagger UI"))
        self.assertEqual(target.score, 70)
        self.assertEqual(target.research_value, "HIGH")
        names = [s.name for s in target.signals]
        self.assertEqual(names, ["hostname-keyword", "restricted-response", "api-documentation-title", "admin-host-forbidden"])
        self.assertTrue(all(s.evidence in {OBSERVED, DERIVED} for s in target.signals))

    def test_keywords_match_whole_labels_only(self):
        target = score_target(Target(url="https://badminton.example.com", status_code=403))
        self.assertEqual([s.name for s in target.signals], ["restricted-response"])

    def test_no_severity_vocabulary(self):
        target = score_target(Target(url="https://x.example.com", status_code=200))
        self.assertNotIn(target.research_value, {"CRITICAL"})
        self.assertEqual(target.signals, [])

    def test_off_host_redirect_and_third_party_edge(self):
        target = Target(url="https://www.example.com", cdn="cloudflare", location="https://sso.vendor.net/login")
        score_target(target, in_scope_hosts={"www.example.com"})
        details = " | ".join(s.detail for s in target.signals)
        self.assertIn("does not inherit scope", details)
        self.assertIn("not in scope; not followed", details)

    def test_statistical_outlier(self):
        targets = [score_target(Target(url=f"https://h{i}.example.com", content_length=v))
                   for i, v in enumerate([10, 10, 10, 10, 10, 1000])]
        apply_content_length_anomalies(targets)
        self.assertEqual(targets[-1].score, 20)
        self.assertEqual(targets[-1].research_value, "MEDIUM")
        flat = [score_target(Target(url=f"https://f{i}.example.com", content_length=5)) for i in range(6)]
        apply_content_length_anomalies(flat)
        self.assertTrue(all(t.score == 0 for t in flat))


if __name__ == "__main__":
    unittest.main()
