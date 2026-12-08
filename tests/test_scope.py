import tempfile
import textwrap
import unittest
from pathlib import Path

from lordms_recon.scope import (
    ACTIVE_AUTHORIZED, BLOCKED, IN_SCOPE, LAB, OUT_OF_SCOPE, PASSIVE, PASSIVE_ONLY, PROCEED, STOP, UNKNOWN,
    URL_ONLY, ScopeError, classify_host, decide_activity, load_scope,
)

FIXTURES = Path(__file__).parent / "fixtures"


def scope_from(text: str):
    tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8")
    tmp.write(textwrap.dedent(text))
    tmp.close()
    try:
        return load_scope(tmp.name)
    finally:
        Path(tmp.name).unlink()


BASE = """
program: {name: T, platform: HackerOne}
authorization: {status: AUTHORIZED}
scope:
  in_scope: [{type: wildcard, value: "*.example.com"}]
testing: {automation: "%s"}
workflow: {status: %s}
%s
"""


class LoadScopeTests(unittest.TestCase):
    def test_reads_canonical_fields_and_hash(self):
        scope = load_scope(FIXTURES / "scope-authorized.yaml")
        self.assertEqual(scope.program_name, "Example Program")
        self.assertEqual(scope.workflow_status, "READY_FOR_SCOPE_GUARD")
        self.assertEqual(len(scope.sha256), 64)
        self.assertEqual(scope.wildcard_roots(), ["example.com"])  # exclusions are never discovery roots

    def test_rejects_malformed_files(self):
        bad = ["- just a list", "scope: {in_scope: notalist}", "scope: {in_scope: [{type: domain}]}", "program: [1]"]
        for text in bad:
            with self.subTest(text=text), self.assertRaises(ScopeError):
                scope_from(text)

    def test_missing_file_is_a_scope_error(self):
        with self.assertRaises(ScopeError):
            load_scope("/nonexistent/scope.yaml")

    def test_unparseable_patterns_become_warnings(self):
        scope = scope_from("""
        scope:
          in_scope: [{type: wildcard, value: "example.*"}, {type: domain, value: "not a host"}]
        """)
        self.assertEqual(len(scope.warnings), 2)
        self.assertEqual(classify_host(scope, "www.example.com").status, UNKNOWN)


class ClassifyHostTests(unittest.TestCase):
    def setUp(self):
        self.scope = load_scope(FIXTURES / "scope-authorized.yaml")

    def test_matches(self):
        cases = {
            "example.com": IN_SCOPE,
            "api.example.com": IN_SCOPE,
            "portal.example.org": URL_ONLY,
            "admin.example.com": OUT_OF_SCOPE,
            "vpn.corp.example.com": OUT_OF_SCOPE,
            "a.b.example.com": UNKNOWN,
            "example.com.evil.net": UNKNOWN,
            "notexample.com": UNKNOWN,
            "cdn.provider.net": UNKNOWN,
        }
        for host, status in cases.items():
            with self.subTest(host=host):
                self.assertEqual(classify_host(self.scope, host).status, status)

    def test_multi_level_wildcard_needs_explicit_opt_in(self):
        restrictive = classify_host(self.scope, "a.b.example.com")
        self.assertIn("deeper than one label", restrictive.reason)
        self.assertEqual(classify_host(self.scope, "a.b.example.com", wildcard_any_depth=True).status, IN_SCOPE)

    def test_exclusion_wins_at_any_depth(self):
        self.assertEqual(
            classify_host(self.scope, "x.y.corp.example.com", wildcard_any_depth=True).status, OUT_OF_SCOPE
        )

    def test_ip_and_cidr(self):
        scope = scope_from("""
        scope:
          in_scope: [{type: cidr, value: "10.0.0.0/24"}, {type: ip, value: "127.0.0.1"}]
          out_of_scope: [{type: ip, value: "10.0.0.5"}]
        """)
        self.assertEqual(classify_host(scope, "10.0.0.9").status, IN_SCOPE)
        self.assertEqual(classify_host(scope, "10.0.0.5").status, OUT_OF_SCOPE)
        self.assertEqual(classify_host(scope, "127.0.0.1").status, IN_SCOPE)
        self.assertEqual(classify_host(scope, "10.0.1.1").status, UNKNOWN)

    def test_url_entry_never_authorizes_the_whole_host(self):
        decision = classify_host(self.scope, "portal.example.org")
        self.assertEqual(decision.matched, "url:https://portal.example.org/app")
        self.assertIn("cannot enforce", decision.reason)
        both = scope_from("""
        scope:
          in_scope: [{type: url, value: "https://a.example.com/x"}, {type: domain, value: "a.example.com"}]
        """)
        self.assertEqual(classify_host(both, "a.example.com").status, IN_SCOPE)

    def test_no_scope_means_unknown(self):
        self.assertEqual(classify_host(None, "example.com").status, UNKNOWN)


class DecideActivityTests(unittest.TestCase):
    def test_passive_always_proceeds(self):
        decision = decide_activity(None, active=False, rate_limit=None)
        self.assertEqual((decision.state, decision.decision), (PASSIVE, PROCEED))
        self.assertFalse(decision.allows_active)

    def test_active_without_scope_is_blocked(self):
        decision = decide_activity(None, active=True, rate_limit=5)
        self.assertEqual((decision.state, decision.decision), (BLOCKED, STOP))

    def test_authorized_program(self):
        decision = decide_activity(load_scope(FIXTURES / "scope-authorized.yaml"), active=True, rate_limit=5)
        self.assertEqual((decision.state, decision.decision), (ACTIVE_AUTHORIZED, PROCEED))
        self.assertTrue(decision.allows_active)

    def test_lab_program_caps_threads(self):
        decision = decide_activity(load_scope(FIXTURES / "scope-lab.yaml"), active=True, rate_limit=5)
        self.assertEqual((decision.state, decision.max_threads), (LAB, 2))

    def test_blocking_conditions(self):
        cases = {
            "rate limit missing": (BASE % ("allowed", "READY_FOR_SCOPE_GUARD", ""), None),
            "needs review": (BASE % ("allowed", "NEEDS_REVIEW", ""), 5),
            "unknown status": (BASE % ("allowed", "DRAFT", ""), 5),
            "automation empty": (BASE % ("", "READY_FOR_SCOPE_GUARD", ""), 5),
            "automation denied": (BASE % ("PROHIBITED - automated scanners are forbidden", "READY_FOR_SCOPE_GUARD", ""), 5),
            "turkish denial": (BASE % ("Otomasyon yasak", "READY_FOR_SCOPE_GUARD", ""), 5),
            "slow interval": (BASE % ("allowed", "READY_FOR_SCOPE_GUARD", "execution_profile: {minimum_interval_seconds: 2}"), 1),
            "rate above interval": (BASE % ("allowed", "READY_FOR_SCOPE_GUARD", "execution_profile: {minimum_interval_seconds: 0.5}"), 5),
            "follow redirects": (BASE % ("allowed", "READY_FOR_SCOPE_GUARD", "execution_profile: {follow_redirects: true}"), 1),
        }
        for status in ("REVOKED", "UNAUTHORIZED", "UNKNOWN", "PASSIVE_ONLY", "USER_AUTHORIZED_NARROW_MANUAL_CHECKS"):
            text = (BASE % ("allowed", "READY_FOR_SCOPE_GUARD", "")).replace("status: AUTHORIZED", f"status: {status}")
            cases[f"authorization {status}"] = (text, 5)
        for name, (text, rate) in cases.items():
            with self.subTest(name=name):
                decision = decide_activity(scope_from(text), active=True, rate_limit=rate)
                self.assertEqual((decision.state, decision.decision), (BLOCKED, STOP), decision.reasons)
                self.assertFalse(decision.allows_active)

    def test_passive_only_workflow(self):
        decision = decide_activity(scope_from(BASE % ("allowed", "PASSIVE_ONLY", "")), active=True, rate_limit=5)
        self.assertEqual((decision.state, decision.decision), (PASSIVE, PASSIVE_ONLY))
        self.assertFalse(decision.allows_active)

    def test_render_contains_contract_fields(self):
        text = decide_activity(None, active=True, rate_limit=1).render("x")
        for field in ("Scope decision", "State: BLOCKED", "Target: x", "Decision: STOP"):
            self.assertIn(field, text)


if __name__ == "__main__":
    unittest.main()
