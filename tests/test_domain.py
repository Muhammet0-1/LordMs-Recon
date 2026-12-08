import tempfile
import unittest
from pathlib import Path

from lordms_recon.domain import build_output_folder, contained_folder, parse_host_spec, validate_domain


class DomainValidationTests(unittest.TestCase):
    def test_accepts_and_normalizes_hostname(self):
        self.assertEqual(validate_domain("API.Example.COM"), "api.example.com")
        self.assertEqual(validate_domain("türkiye.example"), "xn--trkiye-3ya.example")

    def test_rejects_urls_paths_ports_and_wildcards(self):
        invalid = [
            "../../../tmp/result", "example.com/../../x", "https://example.com",
            r"example.com\..\x", "example.com:8080", "*.example.com",
            "localhost", "example.com.", " example.com",
        ]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_domain(value)

    def test_output_folder_remains_below_selected_root(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            folder, domain = build_output_folder("API.Example.com", temp_dir)
            self.assertEqual(domain, "api.example.com")
            self.assertEqual(folder, Path(temp_dir).resolve() / "recon_api.example.com")
            with self.assertRaises(ValueError):
                contained_folder("../escape", temp_dir)


class HostSpecTests(unittest.TestCase):
    def test_parses_hosts_ips_and_ports(self):
        cases = {
            "localhost": ("localhost", None),
            "LOCALHOST:8080": ("localhost", 8080),
            "127.0.0.1:9000": ("127.0.0.1", 9000),
            "[::1]:8443": ("::1", 8443),
            "::1": ("::1", None),
            "api.example.com": ("api.example.com", None),
        }
        for raw, (host, port) in cases.items():
            with self.subTest(raw=raw):
                spec = parse_host_spec(raw)
                self.assertEqual((spec.host, spec.port), (host, port))

    def test_probe_input_brackets_ipv6(self):
        self.assertEqual(parse_host_spec("[::1]:8443").probe_input(), "[::1]:8443")
        self.assertEqual(parse_host_spec("example.com:81").probe_input(), "example.com:81")

    def test_rejects_urls_paths_wildcards_and_bad_ports(self):
        for raw in ["https://x.com", "x.com/path", "*.x.com", "x.com:0", "x.com:70000", "x.com:abc", "user@x.com", ""]:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                parse_host_spec(raw)


if __name__ == "__main__":
    unittest.main()
