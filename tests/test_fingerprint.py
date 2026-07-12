import unittest

from webscan.models import HttpResult
from webscan.probes.fingerprint import fingerprint


class FingerprintTest(unittest.TestCase):
    def test_detects_nginx_from_server_header(self):
        http = HttpResult(headers={"server": "nginx/1.25.3"})
        self.assertEqual(fingerprint(http), ["nginx"])

    def test_detects_multiple_technologies(self):
        http = HttpResult(headers={"server": "Apache", "x-powered-by": "PHP/8.2"})
        self.assertIn("Apache", fingerprint(http))
        self.assertIn("PHP", fingerprint(http))

    def test_regex_rule_matches_varnish(self):
        http = HttpResult(headers={"via": "1.1 varnish (Varnish/6.0)"})
        self.assertEqual(fingerprint(http), ["Varnish"])

    def test_no_duplicate_labels(self):
        http = HttpResult(headers={"server": "nginx", "x-powered-by": "nginx-proxy"})
        self.assertEqual(fingerprint(http).count("nginx"), 1)

    def test_empty_headers_yield_nothing(self):
        self.assertEqual(fingerprint(HttpResult()), [])


if __name__ == "__main__":
    unittest.main()
