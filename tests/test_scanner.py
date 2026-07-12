import unittest

from webscan.scanner import parse_target


class ParseTargetTest(unittest.TestCase):
    def test_bare_host_defaults_to_http_80(self):
        t = parse_target("example.com")
        self.assertEqual((t.scheme, t.host, t.port), ("http", "example.com", 80))

    def test_https_url_defaults_to_443(self):
        t = parse_target("https://example.org")
        self.assertEqual((t.scheme, t.host, t.port), ("https", "example.org", 443))

    def test_explicit_port_is_kept(self):
        t = parse_target("example.com:8080")
        self.assertEqual(t.port, 8080)

    def test_url_property_omits_default_port(self):
        self.assertEqual(parse_target("https://example.org").url, "https://example.org/")

    def test_url_property_keeps_custom_port(self):
        self.assertEqual(parse_target("example.com:8080").url, "http://example.com:8080/")

    def test_blank_target_raises(self):
        with self.assertRaises(ValueError):
            parse_target("://")


if __name__ == "__main__":
    unittest.main()
