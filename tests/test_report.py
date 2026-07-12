import json
import unittest

from webscan.models import Target, HttpResult, TlsResult, ScanResult
from webscan.report import expiry_warning, to_json, to_table


def _result(days_remaining, *, has_tls=True, status=200):
    """Build a ScanResult without touching the network."""
    target = Target(host="example.com", port=443, scheme="https")
    http = HttpResult(status=status, headers={"server": "nginx"})
    tls = None
    if has_tls:
        tls = TlsResult(days_remaining=days_remaining)
    return ScanResult(target=target, http=http, tls=tls, technologies=["nginx"])


class ExpiryWarningTest(unittest.TestCase):
    def test_true_when_at_or_below_threshold(self):
        self.assertTrue(expiry_warning(_result(10), 30))
        self.assertTrue(expiry_warning(_result(30), 30))  # boundary is inclusive

    def test_false_when_above_threshold(self):
        self.assertFalse(expiry_warning(_result(90), 30))

    def test_false_when_no_threshold(self):
        self.assertFalse(expiry_warning(_result(1), None))

    def test_false_when_no_tls(self):
        self.assertFalse(expiry_warning(_result(None, has_tls=True), 30))
        self.assertFalse(expiry_warning(_result(1, has_tls=False), 30))


class ToJsonTest(unittest.TestCase):
    def test_includes_flag_when_threshold_given(self):
        data = json.loads(to_json([_result(10)], warn_expiry=30))
        self.assertTrue(data[0]["tls_expiry_warning"])

        data = json.loads(to_json([_result(90)], warn_expiry=30))
        self.assertFalse(data[0]["tls_expiry_warning"])

    def test_omits_flag_when_no_threshold(self):
        data = json.loads(to_json([_result(10)]))
        self.assertNotIn("tls_expiry_warning", data[0])


class ToTableTest(unittest.TestCase):
    def test_marks_warned_row(self):
        table = to_table([_result(10)], warn_expiry=30)
        self.assertIn("10!", table)

    def test_no_marker_below_threshold(self):
        table = to_table([_result(90)], warn_expiry=30)
        self.assertNotIn("90!", table)
        self.assertIn("90", table)


if __name__ == "__main__":
    unittest.main()
