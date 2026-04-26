import unittest

from traceguard.analyzer import analyze_log, parse_line


SAMPLE = """203.0.113.20 - - [26/Apr/2026:10:01:01 -0400] "POST /login HTTP/1.1" 401 280 "-" "Mozilla/5.0"
203.0.113.20 - - [26/Apr/2026:10:01:05 -0400] "POST /login HTTP/1.1" 401 280 "-" "Mozilla/5.0"
203.0.113.20 - - [26/Apr/2026:10:01:09 -0400] "POST /login HTTP/1.1" 403 280 "-" "Mozilla/5.0"
198.51.100.8 - - [26/Apr/2026:10:02:00 -0400] "GET /.env HTTP/1.1" 404 41 "-" "sqlmap/1.7"
"""


class AnalyzerTest(unittest.TestCase):
    def test_parse_access_line(self):
        event = parse_line(SAMPLE.splitlines()[0])
        self.assertEqual(event["ip"], "203.0.113.20")
        self.assertEqual(event["method"], "POST")
        self.assertEqual(event["status"], 401)

    def test_detects_brute_force_and_scanner(self):
        report = analyze_log(SAMPLE)
        kinds = {finding["kind"] for finding in report["findings"]}
        self.assertIn("brute_force", kinds)
        self.assertIn("path_probe", kinds)
        self.assertIn("scanner_agent", kinds)
        self.assertGreater(report["summary"]["overallRisk"], 0)


if __name__ == "__main__":
    unittest.main()
