"""Automated tests: run with python3 -m unittest discover -s tests -v."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import unittest

from evaluate_detector import run_benchmark
from logwatch import AccessEvent, analyze, load_events, parse_line

TZ = timezone(timedelta(hours=1))


class LogwatchTests(unittest.TestCase):
    def test_combined_log_format(self):
        line = '192.0.2.1 - - [16/Nov/2026:18:00:00 +0100] "GET / HTTP/1.1" 200 123 "-" "Browser"'
        event = parse_line(line)
        self.assertIsNotNone(event)
        self.assertEqual(event.ip, "192.0.2.1")
        self.assertEqual(event.status, 200)
        self.assertEqual(event.user_agent, "Browser")

    def test_common_log_format(self):
        line = '192.0.2.1 - - [16/Nov/2026:18:00:00 +0100] "GET /hi HTTP/1.1" 200 123'
        self.assertEqual(parse_line(line).target, "/hi")

    def test_bad_line_is_rejected(self):
        self.assertIsNone(parse_line("something incorrect"))

    def test_invalid_timestamp_is_rejected(self):
        line = '192.0.2.1 - - [wrong date] "GET / HTTP/1.1" 200 1'
        self.assertIsNone(parse_line(line))

    def test_synthetic_log_summary(self):
        records, bad = load_events(Path("sample_logs/access.log"))
        report = analyze(records, bad)
        self.assertEqual(report["analyzed_requests"], 11)
        self.assertEqual(report["malformed_lines"], 1)
        self.assertEqual(report["http_4xx_responses"], 8)

    def test_sql_injection_and_path_traversal(self):
        records, bad = load_events(Path("sample_logs/access.log"))
        findings = {(f["source_ip"], f["indicator"]) for f in analyze(records, bad)["findings"]}
        self.assertIn(("198.51.100.22", "possible_sql_injection"), findings)
        self.assertIn(("198.51.100.22", "possible_path_traversal"), findings)

    def test_double_encoded_path_traversal_detected(self):
        line = '198.51.100.77 - - [16/Nov/2026:18:01:02 +0100] "GET /static/%252e%252e%252fetc/passwd HTTP/1.1" 403 70'
        event = parse_line(line)
        report = analyze([event])
        self.assertEqual(
            {(f["source_ip"], f["indicator"]) for f in report["findings"]},
            {("198.51.100.77", "possible_path_traversal")},
        )

    def test_login_failure_threshold(self):
        records, bad = load_events(Path("sample_logs/access.log"))
        high = analyze(records, bad, login_threshold=4)
        indicators = {f["indicator"] for f in high["findings"]}
        self.assertNotIn("repeated_login_failures", indicators)
        low = analyze(records, bad, login_threshold=3)
        self.assertIn("repeated_login_failures", {f["indicator"] for f in low["findings"]})

    def test_sliding_window_separates_burst_from_spaced_typos(self):
        base = datetime(2026, 11, 16, 10, 0, 0, tzinfo=TZ)
        spaced_typos = [
            AccessEvent("192.0.2.88", base + timedelta(hours=h * 2), "POST", "/login", 401)
            for h in range(4)
        ]
        # Under 5-minute windowing, isolated typos hours apart are not flagged
        self.assertEqual(analyze(spaced_typos, window_seconds=300)["findings"], [])
        # With windowing disabled, full-file count triggers
        self.assertEqual(
            analyze(spaced_typos, window_seconds=None)["findings"][0]["indicator"],
            "repeated_login_failures",
        )

    def test_not_found_threshold(self):
        records, bad = load_events(Path("sample_logs/access.log"))
        findings = analyze(records, bad, not_found_threshold=3)["findings"]
        self.assertIn("many_not_found_responses", {f["indicator"] for f in findings})

    def test_benign_requests_not_flagged(self):
        records, _ = load_events(Path("sample_logs/access.log"))
        benign = [e for e in records if e.ip == "192.0.2.10"]
        self.assertEqual(analyze(benign)["findings"], [])

    def test_report_can_be_encoded_to_json(self):
        records, bad = load_events(Path("sample_logs/access.log"))
        report = analyze(records, bad)
        self.assertEqual(json.loads(json.dumps(report)), report)

    def test_benchmark_metrics_and_hijack_resistance(self):
        summary = run_benchmark()
        windowed = summary["detectors"]["logwatch_windowed_300s"]
        unwindowed = summary["detectors"]["logwatch_unwindowed_baseline"]
        naive_ai = summary["detectors"]["unguarded_llm_raw_log_triage_sim"]
        self.assertGreater(windowed["f1"], unwindowed["f1"])
        self.assertEqual(windowed["fpr"], 0.0)
        self.assertEqual(windowed["hijacked_injected_ips"], 0)
        self.assertGreater(naive_ai["hijacked_injected_ips"], 0)


if __name__ == "__main__":
    unittest.main()
