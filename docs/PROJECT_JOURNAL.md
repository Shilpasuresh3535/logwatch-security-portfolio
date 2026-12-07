# Engineering Notes — Logwatch

## Run Summary
- Environment: Python 3 standard library only (`python3 -m unittest discover -s tests -v`)
- Sample log check: `python3 logwatch.py sample_logs/access.log` (11 valid requests, 1 malformed line skipped, 4 prioritized indicator findings)
- Detector benchmark: `python3 evaluate_detector.py` (19 synthetic requests across 8 RFC-5737 source IPs; 13/13 unit tests passing)

## Key Improvements Implemented
1. **300s Sliding Time-Window Aggregation (`max_events_in_window`):** Switched brute-force login and 404 directory-scan thresholds from whole-file sums to a two-pointer sliding window (`window_seconds=300`), eliminating false positives on spaced-out user typos (`FPR` dropped from `0.5` to `0.0` in the synthetic benchmark).
2. **Two-Pass Canonical URL Decoding (`decode_target`):** Normalized double percent-encoded payloads such as `%252e%252e%252fetc/passwd` before running path-traversal checks.
3. **Log-Injection Evaluation (`evaluate_detector.py`):** Demonstrated how an unguarded AI log summarizer trusting raw `User-Agent` strings can be hijacked to suppress alerts, whereas deterministic rule parsing keeps log-injection hijacks at `0`.

## Known Limitations
- Rules only inspect request lines and status codes in Apache Common/Combined format; POST bodies and header smuggling are out of scope.
- Future extensions could add streaming tail support, CIDR/subnet aggregation, and ML-vs-rule error analysis on larger synthetic datasets.
