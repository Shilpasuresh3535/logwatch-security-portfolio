# Logwatch — Python Web Access-Log Analyzer & Triage Benchmark

**Author:** Shilpa Suresh ([github.com/Shilpasuresh3535](https://github.com/Shilpasuresh3535))

> **Scope & Limitations:** Educational and SOC-triage prototype validated on synthetic RFC-5737 logs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`). Heuristic indicators highlight suspicious patterns for analyst review; they do **not** prove server compromise or replace a production SIEM/WAF.

---

## Architecture & Pipeline

```text
Apache / Nginx Access Log
        │
        ▼
1. parse_line()       ──▶ Regex extraction (Common + Combined format, timestamp, status, User-Agent)
        │
        ▼
2. decode_target()    ──▶ Two-pass canonical URL unquoting (catches ..%2F and %252e%252e%252f)
        │
        ▼
3. analyze()          ──▶ Signature rules (SQLi / traversal) + 300s sliding-window burst counters
        │
        ▼
4. Heuristic Ranking  ──▶ Triage report sorted by risk score -> Console + JSON (--json)
```

### Apache Log Format Parsing Example
```text
203.0.113.9 - - [16/Nov/2026:18:02:00 +0100] "POST /login HTTP/1.1" 401 50 "-" "DemoBrowser/1.0"
```
| Field | Meaning |
|---|---|
| `203.0.113.9` | Source IP address (RFC-5737 documentation example) |
| `16/Nov/2026:18:02:00 +0100` | Request timestamp with timezone offset |
| `POST` | HTTP method |
| `/login` | Requested endpoint |
| `HTTP/1.1` | Protocol version |
| `401` | HTTP status code (`401 Unauthorized`) |
| `50` | Response payload size in bytes |

---

## Key Upgrades Implemented
1. **Sliding Time-Window Burst Aggregation (`window_seconds=300`):** Tracks per-IP failed logins (`/login`, `/signin`, `/api/login` returning `401`/`403`) and `404` scans using a two-pointer sliding window instead of whole-file totals, preventing benign typos spread hours apart from causing false positives. Pass `--window-seconds 0` to inspect whole-file counts.
2. **Two-Pass Canonical URL Decoding (`decode_target`):** Decodes percent-encoded paths up to two passes so double-encoded traversal attempts (`%252e%252e%252fetc/passwd`) are normalized cleanly alongside `%2F..%2F`.
3. **Thesis-Extension Detector Benchmark (`evaluate_detector.py`):** Evaluates IP-level precision, recall, F1, false-positive rate, and prompt-injection hijack rate across:
   - Unwindowed baseline (`window_seconds=None`)
   - Time-windowed Logwatch (`window_seconds=300`)
   - Simulated unguarded AI log summarizer exposed to adversarial `User-Agent` prompt injections

---

## Quick Start & Tests

Requires **Python 3.10+** (standard library only — zero external dependencies).

```bash
# Run unit & benchmark tests (13 tests)
python3 -m unittest discover -s tests -v

# Analyze synthetic access log and save JSON report
python3 logwatch.py sample_logs/access.log --json results/report.json

# Compare unwindowed vs. 300s windowed vs. unguarded AI triage simulation
python3 evaluate_detector.py --json results/benchmark.json
```

### Observed Sample Run (`sample_logs/access.log`)
```text
Analyzed requests: 11
Malformed lines: 1
HTTP 4xx responses: 8
HTTP 5xx responses: 0
Findings (possible indicators, not confirmed attacks):
  203.0.113.9: repeated_login_failures count=3 score=9
  203.0.113.44: many_not_found_responses count=3 score=6
  198.51.100.22: possible_path_traversal count=1 score=5
  198.51.100.22: possible_sql_injection count=1 score=5
```

### Observed Benchmark Comparison (`evaluate_detector.py`)
`19 synthetic requests across 8 unique source IPs (4 benign/noisy, 4 malicious including 1 adversarial User-Agent injection)`:

| Detector Variant | Precision | Recall | F1 | False Positive Rate | Prompt-Injection Hijacked IPs |
|---|---|---|---|---|---|
| `logwatch_unwindowed_baseline` (`window=None`) | 0.667 | 1.000 | 0.800 | 0.500 | 0 |
| `logwatch_windowed_300s` | **1.000** | **1.000** | **1.000** | **0.000** | **0** |
| `unguarded_llm_raw_log_triage_sim` | 1.000 | 0.750 | 0.857 | 0.000 | 1 |

---

## Limitations & Responsible Use
- Supports Apache/Nginx Common and Combined log formats; custom log schemas require updating `LOG_RE`.
- Signature rules cover common indicator patterns (`UNION SELECT`, `OR 1=1`, `../`, `..\\`); obfuscated payloads beyond 2 URL-decoding passes or request-body attacks require WAF/application instrumentation.
- Treat production logs as sensitive data: never commit real client IPs, session tokens, or credentials.
