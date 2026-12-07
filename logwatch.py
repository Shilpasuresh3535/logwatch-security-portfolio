"""Logwatch: an explainable Apache/Nginx-style access-log analyzer.

Learning and security-engineering tool. Heuristics produce leads for SOC
triage, not proof of compromise.
Run: python3 logwatch.py sample_logs/access.log --json results/report.json
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

# Captures Common and Combined HTTP access-log fields.
LOG_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^]]+)\] '
    r'"(?P<request>[^"]+)" (?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)")?$'
)
SQLI_RE = re.compile(r'\bunion\s+select\b|\bor\s+1\s*=\s*1\b', re.I)

# Scores prioritize indicators for triage. These are NOT CVSS severity ratings.
WEIGHTS = {
    "possible_sql_injection": 5,
    "possible_path_traversal": 5,
    "repeated_login_failures": 3,
    "many_not_found_responses": 2,
}

LOGIN_PATHS = {"/login", "/signin", "/api/login"}


@dataclass(frozen=True)
class AccessEvent:
    ip: str
    timestamp: datetime
    method: str
    target: str
    status: int
    user_agent: str = ""


def parse_line(line: str) -> AccessEvent | None:
    """Extract fields from one access-log line; return None if malformed."""
    match = LOG_RE.match(line.strip())
    if match is None:
        return None
    request_parts = match["request"].split(" ", 2)
    if len(request_parts) != 3 or not request_parts[2].startswith("HTTP/"):
        return None
    try:
        when = datetime.strptime(match["time"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    return AccessEvent(
        ip=match["ip"],
        timestamp=when,
        method=request_parts[0],
        target=request_parts[1],
        status=int(match["status"]),
        user_agent=match["user_agent"] or "",
    )


def load_events(path: Path) -> tuple[list[AccessEvent], int]:
    """Read all lines, retaining valid entries and counting skipped ones."""
    events: list[AccessEvent] = []
    malformed = 0
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            event = parse_line(line)
            if event is None:
                malformed += 1
            else:
                events.append(event)
    return events, malformed


def decode_target(target: str, passes: int = 2) -> str:
    """Canonicalize URL percent-encoding up to `passes` times to catch double encoding."""
    decoded = target
    for _ in range(passes):
        next_val = unquote(decoded)
        if next_val == decoded:
            break
        decoded = next_val
    return decoded


def max_events_in_window(timestamps: list[datetime], window_seconds: int | None) -> int:
    """Return the peak number of events falling within any `window_seconds` span."""
    if not timestamps:
        return 0
    if window_seconds is None or window_seconds <= 0:
        return len(timestamps)
    ordered = sorted(timestamps)
    span = timedelta(seconds=window_seconds)
    best = 1
    left = 0
    for right, current_ts in enumerate(ordered):
        while current_ts - ordered[left] > span:
            left += 1
        best = max(best, right - left + 1)
    return best


def analyze(
    events: list[AccessEvent],
    malformed: int = 0,
    login_threshold: int = 3,
    not_found_threshold: int = 3,
    window_seconds: int | None = 300,
) -> dict:
    """Analyze parsed events per IP and produce a deterministic JSON-compatible report."""
    hits: Counter[tuple[str, str]] = Counter()
    failed_login_times: dict[str, list[datetime]] = defaultdict(list)
    not_found_times: dict[str, list[datetime]] = defaultdict(list)

    for event in events:
        decoded = decode_target(event.target, passes=2)
        path = urlsplit(decoded).path.lower()

        if SQLI_RE.search(decoded):
            hits[(event.ip, "possible_sql_injection")] += 1
        if "../" in decoded or "..\\" in decoded:
            hits[(event.ip, "possible_path_traversal")] += 1
        if path in LOGIN_PATHS and event.status in {401, 403}:
            failed_login_times[event.ip].append(event.timestamp)
        if event.status == 404:
            not_found_times[event.ip].append(event.timestamp)

    for ip, timestamps in failed_login_times.items():
        peak = max_events_in_window(timestamps, window_seconds)
        if peak >= login_threshold:
            hits[(ip, "repeated_login_failures")] = peak

    for ip, timestamps in not_found_times.items():
        peak = max_events_in_window(timestamps, window_seconds)
        if peak >= not_found_threshold:
            hits[(ip, "many_not_found_responses")] = peak

    findings = [
        {
            "source_ip": ip,
            "indicator": kind,
            "count": count,
            "score": WEIGHTS[kind] * count,
        }
        for (ip, kind), count in hits.items()
    ]
    findings.sort(key=lambda x: (-x["score"], x["source_ip"], x["indicator"]))
    return {
        "analyzed_requests": len(events),
        "malformed_lines": malformed,
        "window_seconds": window_seconds,
        "http_4xx_responses": sum(400 <= e.status < 500 for e in events),
        "http_5xx_responses": sum(500 <= e.status < 600 for e in events),
        "findings": findings,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze Apache-style web access logs")
    parser.add_argument("logfile", nargs="?", type=Path, default=Path("sample_logs/access.log"))
    parser.add_argument("--json", type=Path, help="Write the JSON report to this file")
    parser.add_argument("--login-threshold", type=int, default=3)
    parser.add_argument("--not-found-threshold", type=int, default=3)
    parser.add_argument(
        "--window-seconds",
        type=int,
        default=300,
        help="Sliding window in seconds for rate indicators (0 disables windowing)",
    )
    args = parser.parse_args()
    if args.login_threshold < 1 or args.not_found_threshold < 1:
        parser.error("Threshold values must be at least 1")
    window = None if args.window_seconds <= 0 else args.window_seconds
    try:
        events, malformed = load_events(args.logfile)
    except OSError as exc:
        parser.error(f"Could not read access log: {exc}")
    report = analyze(events, malformed, args.login_threshold, args.not_found_threshold, window)
    print(f"Analyzed requests: {report['analyzed_requests']}")
    print(f"Malformed lines: {report['malformed_lines']}")
    print(f"HTTP 4xx responses: {report['http_4xx_responses']}")
    print(f"HTTP 5xx responses: {report['http_5xx_responses']}")
    print("Findings (possible indicators, not confirmed attacks):")
    for finding in report["findings"]:
        print(
            f"  {finding['source_ip']}: {finding['indicator']} "
            f"count={finding['count']} score={finding['score']}"
        )
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Saved JSON report: {args.json}")


if __name__ == "__main__":
    main()
