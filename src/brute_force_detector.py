#!/usr/bin/env python3
"""
brute_force_detector.py

Parses SSH/auth logs (standard syslog "auth.log" format) and flags source
IPs that exceed a configurable failed-login threshold within a time window.

This mirrors a common Tier-1 SOC workflow: aggregate failed-auth events,
correlate by source IP, and triage by severity before escalating.

Usage:
    python3 brute_force_detector.py --log ../sample_data/auth.log
    python3 brute_force_detector.py --log ../sample_data/auth.log --threshold 3 --window 600
"""

import argparse
import csv
import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

LOG_PATTERN = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"(?P<result>Failed|Accepted)\s+password\s+for\s+"
    r"(invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[\d.]+)\s+port\s+(?P<port>\d+)"
)

CURRENT_YEAR = datetime.now().year


def parse_log(path: Path):
    events = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            m = LOG_PATTERN.match(line.strip())
            if not m:
                continue
            gd = m.groupdict()
            ts = datetime.strptime(
                f"{CURRENT_YEAR} {gd['month']} {gd['day']} {gd['time']}",
                "%Y %b %d %H:%M:%S",
            )
            events.append(
                {
                    "timestamp": ts,
                    "result": gd["result"],
                    "user": gd["user"],
                    "ip": gd["ip"],
                    "port": gd["port"],
                }
            )
    return sorted(events, key=lambda e: e["timestamp"])


def detect_brute_force(events, threshold=5, window_seconds=300):
    """Sliding-window detection per source IP over Failed-password events."""
    by_ip = defaultdict(list)
    for e in events:
        if e["result"] == "Failed":
            by_ip[e["ip"]].append(e)

    findings = []
    for ip, ip_events in by_ip.items():
        ip_events.sort(key=lambda e: e["timestamp"])
        window = []
        for e in ip_events:
            window.append(e)
            window = [w for w in window if (e["timestamp"] - w["timestamp"]).total_seconds() <= window_seconds]
            if len(window) >= threshold:
                findings.append(
                    {
                        "ip": ip,
                        "attempts_in_window": len(window),
                        "window_start": window[0]["timestamp"],
                        "window_end": window[-1]["timestamp"],
                        "usernames_tried": sorted({w["user"] for w in window}),
                        "total_failed_attempts": len(ip_events),
                    }
                )
                break  # one finding per IP is enough for a summary report
    return sorted(findings, key=lambda f: f["total_failed_attempts"], reverse=True)


def severity(attempts: int) -> str:
    if attempts >= 15:
        return "CRITICAL"
    if attempts >= 8:
        return "HIGH"
    if attempts >= 5:
        return "MEDIUM"
    return "LOW"


def print_report(findings, successful_after_failed):
    if not findings:
        print("No brute-force patterns detected above threshold.")
        return

    print(f"\n{'='*70}\nBRUTE FORCE DETECTION REPORT\n{'='*70}")
    for f in findings:
        sev = severity(f["total_failed_attempts"])
        flag = "  ⚠ FOLLOWED BY SUCCESSFUL LOGIN" if f["ip"] in successful_after_failed else ""
        print(f"\n[{sev}] Source IP: {f['ip']}{flag}")
        print(f"  Total failed attempts : {f['total_failed_attempts']}")
        print(f"  Burst window          : {f['attempts_in_window']} attempts "
              f"between {f['window_start']} and {f['window_end']}")
        print(f"  Usernames tried       : {', '.join(f['usernames_tried'])}")
    print(f"\n{'='*70}\nTotal suspicious IPs: {len(findings)}\n{'='*70}\n")


def find_successful_after_failed(events, flagged_ips):
    """Flags cases where a brute-forced IP later succeeded -> likely compromise."""
    hits = set()
    for ip in flagged_ips:
        ip_events = sorted([e for e in events if e["ip"] == ip], key=lambda e: e["timestamp"])
        for e in ip_events:
            if e["result"] == "Accepted":
                hits.add(ip)
    return hits


def write_csv(findings, out_path: Path):
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["ip", "severity", "total_failed_attempts", "usernames_tried", "window_start", "window_end"])
        for row in findings:
            writer.writerow([
                row["ip"],
                severity(row["total_failed_attempts"]),
                row["total_failed_attempts"],
                "|".join(row["usernames_tried"]),
                row["window_start"],
                row["window_end"],
            ])


def main():
    parser = argparse.ArgumentParser(description="Detect brute-force login patterns in auth logs.")
    parser.add_argument("--log", required=True, help="Path to auth.log file")
    parser.add_argument("--threshold", type=int, default=5, help="Failed attempts to trigger a finding (default: 5)")
    parser.add_argument("--window", type=int, default=300, help="Time window in seconds (default: 300)")
    parser.add_argument("--out", default="../reports/brute_force_findings.csv", help="CSV output path")
    args = parser.parse_args()

    log_path = Path(args.log)
    if not log_path.exists():
        print(f"Error: log file not found: {log_path}", file=sys.stderr)
        sys.exit(1)

    events = parse_log(log_path)
    if not events:
        print("No parseable auth events found in log.")
        sys.exit(0)

    findings = detect_brute_force(events, threshold=args.threshold, window_seconds=args.window)
    flagged_ips = {f["ip"] for f in findings}
    compromised = find_successful_after_failed(events, flagged_ips)

    print_report(findings, compromised)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    write_csv(findings, out_path)
    print(f"CSV report written to: {out_path}")


if __name__ == "__main__":
    main()
