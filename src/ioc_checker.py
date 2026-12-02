#!/usr/bin/env python3
"""
ioc_checker.py

Checks a list of IP addresses (e.g. from the brute-force detector's
findings) against a threat intel feed and flags matches with their
category and confidence score.

Ships with a local sample CSV feed so it runs offline out of the box.
To use it against a live source in production, swap `load_local_feed()`
for a call to a real threat-intel API (AbuseIPDB, VirusTotal, OTX, etc.)
using an API key read from an environment variable -- never hardcode
API keys in source.

Usage:
    python3 ioc_checker.py --ips 203.0.113.45 45.155.205.12
    python3 ioc_checker.py --ip-file ../reports/brute_force_findings.csv
"""

import argparse
import csv
import sys
from pathlib import Path


def load_local_feed(feed_path: Path) -> dict:
    feed = {}
    with open(feed_path, "r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            feed[row["ip"]] = row
    return feed


def load_ips_from_findings_csv(path: Path) -> list:
    ips = []
    with open(path, "r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if "ip" in row:
                ips.append(row["ip"])
    return ips


def check_iocs(ips: list, feed: dict) -> list:
    results = []
    for ip in ips:
        match = feed.get(ip)
        results.append({
            "ip": ip,
            "malicious": match is not None,
            "category": match["category"] if match else None,
            "confidence": match["confidence"] if match else None,
            "source": match["source"] if match else None,
        })
    return results


def print_results(results):
    print(f"\n{'='*70}\nIOC / THREAT INTEL CHECK\n{'='*70}")
    hits = [r for r in results if r["malicious"]]
    clean = [r for r in results if not r["malicious"]]

    for r in hits:
        print(f"\n[MATCH] {r['ip']}")
        print(f"  Category   : {r['category']}")
        print(f"  Confidence : {r['confidence']}%")
        print(f"  Source     : {r['source']}")

    if clean:
        print(f"\nNo match found for: {', '.join(r['ip'] for r in clean)}")

    print(f"\n{'='*70}\n{len(hits)}/{len(results)} IP(s) matched known-malicious indicators\n{'='*70}\n")


def main():
    parser = argparse.ArgumentParser(description="Check IPs against a threat intel feed.")
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--ips", nargs="+", help="One or more IPs to check")
    src.add_argument("--ip-file", help="CSV file (e.g. brute_force_findings.csv) with an 'ip' column")
    parser.add_argument(
        "--feed",
        default="../sample_data/threat_intel_feed.csv",
        help="Path to local threat intel CSV feed",
    )
    args = parser.parse_args()

    feed_path = Path(args.feed)
    if not feed_path.exists():
        print(f"Error: feed file not found: {feed_path}", file=sys.stderr)
        sys.exit(1)
    feed = load_local_feed(feed_path)

    if args.ips:
        ips = args.ips
    else:
        ip_file = Path(args.ip_file)
        if not ip_file.exists():
            print(f"Error: IP file not found: {ip_file}", file=sys.stderr)
            sys.exit(1)
        ips = load_ips_from_findings_csv(ip_file)

    if not ips:
        print("No IPs to check.")
        sys.exit(0)

    results = check_iocs(ips, feed)
    print_results(results)


if __name__ == "__main__":
    main()
