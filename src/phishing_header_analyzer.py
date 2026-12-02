#!/usr/bin/env python3
"""
phishing_header_analyzer.py

Parses raw email headers and scores them for common phishing indicators:
  - SPF / DKIM / DMARC failures
  - From vs Reply-To domain mismatch
  - Display-name spoofing (name looks legit, domain doesn't)
  - Suspicious sending infrastructure in the Received chain
  - Look-alike ("typosquat") domains

Usage:
    python3 phishing_header_analyzer.py --file ../sample_data/sample_email_headers.txt
"""

import argparse
import re
import sys
from pathlib import Path


def parse_headers(raw: str) -> dict:
    headers = {}
    current_key = None
    for line in raw.splitlines():
        if not line.strip():
            continue
        if line[0].isspace() and current_key:
            headers[current_key] += " " + line.strip()
            continue
        if ":" in line:
            key, _, value = line.partition(":")
            key = key.strip()
            headers.setdefault(key, "")
            headers[key] = (headers[key] + " " + value.strip()).strip() if key in headers and headers[key] else value.strip()
            current_key = key
    return headers


def extract_domain(address: str) -> str:
    m = re.search(r"@([\w.-]+)", address)
    return m.group(1).lower() if m else ""


def analyze(headers: dict) -> dict:
    findings = []
    score = 0

    from_addr = headers.get("From", "")
    reply_to = headers.get("Reply-To", "")
    auth_results = headers.get("Authentication-Results", "")
    received = headers.get("Received", "")

    from_domain = extract_domain(from_addr)
    reply_domain = extract_domain(reply_to)

    # SPF / DKIM / DMARC
    if re.search(r"spf=fail", auth_results, re.I):
        findings.append("SPF check FAILED for the sending domain")
        score += 25
    if re.search(r"dkim=(none|fail)", auth_results, re.I):
        findings.append("DKIM signature missing or invalid")
        score += 20
    if re.search(r"dmarc=fail", auth_results, re.I):
        findings.append("DMARC alignment FAILED")
        score += 25

    # Reply-To mismatch
    if reply_domain and from_domain and reply_domain != from_domain:
        findings.append(f"Reply-To domain ({reply_domain}) does not match From domain ({from_domain})")
        score += 20

    # Display name vs domain plausibility
    display_match = re.search(r'"([^"]+)"', from_addr)
    if display_match:
        display_name = display_match.group(1).lower()
        brandish_terms = ["support", "security", "helpdesk", "it ", "admin", "billing", "accounts"]
        if any(term in display_name for term in brandish_terms) and from_domain:
            common_corp_terms = ["company", "corp", "inc", "official"]
            if not any(t in from_domain for t in common_corp_terms) and "compnay" in from_domain or "secure-login" in from_domain:
                findings.append(f"Display name '{display_match.group(1)}' impersonates IT/security but domain looks suspicious ({from_domain})")
                score += 15

    # Common typosquat patterns (swapped/doubled letters, hyphen insertion)
    if from_domain and re.search(r"(compnay|micros0ft|paypaI|g00gle|secur[e-]?login|verify-account)", from_domain, re.I):
        findings.append(f"From domain matches known typosquat/lookalike pattern: {from_domain}")
        score += 15

    # Suspicious infra in Received chain
    if re.search(r"\.(ru|tk|top|xyz)\b", received, re.I):
        findings.append("Received chain includes infrastructure from a high-risk TLD")
        score += 10

    # Urgency language in subject
    subject = headers.get("Subject", "")
    if re.search(r"urgent|verify now|suspend|immediately|act now", subject, re.I):
        findings.append(f"Subject line uses urgency/pressure language: \"{subject}\"")
        score += 10

    score = min(score, 100)
    if score >= 70:
        verdict = "HIGH RISK - likely phishing"
    elif score >= 40:
        verdict = "SUSPICIOUS - manual review recommended"
    elif score > 0:
        verdict = "LOW RISK - minor anomalies found"
    else:
        verdict = "NO INDICATORS FOUND"

    return {"score": score, "verdict": verdict, "findings": findings,
            "from": from_addr, "reply_to": reply_to}


def print_report(result: dict):
    print(f"\n{'='*70}\nPHISHING HEADER ANALYSIS\n{'='*70}")
    print(f"From      : {result['from']}")
    print(f"Reply-To  : {result['reply_to'] or '(none)'}")
    print(f"\nRisk Score: {result['score']}/100  ->  {result['verdict']}")
    if result["findings"]:
        print("\nIndicators:")
        for f in result["findings"]:
            print(f"  - {f}")
    else:
        print("\nNo phishing indicators detected.")
    print(f"{'='*70}\n")


def main():
    parser = argparse.ArgumentParser(description="Analyze raw email headers for phishing indicators.")
    parser.add_argument("--file", required=True, help="Path to a text file containing raw email headers")
    args = parser.parse_args()

    path = Path(args.file)
    if not path.exists():
        print(f"Error: file not found: {path}", file=sys.stderr)
        sys.exit(1)

    raw = path.read_text(encoding="utf-8", errors="ignore")
    headers = parse_headers(raw)
    result = analyze(headers)
    print_report(result)


if __name__ == "__main__":
    main()
