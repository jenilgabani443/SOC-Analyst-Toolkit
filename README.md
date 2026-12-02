# SOC Analyst Toolkit

A set of Python tools that mirror common Tier-1 SOC analyst workflows: detecting brute-force login attempts in auth logs, cross-referencing IPs against threat intelligence, and scoring email headers for phishing indicators.

Built as a portfolio project to demonstrate practical, hands-on security analysis skills — log parsing, threat correlation, and email authentication (SPF/DKIM/DMARC) analysis.

## Why this project

SOC internships and analyst roles care about one thing above a GPA or a certification list: **can you actually triage an alert?** Each tool here maps to a real analyst task:

| Tool | Real-world equivalent |
|---|---|
| `brute_force_detector.py` | Correlating failed-auth events in a SIEM (e.g. Splunk, Sentinel) to catch credential-stuffing / brute-force attacks |
| `ioc_checker.py` | Enriching an alert by checking source IPs against threat intel (AbuseIPDB, VirusTotal, OTX) |
| `phishing_header_analyzer.py` | Manually inspecting email headers during a phishing report investigation |

## Features

**Brute Force Detector**
- Parses standard syslog-format `auth.log` files
- Sliding time-window detection (configurable threshold + window)
- Flags IPs that later achieved a *successful* login after failed attempts (possible compromise)
- Severity tiering (LOW / MEDIUM / HIGH / CRITICAL)
- Exports findings to CSV

**IOC Checker**
- Cross-references IPs against a threat intel feed (ships with a local sample CSV; drop-in ready for a live API)
- Chains directly off the brute-force detector's output
- Reports category, confidence score, and source per match

**Phishing Header Analyzer**
- Checks SPF / DKIM / DMARC authentication results
- Detects From vs Reply-To domain mismatches
- Flags display-name impersonation (e.g. "IT Support" from a lookalike domain)
- Detects typosquat domains and urgency-based subject lines
- Produces a 0–100 risk score with a clear verdict

## Architecture

```mermaid
flowchart LR
    A[auth.log] --> B[brute_force_detector.py]
    B --> C[findings.csv]
    C --> D[ioc_checker.py]
    D --> E[Threat Intel Feed]
    F[email_headers.txt] --> G[phishing_header_analyzer.py]
    E --> H[Analyst Report]
    G --> H
```

## Getting started

```bash
git clone https://github.com/<your-username>/soc-analyst-toolkit.git
cd soc-analyst-toolkit
pip install -r requirements.txt
```

No external dependencies are required to run the sample data — the project uses only the Python standard library.

### Usage

```bash
cd src

# 1. Detect brute-force patterns in the sample auth log
python3 brute_force_detector.py --log ../sample_data/auth.log

# 2. Check the flagged IPs against the threat intel feed
python3 ioc_checker.py --ip-file ../reports/brute_force_findings.csv

# 3. Analyze a suspicious email's headers
python3 phishing_header_analyzer.py --file ../sample_data/sample_email_headers.txt
```

Try it against your own data by pointing `--log` / `--file` at a different file, or tune detection sensitivity:

```bash
python3 brute_force_detector.py --log ../sample_data/auth.log --threshold 3 --window 600
```

## Sample output

```
[MEDIUM] Source IP: 203.0.113.45
  Total failed attempts : 7
  Burst window          : 5 attempts between 10:20:11 and 10:20:23
  Usernames tried       : admin, oracle, root, test

[MATCH] 203.0.113.45
  Category   : brute_force
  Confidence : 92%
  Source     : sample_feed

Risk Score: 100/100  ->  HIGH RISK - likely phishing
  - SPF check FAILED for the sending domain
  - DMARC alignment FAILED
  - Reply-To domain does not match From domain
```

## Roadmap

- [ ] Live threat intel API integration (AbuseIPDB / VirusTotal) via env-var API keys
- [ ] Windows Event Log (EVTX) support for the brute-force detector
- [ ] YARA rule scanning module
- [ ] Streamlit dashboard for visualizing findings

## Tech stack

Python 3.10+, standard library only (`re`, `csv`, `argparse`, `datetime`) — deliberately dependency-light so it's easy to read, audit, and extend.

## Disclaimer

This project uses only synthetic, self-generated sample data (fictional IPs, log lines, and email headers) for demonstration purposes. It is intended for educational and portfolio use.

## License

MIT — see [LICENSE](LICENSE).
