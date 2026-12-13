# Sembaruthi Pharmacy Cybersecurity Incident Analysis (JRBA Section 2 — `jrba-cyber-urk24ds3046`)

**Student:** Abhinav Praveen | **Register Number:** `URK24DS3046` | **College Code:** `777`

## Overview

This repository contains a defensive security analysis toolkit built exclusively with the Python standard library (Python 3.10–3.13) and `pytest` for the Sembaruthi Pharmacy incident investigation. It automates authentication and web log triage, MITRE ATT&CK and Sigma-style rule detection with ground-truth evaluation, phishing email forensics and IOC extraction, and CVSS v3.1 configuration risk auditing. All core helpers and analytical modules are verified by an automated `pytest` test suite.

## Setup & Run

Run all commands from the top-level repository folder (`jrba-cyber-urk24ds3046`).

```bash
# 1. Create virtual environment
python -m venv .venv

# 2. Activate virtual environment
# Windows (PowerShell):
.venv\Scripts\Activate.ps1
# Windows (CMD):
.venv\Scripts\activate.bat
# macOS / Linux:
source .venv/bin/activate

# 3. Install test dependency (pytest only)
pip install -r requirements.txt
```

## Commands

| Command | Purpose |
| --- | --- |
| `python triage.py` | Parses `auth.log` and `access.log`, detects compromised SSH logins, writes `out/timeline.csv` |
| `python detections.py` | Runs 6 MITRE ATT&CK detection rules, evaluates brute-force thresholds against `ground_truth.csv`, writes `out/alerts.csv` |
| `python phishing.py` | Analyses `mail1.eml`–`mail4.eml` headers/links/attachments, scores phishing risk, writes defanged IOCs to `out/iocs.csv` |
| `python vulnreview.py` | Audits `sshd_config` and `nginx.conf` with CVSS v3.1 Base Scores, writes `out/risk_register.csv` |
| `python -m pytest -v` | Runs all 22 automated unit tests across `sec_utils`, `triage`, `detections`, `phishing`, and `vulnreview` |

## Repository Layout

- `sec_utils.py` — Shared security utilities (syslog timestamp parsing, RFC 1918 check, IOC defanging, URL domain extraction, Shannon entropy, Levenshtein distance, SHA-256 hex, CVSS v3.1 Roundup, and severity rating)
- `triage.py` — Authentication and Nginx access log parser, compromised login detector, and incident timeline builder
- `detections.py` — Six MITRE ATT&CK detection rules, sliding-window analysis, ground-truth evaluation, and alert exporter
- `phishing.py` — `.eml` email header/HTML/attachment parser, lookalike domain detector, risk scorer, and IOC exporter
- `vulnreview.py` — CVSS v3.1 Base Score calculator, OpenSSH/Nginx configuration auditor, and risk register exporter
- `rules/` — Six Sigma-style YAML detection rules (`T1110.001`, `T1110.003`, `T1078`, `T1136.001`, `T1110.004`, `T1190`)
- `tests/test_sec.py` — Automated `pytest` suite (22 unit and integration tests)
- `.github/workflows/tests.yml` — GitHub Actions CI workflow running `pytest` on Python 3.12
- `data/` & `config/` — Read-only incident evidence logs, `.eml` samples, ground truth CSV, and server configurations
- `out/` — Generated CSV outputs (`timeline.csv`, `alerts.csv`, `iocs.csv`, `risk_register.csv`; git-ignored)
- `INCIDENT_REPORT.md` — Written incident investigation report and remediation recommendations
- `BUGS.md` — Documentation of the 6 bugs diagnosed and fixed in `sec_utils.py`
