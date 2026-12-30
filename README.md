# Repo Sentinel

Scans a public GitHub repo for hardcoded secrets, known-vulnerable dependencies (OSV.dev) and risky code (Semgrep).

## Use
    pip install -r requirements.txt
    python sentinel.py https://github.com/owner/repo

Needs Python 3.9+ and git. The report is saved to report.md.

## Limits
- Findings can be false positives, and a clean report does not prove a repo is safe.
- Dependencies: only == pins in requirements.txt and npm package-lock.json.
- Secrets: current files only (not git history), up to 1 MB each.
