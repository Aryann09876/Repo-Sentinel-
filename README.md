<div align="center">

# ⚡ Code-up

### Scan repositories. Understand risks. Improve your code.

[![Live demo](https://img.shields.io/badge/Live_demo-Open_Code--up-ff6a13?style=for-the-badge)](https://repo-sentinel-dw95.onrender.com)

**https://repo-sentinel-dw95.onrender.com**

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)

</div>

Code-up scans a public GitHub repository and creates a security report with file and line references. The scanned code is never executed.

## Features

- Static code analysis with Bandit and Semgrep
- Secret-pattern checks for keys and passwords
- Dependency advisory checks for supported manifest files
- Security score, severity breakdown and suggested fixes
- Browser-based scan history with JSON and PDF export
- Three visual themes: orange and black, cyberpunk, and autumn leaves

## Use Code-up

1. Open the [live app](https://repo-sentinel-dw95.onrender.com).
2. Paste a public GitHub repository URL.
3. Select **Scan repository** and review the findings.

The first visit may take a little longer while the free server wakes up.

## Run locally

```bash
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
pytest
```

## Render deployment

- Build command: `pip install -r requirements.txt`
- Start command: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
- Health check: `/healthz`

Optional environment variables: `GITHUB_TOKEN` for higher GitHub API rate limits. `ALLOW_PRIVATE=1` should only be used on a server that is not publicly reachable.

## Limitations

AI review, login, server-side database storage, GitHub OAuth, automated pull requests and webhooks are not implemented yet.

> Findings are signals for manual review, not proof of vulnerabilities. A score of 100 does not guarantee that code is safe.
