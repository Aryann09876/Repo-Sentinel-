<div align="center">

# 🛡️ Repo Sentinel

### Secure your code. Before attackers find it.

[![Live demo](https://img.shields.io/badge/Live_demo-Open_Repo_Sentinel-ff6a13?style=for-the-badge)](https://repo-sentinel-dw95.onrender.com)

**https://repo-sentinel-dw95.onrender.com**

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)

</div>

Paste a public GitHub repository URL and get a security report with the exact file and line. The scanned code is never run.

## ✨ Features

| | |
|---|---|
| 🔍 **Code analysis** | Bandit and Semgrep |
| 🔑 **Secret detection** | Pattern checks for keys and passwords |
| 📦 **Dependency advisories** | OSV checks for `requirements.txt` and `package-lock.json` |
| 📊 **Security score** | Severity breakdown and suggested fixes |
| 🗂️ **History and export** | Saved in your browser, export as JSON or PDF |
| 🎨 **Three themes** | Orange and black, cyberpunk, autumn leaves |

## 🚀 How to use

1. Open the [live tool](https://repo-sentinel-dw95.onrender.com).
2. Paste a URL like `https://github.com/owner/repo`.
3. Click **Scan repository** and read the report.

The first visit may be slow if the server is waking up.

## 💻 Run locally

```bash
pip install -r requirements.txt
uvicorn app.main:app
pytest
```

**Render:** build with `pip install -r requirements.txt`, start with `uvicorn app.main:app --host 0.0.0.0 --port $PORT`, health check `/healthz`.

Optional variables: `GITHUB_TOKEN` (higher rate limits), `ALLOW_PRIVATE=1` (only for a server nobody else can reach).

## 🛣️ Not built yet

AI review, login, server database, GitHub OAuth, pull requests and webhooks.

> Findings are leads for manual review. A score of 100 does not prove the code is safe.
