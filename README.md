<div align="center">

# ⚡ Repo-Sentinel

### Scan repositories. Understand risks. Improve your code.

A security scanner for public GitHub repositories, with findings traced to the file and line.

**[Open Repo-Sentinel live app](https://repo-sentinel-dw95.onrender.com)**

[![Live demo](https://img.shields.io/badge/Live_demo-Open_Repo--Sentinel-ff6a13?style=for-the-badge)][live]

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![Semgrep](https://img.shields.io/badge/Semgrep-2F2F4F?logo=semgrep&logoColor=white)
![Bandit](https://img.shields.io/badge/Bandit-F2C94C)

[Features](#-features) • [How it works](#-how-it-works) • [Run locally](#-run-locally) • [Roadmap](#-coming-soon)

</div>

---

## ✨ Features

| | Feature | What you get |
|---|---|---|
| 🔍 | **Static analysis** | Code checks with Bandit and Semgrep |
| 🔑 | **Secret detection** | Flags exposed keys, tokens and passwords, and redacts them in the report |
| 📦 | **Dependency advisories** | Checks pinned `requirements.txt` and `package-lock.json` versions against OSV |
| 📊 | **Security score** | A score out of 100, severity breakdown and suggested fixes |
| 🗂️ | **Scan history** | Saved in your browser, with JSON and PDF export |
| 🎨 | **Three themes** | Orange and black, cyberpunk and autumn leaves |

> 🛡️ The scanned code is **never executed**.

## ⚙️ How it works

```mermaid
flowchart LR
    A[Paste repo URL] --> B[Download from GitHub]
    B --> C[Bandit + Semgrep]
    C --> D[Dependencies + secrets]
    D --> E[Security report]
```

1. Open the [live app][live].
2. Paste a public GitHub repository URL.
3. Select **Scan repository** and review the findings.

*The first visit may take a little longer while the free server wakes up.*

## 🚀 Coming soon

- [ ] 🔀 **Fix pull requests**, opened only after you approve them
- [ ] 🤖 **AI code review** with fix suggestions
- [ ] 🔐 **Sign in with GitHub**
- [ ] 💾 **Cloud scan history** stored in a database
- [ ] 🔔 **Webhooks** for automatic scans

## 💻 Run locally

```bash
git clone https://github.com/Aryann09876/code-up.git
cd code-up
pip install -r requirements.txt
uvicorn app.main:app --port 8000
```

Then open `http://localhost:8000`. Run the tests with `pytest`.

## ☁️ Deploy on Render

| Setting | Value |
|---|---|
| Build command | `pip install -r requirements.txt` |
| Start command | `uvicorn app.main:app --host 0.0.0.0 --port $PORT` |
| Health check | `/healthz` |

Optional environment variables: `GITHUB_TOKEN` raises GitHub API rate limits. Use `ALLOW_PRIVATE=1` only on a server that is not publicly reachable.

## ⚠️ Limitations

- Repository downloads are limited to 30 MB, and large or binary files are skipped.
- Findings are signals for manual review, not proof of vulnerabilities. A score of 100 does not guarantee that code is safe.

---

<div align="center">

Built by [Aryan](https://github.com/Aryann09876) • ⭐ Star the repo if it helps you

</div>

[live]: https://repo-sentinel-dw95.onrender.com
