# RepoSentinel AI (first slice)

    pip install -r requirements.txt
    uvicorn app.main:app --host 127.0.0.1
    pytest

Open http://127.0.0.1:8000. `GITHUB_TOKEN` (optional environment variable) raises rate limits and allows private repos.
Run locally only: there is no login, so anyone who can reach the server can use your token.

Works now: GitHub fetch at a pinned commit, secret patterns, Bandit, Semgrep, OSV for pinned `requirements.txt`.
Not built: login, database, file viewer, AI explanations, fixes, pull requests, analytics.
