# Repo Sentinel

    pip install -r requirements.txt
    uvicorn app.main:app
    pytest

Render: build `pip install -r requirements.txt`, start `uvicorn app.main:app --host 0.0.0.0 --port $PORT`, health check `/healthz`.

Optional variables: `GITHUB_TOKEN` (higher rate limits), `ALLOW_PRIVATE=1` (only for a server nobody else can reach).

Not built yet: AI review, login, server database, GitHub OAuth, pull requests, webhooks. History lives in the browser.
