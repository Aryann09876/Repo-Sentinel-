import logging, time, uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from .scanner import ScanError, parse_url, scan

logging.basicConfig(level=logging.INFO)
app = FastAPI(title="RepoSentinel AI")
pool = ThreadPoolExecutor(max_workers=1)  # one scan at a time on a small server
jobs, recent = {}, deque()

class ScanRequest(BaseModel):
    url: str = Field(max_length=200)
    branch: str | None = Field(None, max_length=200)

def run(job, req):
    try:
        job["result"] = scan(req.url, req.branch, lambda s: job.update(stage=s))
        job["state"] = "done"
    except ScanError as e:
        job.update(state="failed", error=str(e))
    except httpx.HTTPError:
        job.update(state="failed", error="Could not reach GitHub. Try again.")
    except Exception:
        logging.exception("scan failed")
        job.update(state="failed", error="The scan failed unexpectedly. Check the server logs.")

@app.get("/")
def home():
    return FileResponse(Path(__file__).with_name("index.html"))

@app.get("/healthz")
def health():
    return {"status": "ok"}

@app.post("/api/scans", status_code=202)
async def create_scan(req: ScanRequest):
    try:
        parse_url(req.url)
    except ScanError as e:
        raise HTTPException(400, str(e))
    now = time.time()
    while recent and now - recent[0] > 600:
        recent.popleft()
    if len(recent) >= 20 or sum(j["state"] == "running" for j in jobs.values()) >= 5:
        raise HTTPException(429, "The scanner is busy. Try again in a few minutes.")
    recent.append(now)
    while len(jobs) >= 30:
        jobs.pop(next(iter(jobs)))
    key = uuid.uuid4().hex
    jobs[key] = {"state": "running", "stage": "Queued"}
    pool.submit(run, jobs[key], req)
    return {"id": key}

@app.get("/api/scans/{key}")
async def get_scan(key: str):
    if key not in jobs:
        raise HTTPException(404, "Scan not found. The server may have restarted.")
    return jobs[key]
