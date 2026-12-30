from pathlib import Path
import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel
from .scanner import ScanError, scan

app = FastAPI(title="RepoSentinel AI")

class ScanRequest(BaseModel):
    url: str
    branch: str | None = None

@app.get("/")
def home():
    return FileResponse(Path(__file__).with_name("index.html"))

@app.post("/api/scans")
def create_scan(req: ScanRequest):
    try:
        return scan(req.url, req.branch)
    except ScanError as e:
        raise HTTPException(400, str(e))
    except httpx.HTTPError:
        raise HTTPException(502, "Could not reach GitHub. Try again.")
