import pytest
from app.scanner import ScanError, parse_url, scan_secrets

def test_url():
    assert parse_url("https://github.com/a/b.git") == ("a", "b")
    with pytest.raises(ScanError):
        parse_url("https://evil.example/a/b")

def test_secret_is_located_and_masked():
    key = "AKIA" + "A" * 16
    [f] = scan_secrets({"x.py": f"a = 1\nk = '{key}'"})
    assert f["line"] == 2 and key not in f["snippet"]

def test_api_health_and_bad_url():
    from fastapi.testclient import TestClient
    from app.main import app
    c = TestClient(app)
    assert c.get("/healthz").status_code == 200
    assert c.post("/api/scans", json={"url": "https://evil.example/a/b"}).status_code == 400

def test_empty_repo(monkeypatch):
    from app import scanner
    monkeypatch.setattr(scanner, "fetch", lambda *a: ("a/b", "main", "0" * 40, {}, 0))
    assert scanner.scan("x")["findings"] == []
