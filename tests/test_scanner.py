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
