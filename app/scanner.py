import io, json, os, re, shutil, subprocess, tempfile, zipfile
from pathlib import Path, PurePosixPath
from urllib.parse import quote
import httpx

MAX_ZIP, MAX_FILE, MAX_TOTAL, MAX_FILES = 30_000_000, 500_000, 80_000_000, 3000
SECRETS = [("AWS access key", r"\bAKIA[0-9A-Z]{16}\b"),
           ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
           ("Private key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")]

class ScanError(Exception):
    pass

def parse_url(url):
    m = re.fullmatch(r"https://github\.com/([\w-]+)/([\w.-]+?)(?:\.git)?/?", url.strip())
    if not m or m[2] in (".", ".."):
        raise ScanError("Enter a URL like https://github.com/owner/repo")
    return m[1], m[2]

def check(r):
    if r.status_code >= 400:
        hint = {403: "rate limit or no permission", 404: "repository or branch not found",
                429: "rate limit"}.get(r.status_code, "request failed")
        raise ScanError(f"GitHub {r.status_code}: {hint}")
    return r

def fetch(url, branch):
    owner, repo = parse_url(url)
    token = os.getenv("GITHUB_TOKEN")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    base = f"https://api.github.com/repos/{owner}/{repo}"
    with httpx.Client(headers=headers, follow_redirects=True, timeout=60) as c:
        branch = branch or check(c.get(base)).json()["default_branch"]
        sha = check(c.get(f"{base}/commits/{quote(branch, safe='')}")).json()["sha"]
        data = bytearray()
        with c.stream("GET", f"{base}/zipball/{sha}") as r:
            check(r)
            for chunk in r.iter_bytes():
                data += chunk
                if len(data) > MAX_ZIP:
                    raise ScanError("Repository is over the 30 MB download limit")
    files, skipped, total = {}, 0, 0
    with zipfile.ZipFile(io.BytesIO(bytes(data))) as z:
        for info in z.infolist():
            if info.is_dir():
                continue
            parts = PurePosixPath(info.filename).parts[1:]
            total += info.file_size
            if (not parts or ".." in parts or info.file_size > MAX_FILE
                    or total > MAX_TOTAL or len(files) >= MAX_FILES :
                skipped += 1
                continue
            raw = z.read(info)
            if b"\0" in raw:
                skipped += 1
                continue
            files["/".join(parts)] = raw.decode("utf-8", "replace")
    return f"{owner}/{repo}", branch, sha, files, skipped

def finding(tool, title, severity, path, line, snippet, cwe=""):
    return dict(tool=tool, title=title, severity=severity.upper(), path=path, line=line,
                snippet=snippet.strip()[:300], cwe=cwe, status="Needs manual review")

def scan_secrets(files):
    return [finding("secrets", name, "HIGH", p, n, re.sub(rx, "[REDACTED]", line), "CWE-798")
            for p, text in files.items() for n, line in enumerate(text.split("\n"), 1)
            for name, rx in SECRETS if re.search(rx, line)]

def run_tool(name, args, root, convert, files):
    if not shutil.which(name):
        return [], "not installed"
    try:
        env = {"PATH": os.environ["PATH"], "HOME": root}  # no app secrets
        p = subprocess.run([name, *args], cwd=root, env=env, capture_output=True, text=True, timeout=240)
        out = json.loads(p.stdout)
        found = [convert(x) for x in out["results"]]
    except Exception as e:
        return [], f"failed: {type(e).__name__}"
    for f in found:
        lines = files.get(f["path"], "").split("\n")
        f["snippet"] = lines[f["line"] - 1].strip()[:300] if 0 < f["line"] <= len(lines) else ""
        for _, rx in SECRETS:
            f["snippet"] = re.sub(rx, "[REDACTED]", f["snippet"])
    errors = len(out.get("errors", []))
    return found, f"completed with {errors} errors" if errors else "completed"

def scan_code(files):
    with tempfile.TemporaryDirectory() as root:
        for path, text in files.items():
            if PurePosixPath(path).name in (".bandit", ".semgrepignore"):
                continue  # repo must not configure the scanners
            dest = Path(root, path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(text, encoding="utf-8")
        b, bs = run_tool("bandit", ["-r", ".", "-f", "json", "-q"], root, lambda x: finding(
            "bandit", x["issue_text"], x["issue_severity"], x["filename"].removeprefix("./"),
            x["line_number"], "", f"CWE-{x.get('issue_cwe', {}).get('id', '?')}"), files)
        s, ss = run_tool("semgrep", ["scan", "--config", "p/security-audit", "--json", "."], root,
            lambda x: finding("semgrep", x["extra"]["message"], x["extra"]["severity"], x["path"],
            x["start"]["line"], "", ", ".join(x["extra"].get("metadata", {}).get("cwe", []))), files)
    return b + s, {"bandit": bs, "semgrep": ss}

def scan_dependencies(files):
    deps = []
    for path, text in files.items():
        if PurePosixPath(path).name == "requirements.txt":
            for n, line in enumerate(text.split("\n"), 1):
                if m := re.match(r"\s*([\w.-]+)(?:\[.*?\])?==([\w.!+-]+)", line):
                    deps.append((path, n, line, m[1], m[2]))
    if not deps:
        return [], "no pinned requirements.txt entries"
    found = []
    try:
        for i in range(0, len(deps), 500):
            chunk = deps[i:i + 500]
            q = [{"package": {"name": d[3], "ecosystem": "PyPI"}, "version": d[4]} for d in chunk]
            r = httpx.post("https://api.osv.dev/v1/querybatch", json={"queries": q}, timeout=60)
            r.raise_for_status()
            for (path, n, line, *_), res in zip(chunk, r.json()["results"]):
                found += [finding("osv", f"Known advisory {¾['id']}", "UNKNOWN", path, n, line)
                          for v in res.get("vulns", [])]
    except httpx.HTTPError as e:
        return found, f"failed: {type(e).__name__}"
    return found, "completed"

def scan(url, branch=None):
    repo, branch, sha, files, skipped = fetch(url, branch)
    code, status = scan_code(files)
    deps, status["osv"] = scan_dependencies(files)
    status["secrets"] = "completed"
    return dict(repo=repo, branch=branch, commit=sha, files=len(files), skipped=skipped,
                scanners=status, findings=scan_secrets(files) + code + deps)
