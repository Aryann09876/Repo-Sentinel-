#!/usr/bin/env python3
"""Repo Sentinel: scan a public GitHub repo for security issues. Never runs the target's code."""
import argparse, json, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path
import requests

URL_RE = re.compile(r"https://github\.com/[\w.-]+/[\w.-]+?(\.git)?/?")
SECRETS = {
    "AWS access key": r"AKIA[0-9A-Z]{16}",
    "GitHub token": r"gh[pousr]_[A-Za-z0-9]{36,}",
    "Google API key": r"AIza[0-9A-Za-z_\-]{35}",
    "Private key": r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----",
    "Hardcoded password": r"(?i)(?:password|passwd|secret|api_key)\s*[:=]\s*['\"][^'\"\s]{6,}['\"]",
}
MAX_BYTES = 1_000_000

def clone(url, dest):
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    subprocess.run(["git", "-c", "core.symlinks=false", "clone", "--depth", "1", "--", url, dest],
                   check=True, env=env, timeout=180)

def files(root):
    for p in Path(root).rglob("*"):
        if ".git" not in p.parts and p.is_file() and not p.is_symlink() and p.stat().st_size <= MAX_BYTES:
            yield p

def scan_secrets(root):
    for p in files(root):
        for n, line in enumerate(p.read_text(errors="ignore").splitlines(), 1):
            for name, pattern in SECRETS.items():
                if re.search(pattern, line):
                    yield {"type": "secret", "severity": "HIGH", "title": name,
                           "location": f"{p.relative_to(root)}:{n}"}

def dependencies(root):
    for p in files(root):
        rel = str(p.relative_to(root))
        if p.name == "requirements.txt":
            for line in p.read_text(errors="ignore").splitlines():
                m = re.match(r"\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*==\s*([\w.]+)", line)
                if m:
                    yield "PyPI", m[1], m[2], rel
        elif p.name == "package-lock.json":
            try:
                data = json.loads(p.read_text(errors="ignore"))
            except ValueError:
                continue
            for key, info in data.get("packages", {}).items():
                if "node_modules/" in key and "version" in info:
                    yield "npm", key.split("node_modules/")[-1], info["version"], rel

def scan_dependencies(root):
    deps = sorted(set(dependencies(root)))
    for i in range(0, len(deps), 500):
        batch = deps[i:i + 500]
        queries = [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v, _ in batch]
        r = requests.post("https://api.osv.dev/v1/querybatch", json={"queries": queries}, timeout=60)
        r.raise_for_status()
        for (_, name, version, rel), res in zip(batch, r.json()["results"]):
            ids = [v["id"] for v in res.get("vulns", [])]
            if ids:
                yield {"type": "dependency", "severity": "HIGH",
                       "title": f"{name} {version}: {', '.join(ids[:5])}", "location": rel}

def scan_code(root):
    if not shutil.which("semgrep"):
        raise RuntimeError("semgrep not installed")
    out = subprocess.run(["semgrep", "scan", "--config", "p/default", "--json", "--metrics=off",
                          "--disable-nosem", "."], cwd=root, capture_output=True, text=True, timeout=600)
    if out.returncode != 0:
        raise RuntimeError(f"semgrep failed: {out.stderr[-300:]}")
    for r in json.loads(out.stdout)["results"]:
        yield {"type": "code", "severity": r["extra"]["severity"], "title": r["extra"]["message"],
               "location": f"{r['path']}:{r['start']['line']}"}

def report(url, findings, errors):
    lines = [f"# Security report: {url}", "", f"Findings: {len(findings)}", ""]
    lines += [f"- **{f['severity']}** ({f['type']}) {f['location']}: {f['title']}" for f in findings]
    if errors:
        lines += ["", "## Incomplete checks", *[f"- {e}" for e in errors]]
    return "\n".join(lines) + "\n"

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("url", help="https://github.com/owner/repo")
    ap.add_argument("-o", "--output", default="report.md")
    args = ap.parse_args()
    if not URL_RE.fullmatch(args.url):
        sys.exit("Only https://github.com/owner/repo URLs are allowed.")
    findings, errors = [], []
    with tempfile.TemporaryDirectory() as tmp:
        clone(args.url, tmp)
        for scan in (scan_secrets, scan_dependencies, scan_code):
            try:
                findings.extend(scan(tmp))
            except Exception as e:
                errors.append(f"{scan.__name__}: {e}")
    Path(args.output).write_text(report(args.url, findings, errors), encoding="utf-8")
    print(f"{len(findings)} findings, {len(errors)} failed checks. See {args.output}")

if __name__ == "__main__":
    main()
