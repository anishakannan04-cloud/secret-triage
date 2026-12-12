#!/usr/bin/env python3
"""secret-triage: scan git history for secrets, check if live, rank by risk."""
import argparse, json, re, subprocess, urllib.request, urllib.error

PATTERNS = {
    "github_token":   (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), 3),
    "aws_access_key": (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 3),
    "slack_token":    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), 2),
    "private_key":    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), 3),
}

def git(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, capture_output=True,
                          text=True, errors="replace").stdout

def scan(repo):
    out = git(repo, "log", "-p", "--all", "-U0", "--no-color", "--format=COMMIT:%H")
    commit = path = None
    found = {}
    for line in out.splitlines():
        if line.startswith("COMMIT:"):
            commit = line[7:]
        elif line.startswith("+++ b/"):
            path = line[6:]
        elif line.startswith("+") and not line.startswith("+++"):
            for name, (rx, base) in PATTERNS.items():
                for m in rx.finditer(line):
                    found[(name, m.group())] = {
                        "type": name, "secret": m.group(), "base": base,
                        "commit": commit[:8], "file": path,
                    }
    return list(found.values())

def http(url, headers, data=None):
    req = urllib.request.Request(url, headers=headers, data=data)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception:
        return None, ""

def check_github(tok):
    s, _ = http("https://api.github.com/user",
                {"Authorization": f"Bearer {tok}", "User-Agent": "secret-triage"})
    return "live" if s == 200 else "revoked" if s == 401 else "unknown"

def check_slack(tok):
    s, body = http("https://slack.com/api/auth.test",
                   {"Authorization": f"Bearer {tok}"}, data=b"")
    if s != 200:
        return "unknown"
    return "live" if json.loads(body).get("ok") else "revoked"

CHECKERS = {"github_token": check_github, "slack_token": check_slack}
LIVE_BONUS = {"live": 5, "unknown": 0, "unverified": 0, "revoked": -2}

def triage(repo, findings, verify):
    for f in findings:
        chk = CHECKERS.get(f["type"])
        f["status"] = chk(f["secret"]) if (verify and chk) else "unverified"
        f["in_head"] = subprocess.run(
            ["git", "grep", "-qF", "--", f["secret"], "HEAD"], cwd=repo
        ).returncode == 0
        f["score"] = f["base"] + LIVE_BONUS[f["status"]] + (1 if f["in_head"] else 0)
        f["level"] = "CRITICAL" if f["score"] >= 8 else "HIGH" if f["score"] >= 5 else "LOW"
        f["secret"] = f["secret"][:4] + "..." + f["secret"][-4:]
    return sorted(findings, key=lambda f: -f["score"])

def main():
    ap = argparse.ArgumentParser(description="Triage leaked secrets in git history")
    ap.add_argument("repo")
    ap.add_argument("--verify", action="store_true",
                    help="call provider APIs to test if tokens are live")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    results = triage(a.repo, scan(a.repo), a.verify)
    if a.json:
        print(json.dumps(results, indent=2))
    else:
        print(f"{'LEVEL':<9}{'TYPE':<16}{'STATUS':<12}{'HEAD':<6}{'COMMIT':<10}FILE")
        for f in results:
            print(f"{f['level']:<9}{f['type']:<16}{f['status']:<12}"
                  f"{str(f['in_head']):<6}{f['commit']:<10}{f['file']}")
        print(f"\n{len(results)} unique secret(s) found.")

if __name__ == "__main__":
    main()