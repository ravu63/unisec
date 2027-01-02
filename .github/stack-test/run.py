"""Starts every kind of scan through the dashboard's address, so the API, the queue and the worker all take part.

Standard library only. Runs on the CI machine, next to the stack from docker-compose.yml and compose.yml.
"""
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = "http://127.0.0.1:3000/api"
LIMIT = 35 * 60
FILES = Path(__file__).parent / "files"
NOTE = "Test target started by this job"

# Written here and not stored in the repository, so that nobody's scanner reports them there.
FIXTURES = {
    "code/app.py": "import os\nfrom flask import request\n\ndef ping():\n    os.system('ping ' + request.args['host'])\n\ndef show():\n    return open(request.args['file']).read()\n",
    "code/settings.py": f'aws_key = "AKIA{"Q3EGRV7TNBXWZ2LM"}"\n',
    "code/requirements.txt": "jinja2==2.10\n",
    "infra/main.tf": 'resource "aws_security_group" "web" {\n  ingress {\n    from_port   = 22\n    to_port     = 22\n'
                     '    protocol    = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n',
    "infra/Dockerfile": "FROM python:latest\nCMD [\"python\"]\n",
    "infra/pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata: {name: bad}\nspec:\n  containers:\n    - name: bad\n"
                      "      image: nginx\n      securityContext: {privileged: true}\n",
}

# kind, target, ports, checks that must end as "ok", rules that must be found (a prefix is enough)
SCANS = [
    ("web", "http://target:8080/", None, {"headers", "exposed-files", "pages", "input-handling", "api", "nuclei"},
     {"web.exposed", "web.xss.reflected", "web.cookie.flags", "web.api.no-login", "nuclei.git-config"}),
    ("network", "target", "8080", {"ports", "exposure", "cve", "attack-data"},
     {"network.port.open", "cve.CVE-2021-23017"}),
    ("network", "redis", "6379", {"ports", "exposure", "configuration"}, {"network.noauth.redis"}),
    ("code", "/scan/code", None, {"code-patterns", "secrets", "history", "dependencies", "components", "semgrep", "gitleaks"},
     {"code.py.shell", "dependency.GHSA", "semgrep.python-request-to-path", "history.secret"}),
    ("cloud", "/scan/infra", None, {"terraform", "docker", "kubernetes", "checkov"},
     {"cloud.tf.ingress", "cloud.k8s.privileged", "checkov."}),
    ("cloud", "image:nginx:1.25.0", None, {"system-age", "components"}, {"image.system", "image.package.CVE-"}),
]
session = ""


def call(path, body=None, method=None):
    global session
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data, {"Content-Type": "application/json", "Cookie": session},
                                 method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            # by hand: cookie jars rightly refuse to return a Secure cookie over plain HTTP
            session = (r.headers.get("Set-Cookie") or session).split(";")[0]
            raw = r.read()
    except urllib.error.HTTPError as e:
        sys.exit(f"{path}: HTTP {e.code} {e.read().decode()[:300]}")
    return json.loads(raw) if raw.startswith((b"{", b"[")) else raw


def automatic_scan(asset):
    """The schedule starts a scan without anybody asking. The clock is turned forward in the database."""
    call(f"/assets/{asset}/schedule", {"every": "daily"}, "PUT")
    subprocess.run(["docker", "compose", "exec", "-T", "postgres", "psql", "-U", "unisec", "-qc",
                    f"UPDATE assets SET next_scan_at = now() at time zone 'utc' - interval '1 minute' WHERE id = {int(asset)}"], check=True)
    for _ in range(40):
        time.sleep(5)
        mine = [s for s in call(f"/scans?asset_id={asset}") if s["requested_by"] == "schedule"]
        if mine and mine[0]["status"] in ("completed", "failed"):
            print(f"\nautomatic scan: {mine[0]['status']}")
            return [] if mine[0]["status"] == "completed" and len(mine) == 1 else [f"automatic scans: {mine}"]
    return ["the automatic scan did not start"]


def trust_check():
    """A small, honest package, through the queue: the API has no way to the internet of its own."""
    i = call("/trust", {"target": "npm:is-odd@3.0.1", "authorization": NOTE})["id"]
    for _ in range(60):
        time.sleep(5)
        c = call(f"/trust/{i}")
        if c["status"] in ("completed", "failed"):
            print(f"\ntrust check: {c['status']}, {c['result']}, {c['error']}, {(c['details'] or {}).get('checks')}")
            return [] if (c["result"] or "").startswith("no known") and c["details"]["checks"].get("source") == "ok" else [f"trust check: {c['result'] or c['error']}"]
    return ["the trust check did not finish"]


def watched_package():
    """The schedule finds a later version by itself. Again only the worker can reach the registry."""
    call("/watch", {"packages": "npm:is-odd@3.0.0", "authorization": NOTE})
    for _ in range(60):
        time.sleep(5)
        p = call("/watch")["packages"][0]
        if p["checked_at"]:
            print(f"\nwatched package: {p}")
            return [] if p["version"] == "3.0.1" and not p["alert"] and not p["error"] else [f"watched package: {p}"]
    return ["the watched package was not checked"]


def main():
    for name, text in FIXTURES.items():
        (FILES / name).parent.mkdir(parents=True, exist_ok=True)
        (FILES / name).write_text(text)
    # a credential that was committed and then removed
    code = FILES / "code"
    git = ["git", "-C", str(code), "-c", "user.name=ci", "-c", "user.email=ci@example.com"]
    subprocess.run([*git, "init", "-q"], check=True)
    for text in ("db_password = 'k9!vQ2x-removed'\n", "db_password = None\n"):
        (code / "old.py").write_text(text)
        subprocess.run([*git, "add", "-A"], check=True)
        subprocess.run([*git, "commit", "-q", "-m", "x"], check=True)
    password = secrets.token_urlsafe(24)
    subprocess.run(["docker", "compose", "exec", "-T", "-e", "UNISEC_NEW_PASSWORD", "api", "unisec", "user-add", "ci",
                    "--role", "admin"], check=True, env=os.environ | {"UNISEC_NEW_PASSWORD": password})
    call("/login", {"username": "ci", "password": password})

    ids = {}
    for scan in SCANS:
        kind, target, ports, *_ = scan
        asset = call("/assets", {"kind": kind, "target": target, "ports": ports, "authorization": NOTE})
        ids[call("/scans", {"asset_id": asset["id"]})["id"]] = scan
        if target == "redis":
            quick = asset["id"]
        if target == "/scan/code":
            code_asset = asset["id"]

    problems, start = [], time.time()
    while ids and time.time() - start < LIMIT:
        for i in list(ids):
            s = call(f"/scans/{i}")
            if s["status"] in ("queued", "running"):
                continue
            kind, target, _, need, rules = ids.pop(i)
            items = call(f"/findings?scan_id={i}&limit=200")["items"]
            found = {f["rule_id"] for f in items}
            print(f"\n{kind} {target}: {s['status']} after {time.time() - start:.0f} s, {s['finding_count']} findings")
            for name, result in s["checks"].items():
                print(f"  {name}: {result}")
            print("  " + ", ".join(sorted(found)), flush=True)
            problems += [f"{kind} {target}: {c} ended as {s['checks'].get(c)}" for c in sorted(need) if s["checks"].get(c) != "ok"]
            if target == "target" and not items[0]["exploited"]:
                problems.append("the flaw that attackers use is not listed first")
            problems += [f"{kind} {target}: no finding {r}" for r in sorted(rules) if not any(f.startswith(r) for f in found)]
        time.sleep(5)
    problems += [f"scan {i} of {s[1]} did not finish" for i, s in ids.items()]

    problems += automatic_scan(quick)
    problems += trust_check()
    problems += watched_package()
    log = subprocess.run(["docker", "compose", "logs", "target"], check=True, capture_output=True, text=True).stdout
    problems += [f"the web scan sent something other than a read: {line}" for line in log.splitlines()
                 if "NOT A READ" in line and "OPTIONS" not in line][:20]

    parts = {(c["name"], str(c.get("licenses"))) for c in call(f"/assets/{code_asset}/components")["components"]}
    print("\ncomponents:", parts)
    if not any(name == "jinja2" and "BSD" in licence for name, licence in parts):
        problems.append("the list of packages lacks jinja2 or its licence")
    trend, now = call("/trend"), call("/summary")["open"]
    today = trend["days"][-1]
    if any(today[s] != now[s] for s in ("critical", "high", "medium", "low")):
        problems.append(f"the chart says {today}, the overview {now}")
    if not call("/report?fmt=pdf").startswith(b"%PDF"):
        problems.append("the PDF report is not a PDF")
    if problems:
        sys.exit("\nFAILED\n" + "\n".join(problems))
    print("\nAll scans went through the API and the queue and found what they should.")


main()
