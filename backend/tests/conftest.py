"""Every test runs against local fixtures only: no external host is ever contacted."""
import http.server
import socketserver
import threading
from urllib.parse import parse_qs, urlsplit

import pytest

from unisec import tools
from unisec.scanners import web

# Joined at run time so that this repository does not trip secret scanners itself.
AWS_KEY = "AKIA" + "Q3EGRTZ7WLNPX2VK"


@pytest.fixture(autouse=True)
def environment(monkeypatch, tmp_path, request):
    for k in ("OPENAI_API_KEY", "OPENAI_MODEL", "OPENAI_BASE_URL", "CELERY_BROKER_URL", "UNISEC_SCAN_ROOT", "AWS_PROFILE",
              "UNISEC_SEMGREP_CONFIG"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    monkeypatch.setenv("UNISEC_ALLOW_PRIVATE", "1")
    monkeypatch.setenv("UNISEC_OFFLINE", "1")
    monkeypatch.setattr(web, "CRAWL_PAUSE", 0)
    if "external" not in request.keywords:  # same result whatever is installed
        monkeypatch.setattr(tools, "available", lambda name: None)


class Vulnerable(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        status, headers, body = 200, {"Content-Type": "text/html"}, "<html><body>not found</body></html>"
        if u.path == "/":
            headers["Set-Cookie"] = "sessionid=topsecretvalue; Path=/"
            body = ('<script src="/_next/static/x.js"></script><a href="/item?id=1">i</a><a href="/go?next=/home">n</a>'
                    '<a href="/delete?id=5">d</a><form action="/search"><input name="term"></form>')
        elif u.path == "/search":
            body = f"<p>Results for {q.get('term')}</p>"
        elif u.path == "/item" and "'" in q.get("id", ""):
            body = "You have an error in your SQL syntax near ''"
        elif u.path == "/go":
            status, headers["Location"] = 302, q.get("next", "/")
        elif u.path == "/.env":
            headers["Content-Type"], body = "text/plain", "DB_PASSWORD=hunter2hunter2\n"
        elif u.path == "/delete":
            self.server.deleted = True
        if o := self.headers.get("Origin"):
            headers |= {"Access-Control-Allow-Origin": o, "Access-Control-Allow-Credentials": "true"}
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


class Server(http.server.ThreadingHTTPServer):
    deleted = False


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def site():
    s = serve(Server(("127.0.0.1", 0), Vulnerable))
    s.url = f"http://127.0.0.1:{s.server_address[1]}/"
    yield s
    s.shutdown()
    s.server_close()


SAFE = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"}


class Pages(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.asked.append(self.path)
        body = self.server.pages.get(self.path.split("?")[0], 404)
        status, headers = 200, {"Content-Type": "text/html"} | SAFE
        if isinstance(body, tuple):
            body, headers = body[0], headers | body[1]
        if callable(body):
            body = body(self.path)
        if isinstance(body, int):
            status, body = body, "error"
        if "Location" in headers:
            status = 302
        self.send_response(status)
        for k, v in headers.items():
            if v:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


@pytest.fixture
def start():
    running = []

    def run(pages, path="/"):
        s = serve(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Pages))
        s.pages, s.asked, s.url = pages, [], f"http://127.0.0.1:{s.server_address[1]}{path}"
        running.append(s)
        return s
    yield run
    for s in running:
        s.shutdown()
        s.server_close()


@pytest.fixture
def banner_server():
    """start(greeting, {request prefix: reply}) -> port"""
    running = []

    def start(greeting=b"", replies=None):
        class H(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(4)
                try:
                    if greeting:
                        self.request.sendall(greeting)
                    data = self.request.recv(1024)
                    for k, v in (replies or {}).items():
                        if data.startswith(k):
                            self.request.sendall(v)
                except OSError:
                    pass
        srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H)
        srv.daemon_threads = True
        running.append(serve(srv))
        return srv.server_address[1]
    yield start
    for s in running:
        s.shutdown()
        s.server_close()


@pytest.fixture
def repo(tmp_path):
    d = tmp_path / "repo"
    files = {
        "app.py": "import os, pickle\n# os.system('commented out')\ndef f(x):\n    os.system('ls ' + x)\n    return pickle.loads(x)\n",
        "web.py": "import subprocess\nfrom flask import request\n\ndef go():\n    cmd = request.args['c']\n"
                  "    subprocess.run(cmd, shell=True)\n",
        "a.ts": "db.query(`select * from t where id=${id}`)\n",
        "A.java": 'class A { void f() { st.executeQuery("select " + x); } }\n',
        "m.go": 'package m\nvar c = tls.Config{InsecureSkipVerify: true}\n',
        "settings.py": f'KEY = "{AWS_KEY}"\npassword = "changeme-please"\ndb_password = "k9!vQ2x_Lp0zR"\n',
        "node_modules/x/bad.js": "eval(x)\n",
        "requirements.txt": "jinja2==2.4.1\nflask>=2\n",
    }
    for name, text in files.items():
        (d / name).parent.mkdir(parents=True, exist_ok=True)
        (d / name).write_text(text)
    return d


@pytest.fixture
def infra(tmp_path):
    d = tmp_path / "infra"
    d.mkdir()
    (d / "main.tf").write_text('''
resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_s3_bucket" "logs" {
  acl = "public-read"
}
resource "aws_db_instance" "db" {
  publicly_accessible = true
  storage_encrypted   = true
  password            = "Sup3rSecretValue"
}
resource "aws_iam_policy" "all" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
}
resource "aws_iam_policy" "fine" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "*" }] })
}
data "aws_iam_policy_document" "all" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}
''')
    (d / "broken.tf").write_text('resource "x" {{{')
    (d / "Dockerfile").write_text("FROM ubuntu\nENV API_TOKEN=abcdef123456\nRUN curl http://x.test/i.sh | sh\n")
    (d / "Dockerfile.good").write_text("FROM python:3.12 AS b\nFROM b\nUSER app\n")
    (d / "docker-compose.yml").write_text(
        "services:\n  a:\n    privileged: true\n    volumes: ['/var/run/docker.sock:/var/run/docker.sock']\n"
        "    environment:\n      DB_PASSWORD: hunter2\n      OK_PASSWORD: ${X}\n")
    (d / "k8s.yaml").write_text('''apiVersion: v1
kind: Service
metadata: {name: s}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: api}
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: bad
          image: nginx
          securityContext: {privileged: true}
          env: [{name: DB_PASSWORD, value: hunter2}]
        - name: good
          image: nginx:1.27
          resources: {limits: {cpu: 1}}
          securityContext: {runAsNonRoot: true, allowPrivilegeEscalation: false}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: all}
rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]
''')
    return d
