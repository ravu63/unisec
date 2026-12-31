"""A deliberately weak web server for the stack test. Never run it anywhere else."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PAGES = {
    "/": ("text/html", '<html><title>Shop</title><a href="/search?q=shoes">Search</a><a href="/help">Help</a></html>'),
    "/help": ("text/html", '<html><a href="/help/contact">Contact</a><a href="/basket/delete">Empty</a></html>'),
    "/help/contact": ("text/html", "<html>Write to us</html>"),
    "/openapi.json": ("application/json", '{"openapi": "3.0.0", "security": [{"key": []}], "paths": {"/api/users": {"get": {}}}}'),
    "/api/users": ("application/json", '[{"id": 1, "email": "someone@example.com"}]'),
    "/.env": ("text/plain", "DB_HOST=db\nDB_PASSWORD=not-a-real-one\n"),
    "/.git/HEAD": ("text/plain", "ref: refs/heads/main\n"),
    "/.git/config": ("text/plain", "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"),
}


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version = "nginx/1.18.0", ""

    def version_string(self):
        return self.server_version

    def do_GET(self):
        u = urlsplit(self.path)
        kind, body = PAGES.get(u.path, ("text/plain", ""))
        if u.path == "/search":
            kind, body = "text/html", f"<html>Results for {parse_qs(u.query).get('q', [''])[0]}</html>"
        if u.path == "/basket/delete" and self.headers["User-Agent"].startswith("unisec"):
            print("NOT A READ: followed a link that deletes", flush=True)
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", kind)
        if u.path == "/help/contact":  # only a scan that follows links gets here
            self.send_header("Set-Cookie", "session=x")
        self.send_header("Content-Length", str(len(body.encode())))
        self.end_headers()
        if self.command == "GET":
            self.wfile.write(body.encode())

    do_HEAD = do_GET

    def send_error(self, code, *args, **kw):
        if code == 501:  # any method but GET and HEAD; run.py fails when it finds this line
            print("NOT A READ:", self.command, self.path, flush=True)
        super().send_error(code, *args, **kw)

    def log_message(self, *_):
        pass


ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
