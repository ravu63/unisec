"""Following links: far enough to find what is hidden, never to a place that was not authorised."""
import http.server

import pytest
from conftest import serve
from sqlalchemy import select

from unisec import db, engine, service
from unisec.scanners import web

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


def echo(path):
    return web.unquote(web.unquote(path.partition("=")[2]).replace("+", " "))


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


def crawl(server):
    c = web.Client(server.url)
    return web.Site(c, c.follow(c.url))


def paths(server):
    crawl(server)
    return set(server.asked)


def links(*to):
    return "".join(f'<a href="{x}">x</a>' for x in to)


def test_finds_what_the_start_page_does_not_show(start):
    s = start({"/": links("/a"), "/a": links("b?x=1"), "/b": links("/login", "/c?q=1", "/gone"), "/c": echo,
               "/login": ("<form>", {"Set-Cookie": "session=topsecret", "Content-Security-Policy": ""})})
    found, checks = engine.run_checks("web", s.url)
    by = {f.rule_id: f for f in found}
    assert by["web.xss.reflected"].location.endswith("/c?q=")
    assert by["web.header.csp"].evidence == by["web.header.clickjacking"].evidence == "Seen on /login"
    assert "Seen on /login" in by["web.cookie.flags"].evidence
    assert "opened 5 addresses: /, /a, /b, /login, /c. 1 more gave an error" in by["web.pages"].description
    assert "topsecret" not in str(found)
    assert checks["pages"] == checks["input-handling"] == "ok"


def test_leaves_alone_what_may_change_something(start):
    s = start({"/": links("/ok", "/users/5/delete", "/%64elete?id=1", "/%2564elete", "/a?action=add", "/shop/cart", "/moved", "/address", "/x.PDF")
               + '<form action="/post" method="post"><input name="a"></form>',
               "/ok": '<form action="/find"><input name="q"></form>', "/moved": ("", {"Location": "/logout"})})
    assert paths(s) == {"/", "/ok", "/moved", "/address"}
    engine.run_checks("web", s.url)
    assert not [p for p in s.asked if p.startswith(("/find", "/post", "/logout"))]


def test_stays_on_the_authorised_site(start):
    other = start({"/": "x"})
    s = start({"/app/": links("in", "/", "/app2", "/app/../up", other.url, "//example.invalid/", "http://user@127.0.0.1/", "http://127.0.0.1:x/",
                              "https://127.0.0.1/", "/app/%2e%2e/up", "/app/a\\..\\up", "javascript:alert(1)", "mailto:a@example.com", "http://[", "/app/away"),
               "/app/in": "x", "/app/away": ("", {"Location": other.url})}, "/app/")
    assert paths(s) == {"/app/", "/app/in", "/app/away"}
    assert not other.asked


def test_base_and_foreign_letters(start):
    s = start({"/": '<base href="/docs/">' + links("\u00fcber uns?q=a b", "two#part", "two"), "/docs/two": "x"})
    assert paths(s) == {"/", "/docs/%C3%BCber%20uns?q=a%20b", "/docs/two"}


def test_never_ends(start, monkeypatch):
    s = start({f"/day/{i}": links(f"/day/{i + 1}") for i in range(50)} | {"/": links("/day/0")})
    assert len(paths(s)) == 1 + web.MAX_ALIKE  # a calendar is one page
    words = [a + b for a in "ghijklm" for b in "ghijklmnop"]
    s = start({"/": links(*words)} | {"/" + w: "x" for w in words})
    monkeypatch.setattr(web, "MAX_PAGES", 20)
    site = crawl(s)
    assert len(s.asked) == 20
    assert site.missing == ["stopped after 20 pages"]


def test_stops_when_asked_to(start):
    s = start({"/": links("a", "b", "c"), "/a": 429})
    assert crawl(s).missing == ["the site asked to slow down after 1 pages"]
    assert s.asked == ["/", "/a"]


def test_other_host_is_explained(start):
    s = start({"/": ("", {"Location": "https://www.example.invalid/x"})})
    assert "https://www.example.invalid, which is not part" in engine.run_checks("web", s.url)[1]["pages"]


def test_incomplete_crawl_fixes_nothing(start):
    """Otherwise one slow page would close its problems today and report them as new tomorrow."""
    s = start({"/": links("/a"), "/a": links("/c/7?q=1"), "/c/7": echo, "/c/8": echo})
    db.init_db()
    with db.session() as d:
        asset = service.create_asset(d, "test", name="x", kind="web", target=s.url, authorization="Own test server")
        aid = asset.id

    def scan():
        with db.session() as d:
            x = service.create_scan(d, "test", aid)
            sid = x.id
        engine.execute(sid)
        with db.session() as d:
            rows = [f for f in d.scalars(select(db.FindingRow)) if f.rule_id == "web.xss.reflected"]
            return d.get(db.Scan, sid).checks["input-handling"], [f.status for f in rows]

    assert scan() == ("ok", ["open"])
    s.pages["/a"] = 500
    s.pages["/"] = links("/a", "/other?z=1")
    assert scan() == ("partial: 1 pages failed: /a", ["open"])
    s.pages["/a"] = links("/c/8?q=1")  # the same page with other content
    assert scan() == ("ok", ["open"])
    s.pages["/c/8"] = "repaired"
    assert scan()[1] == ["fixed"]
