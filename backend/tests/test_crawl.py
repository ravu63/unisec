"""Following links: far enough to find what is hidden, never to a place that was not authorised."""
import pytest
from sqlalchemy import select

from unisec import db, engine, service
from unisec.scanners import web


def echo(path):
    return web.unquote(web.unquote(path.partition("=")[2]).replace("+", " "))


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


@pytest.mark.parametrize("path", [
    "admin/clear-cache", "admin/clearCache", "cache-clear", "send-invite/5", "jobs/run-backup", "purge-all", "users/5/ban", "wipe", "restart-server", "refund/3",
    "api/sendMail", "deleteAll", "x?do=publish", "post/7/mark-read"])
def test_actions_are_left_alone(path):
    assert web.RISKY.search(path)


@pytest.mark.parametrize("path", ["about", "blog/how-to-start-a-garden", "running-shoes", "banner", "movement", "products/blocks", "closest-shop", "Started", "starters"])
def test_ordinary_pages_are_opened(path):
    assert not web.RISKY.search(path)


def statuses(aid):
    with db.session() as d:
        sid = service.create_scan(d, "test", aid).id
    engine.execute(sid)
    with db.session() as d:
        return d.get(db.Scan, sid).checks, {(f.rule_id, f.status) for f in d.scalars(select(db.FindingRow)) if f.severity != "info"}


@pytest.mark.parametrize("code", [503, 429, 500])
def test_outage_is_not_a_repair(start, code):
    s = start({"/": links("/login", "/s?q=1"), "/login": ("x", {"Content-Security-Policy": ""}), "/s": echo, "/.env": "A_KEY=1\n",
               "/openapi.json": ('{"openapi": "3.0.0", "security": [{"k": []}], "paths": {"/a": {"get": {}}}}', {"Content-Type": "application/json"}),
               "/a": ('{"a": 1}', {"Content-Type": "application/json"})})
    db.init_db()
    with db.session() as d:
        aid = service.create_asset(d, "test", name="x", kind="web", target=s.url, authorization="Own test server").id
    _, before = statuses(aid)
    assert {("web.api.no-login", "open"), ("web.header.csp", "open"), ("web.xss.reflected", "open"), ("web.exposed", "open")} <= before
    good = dict(s.pages)
    s.pages["/"] = code  # only the start page
    assert statuses(aid)[1] == before
    s.pages.update(good)
    s.pages["/a"] = code  # only the API
    checks, now = statuses(aid)
    assert now == before
    assert checks["api"].startswith("partial")
    if code != 500:  # a 500 for a single file is an answer
        s.pages.update(good)
        for p in ("/s", "/.env"):
            s.pages[p] = code
        assert statuses(aid)[1] == before
    s.pages.update(good)
    s.pages["/a"] = 401  # and a real repair still counts
    assert ("web.api.no-login", "fixed") in statuses(aid)[1]
