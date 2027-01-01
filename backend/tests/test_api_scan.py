"""Scanning an API by its own description."""
import json
import time

import yaml
from sqlalchemy import select

from unisec import db, engine, service
from unisec.scanners import api, web

LOGIN = [{"key": []}]


def op(security=None, params=(), **kw):
    return {"get": {"parameters": list(params), "responses": {}} | ({"security": security} if security is not None else {}) | kw}


def param(name, place="query", **kw):
    return {"name": name, "in": place, "schema": {"type": "string"}} | kw


def answer(value):
    return (json.dumps(value), {"Content-Type": "application/json"})


def scan(server):
    c = web.Client(server.url)
    try:
        found, reason = api.check(c, web.Site(c, c.follow(c.url))), ""
    except api.CheckPartial as e:
        found, reason = e.findings, str(e)
    return {(f.rule_id, f.location.removeprefix(server.url)): f for f in found}, reason


def test_weak_api(start):
    spec = {"openapi": "3.0.0", "servers": [{"url": "/v1"}], "security": LOGIN, "paths": {
        "/users/{id}": op(params=[{"$ref": "#/components/parameters/id"}]),
        "/orders": op(), "/refused": op(), "/hidden": op(), "/health": op(security=[]), "/optional": op(security=[{}, *LOGIN]),
        "/people": op(security=[]), "/keys": op(security=[]),
        "/search": op(security=[], params=[param("q"), param("purge")]),
        "/crash": op(security=[]),
        "/tasks": {"post": {}, "delete": {}}},
        "components": {"parameters": {"id": param("id", "path", required=True, example=7)}}}
    s = start({"/": "x", "/openapi.json": answer(spec),
               "/v1/users/7": answer({"id": 7, "email": "ana@example.com", "password_hash": "$2b$topsecret", "phone": None}),
               "/v1/orders": answer([{"id": 1}]), "/v1/refused": answer({"error": "log in first"}), "/v1/hidden": 401,
               "/v1/health": answer({"status": "up"}), "/v1/optional": answer({"a": 1}),
               "/v1/people": answer([{"Email": "topsecret@example.com"}]), "/v1/keys": answer({"apiKey": "topsecret"}),
               "/v1/search": lambda p: "SQLSTATE[42000] near" if "%27" in p else "[]",
               "/v1/crash": "Traceback (most recent call last): File topsecret"})
    found, reason = scan(s)
    assert {k: f.severity for k, f in found.items()} == {
        ("web.api.no-login", "v1/users/{id}"): "high", ("web.api.no-login", "v1/orders"): "medium",
        ("web.api.open-data", "v1/people"): "medium", ("web.api.open-data", "v1/keys"): "high",
        ("web.sqli.error", "v1/search?q="): "high", ("web.api.error-details", "v1/crash"): "low",
        ("web.api.checked", "openapi.json"): "info"}
    assert "email" in found["web.api.no-login", "v1/users/{id}"].evidence
    assert "1 asked for a login: /v1/hidden." in found["web.api.checked", "openapi.json"].description
    assert not reason
    assert "topsecret" not in str(found)
    assert not [p for p in s.asked if "purge" in p or "tasks" in p]


def test_leaves_alone_what_may_change_something(start):
    spec = {"swagger": "2.0", "basePath": "/api", "paths": {
        "/orders/{id}/cancel": op(), "/jobs": op(operationId="deleteOldJobs"), "/run/{what}": op(), "/do/{what}": op(params=[param("what", "path", example="delete")]),
        "/tenant": op(params=[param("X-Tenant", "header", required=True)]), "/up/{f}": op(params=[param("f", "path", example="../../secret")]),
        "/payments": op()}}
    s = start({"/": "x", "/swagger.json": answer(spec), "/api/payments": answer([])})
    found, _ = scan(s)
    assert [p for p in s.asked if p.startswith("/api/") and p not in {"/" + x for x in api.PLACES}] == ["/api/payments"]
    assert "/orders/{id}/cancel" in found["web.api.checked", "swagger.json"].description


def test_other_server_is_not_asked(start):
    other = start({"/x": answer({"email": "a@example.com"})})
    s = start({"/": "x", "/openapi.json": answer({"openapi": "3.1.0", "servers": [{"url": other.url}], "paths": {"/x": op()}})})
    assert "which is not part of this asset" in scan(s)[1]
    assert not other.asked


def test_target_can_be_the_description(start):
    text = yaml.safe_dump({"openapi": "3.0.0", "paths": {"/a": op(security=LOGIN), "/../b": op()}})
    s = start({"/my/desc": (text, {"Content-Type": "text/yaml"}), "/a": answer({"a": 1}), "/my/a": answer({"a": 1})}, "/my/desc")
    assert "not part of this asset" in scan(s)[1]  # it describes "/", the asset is "/my/"
    assert "/a" not in s.asked
    s.pages["/my/desc"] = (text.replace("paths:", "servers: [{url: .}]\npaths:"), {"Content-Type": "text/yaml"})
    assert ("web.api.no-login", "a") in {(r, loc.removeprefix("my/").rpartition("/")[2]) for r, loc in scan(s)[0]}
    assert "/b" not in s.asked


def test_broken_descriptions(start):
    loop = {"$ref": "#/components/parameters/a"}
    for text in ('{"openapi": "3.0.0", "paths": []}', "openapi: [", '{"openapi": ' + "[" * 100000, "openapi: &a [*a]\npaths: 3", "how to use openapi: read"):
        assert api.parse(text) is None
    spec = {"openapi": 3, "servers": "x", "security": "x", "components": {"parameters": {"a": loop}},
            "paths": {"/a": op(params=[loop, None, 5]), "/b": None, "/c": {"get": []}, "/d": op(security=[None]), "x-note": op(), "/{e}/{f": op()}}
    s = start({"/": "x", "/openapi.json": answer(spec), "/a": answer({"a": 1})})
    assert ("web.api.checked", "openapi.json") in scan(s)[0]


def test_limits(start, monkeypatch):
    monkeypatch.setattr(api, "MAX_CALLS", 5)
    monkeypatch.setattr(api, "MAX_PROBES", 3)
    spec = {"openapi": "3.0.0", "paths": {f"/a{x}": op(params=[param("q")]) for x in "bcdefghij"}}
    s = start({"/": "x", "/openapi.json": answer(spec)})
    assert scan(s)[1] == "checked 5 of 9 API addresses; tested 3 API parameters and stopped"
    assert len([p for p in s.asked if p.startswith("/a") and p.split("?")[0] in {f"/a{x}" for x in "bcdefghij"}]) == 8
    s.pages["/ac"] = 429
    assert scan(s)[1] == "the site asked to slow down at API address 2 of 9"


def test_repaired_address_is_closed(start):
    s = start({"/": "x", "/openapi.json": answer({"openapi": "3.0.0", "security": LOGIN, "paths": {"/a": op()}}), "/a": answer({"a": 1})})
    db.init_db()
    with db.session() as d:
        aid = service.create_asset(d, "test", name="x", kind="web", target=s.url, authorization="Own test server").id

    def status():
        with db.session() as d:
            sid = service.create_scan(d, "test", aid).id
        engine.execute(sid)
        with db.session() as d:
            return d.get(db.Scan, sid).checks["api"], [f.status for f in d.scalars(select(db.FindingRow)) if f.rule_id == "web.api.no-login"]
    assert status() == ("ok", ["open"])
    s.pages["/a"] = 401
    assert status() == ("ok", ["fixed"])


def test_one_silent_place_does_not_end_the_check(start, monkeypatch):
    s = start({"/": "x", "/openapi.json": answer({"openapi": "3.0.0", "security": LOGIN, "paths": {"/a": op()}}), "/a": answer({"a": 1})})
    get = web.Client.get

    def drops(self, url, *a, **kw):
        if url.endswith(("/v3/api-docs", "/swagger.yaml")):
            raise ConnectionResetError
        return get(self, url, *a, **kw)
    monkeypatch.setattr(web.Client, "get", drops)
    found, reason = scan(s)
    assert ("web.api.no-login", "a") in found
    assert reason == "2 places where a description could be gave no answer"


def test_few_lines_that_stand_for_billions():
    grow = "".join(f"a{i}: &a{i} [*a{i - 1}, *a{i - 1}]\n" for i in range(1, 60))
    merge = "".join(f"b{i}: &b{i}\n  <<: [*b{i - 1}, *b{i - 1}]\n" for i in range(1, 60))
    head = "openapi: 3\npaths: {}\n"
    began = time.monotonic()
    assert api.parse(head + "a0: &a0 [x, x]\n" + grow) is None
    assert api.parse(head + "b0: &b0 {x: 1, y: 2}\n" + merge)  # the YAML library deals with these
    assert api.parse(head + "a: &a [*a]\n") is None
    assert time.monotonic() - began < 20
    assert api.parse(head + "a: &a {x: 1}\nb: {<<: *a}\nc: *a\n")["b"] == {"x": 1}  # ordinary use stays possible
