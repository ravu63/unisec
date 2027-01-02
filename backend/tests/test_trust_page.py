"""The trust check in the dashboard."""
import pytest
from sqlalchemy import select
from test_platform import client, login  # noqa: F401 - a fixture

from unisec import engine, jobs, service, targets
from unisec.db import Asset, Audit, TrustCheck, session, utcnow
from unisec.schema import CheckSkipped, Finding

NOTE = "Public package that I want to install"


def sign(rule="trust.hidden-code", severity="high", n=0, **kw):
    return Finding(rule_id=rule, title="T", severity=severity, location=f"a{n}.js:1", description="D", remediation="R", evidence="E", **kw)


@pytest.fixture
def answer(monkeypatch):
    """What the check finds. Nothing is contacted."""
    it = {"found": [sign(), sign("trust.overview", "info"), sign("trust.encoded-command", "low")], "checks": {"trust": "ok", "trust-overview": "ok"}, "asked": []}

    def collect(kind, target):
        it["asked"].append((kind, target))
        if isinstance(it["found"], Exception):
            raise it["found"]
        return it["found"], it["checks"]
    monkeypatch.setattr(engine, "collect", collect)
    monkeypatch.setattr(targets, "resolve", lambda host: "203.0.113.1")
    return it


def start(c, target="npm:demo", note=NOTE):
    return c.post("/api/trust", json={"target": target, "authorization": note})


def test_from_start_to_result(client, answer):  # noqa: F811
    r = start(client, " npm:demo ")
    assert r.status_code == 202
    assert answer["asked"] == [("trust", "npm:demo")]
    [listed] = client.get("/api/trust").json()
    assert (listed["status"], listed["result"], listed["authorization_note"]) == ("completed", "points to check", NOTE)
    assert "details" not in listed
    d = client.get(f"/api/trust/{listed['id']}").json()["details"]
    assert [f["rule_id"] for f in d["findings"]] == ["trust.hidden-code", "trust.encoded-command"]
    assert [f["rule_id"] for f in d["overviews"]] == ["trust.overview"]
    assert d["more"] == 0
    with session() as db:
        assert "trust.start" in db.scalars(select(Audit.action)).all()
        assert db.scalars(select(Asset)).all() == []  # it is no asset, and does not count as an open problem
    assert client.delete(f"/api/trust/{listed['id']}").status_code == 200
    assert client.get("/api/trust").json() == []


@pytest.mark.parametrize("target", ["/etc", "C:\\x", "npm:../x", "http://github.com/a/b", "https://user:pw@github.com/a/b", "file:///etc", "ssh://x/y", "image:nginx"])
def test_refused_targets(client, answer, target):  # noqa: F811
    assert start(client, target).status_code == 400
    assert answer["asked"] == []


def test_two_versions_of_a_package(client, answer):  # noqa: F811
    assert start(client, "npm:demo@1.0.0..1.1.0").status_code == 202
    assert start(client, "npm:demo@1.0.0..1.0.0").status_code == 400
    assert answer["asked"] == [("trust", "npm:demo@1.0.0..1.1.0")]


def test_what_is_new_comes_first(client, answer):  # noqa: F811
    answer["found"] = [sign("source.overview", "info"), sign("update.overview", "info"), sign("trust.overview", "info")]
    start(client, "npm:demo@1.0.0..1.1.0")
    shown = client.get("/api/trust/1").json()["details"]["overviews"]
    assert [f["rule_id"] for f in shown] == ["update.overview", "source.overview", "trust.overview"]


def test_private_address_is_refused(client, monkeypatch):  # noqa: F811
    monkeypatch.delenv("UNISEC_ALLOW_PRIVATE", raising=False)
    assert start(client, "https://127.0.0.1/a").status_code == 400


def test_needs_a_reason(client, answer):  # noqa: F811
    assert start(client, note="because").status_code == 400


@pytest.mark.parametrize(("checks", "result"), [({"trust": "error: x"}, "unknown"), ({"trust": "ok", "source": "partial: did not finish: x"}, "unknown"), ({"trust": "ok", "malicious-packages": "error: x"}, "unknown"), ({"trust": "ok", "malicious-packages": "skipped: x"}, "no known")])
def test_unfinished_check_is_no_clean_result(client, answer, checks, result):  # noqa: F811
    answer["found"], answer["checks"] = [], checks
    start(client)
    assert client.get("/api/trust").json()[0]["result"].startswith(result)


@pytest.mark.parametrize("problem", [targets.TargetError("This package does not exist"), CheckSkipped("UNISEC_OFFLINE is set"), ValueError("odd")])
def test_failure_is_told(client, answer, problem):  # noqa: F811
    answer["found"] = problem
    start(client)
    [x] = client.get("/api/trust").json()
    assert (x["status"], x["result"]) == ("failed", None)
    assert str(problem) in x["error"]


def test_many_signs_and_odd_names(client, answer):  # noqa: F811
    answer["found"] = [sign(n=n) for n in range(engine.MAX_SHOWN + 5)] + [sign(severity="critical", n="\u202e\x1b")]
    start(client)
    d = client.get(f"/api/trust/{client.get('/api/trust').json()[0]['id']}").json()["details"]
    assert (len(d["findings"]), d["more"]) == (engine.MAX_SHOWN, 6)
    assert d["findings"][0]["severity"] == "critical"
    assert "\u202e" not in d["findings"][0]["location"]


def test_limits(client, answer, monkeypatch):  # noqa: F811
    monkeypatch.setattr(jobs, "enqueue", lambda *_: True)  # a queue that nobody works on
    assert [start(client, f"npm:a{n}").status_code for n in (1, 1, 2, 3, 4)] == [202, 409, 202, 202, 429]
    lost = client.get("/api/trust").json()[0]["id"]  # its worker or message may be gone: deleting it makes room
    assert client.delete(f"/api/trust/{lost}").status_code == 200
    assert start(client, "npm:a4").status_code == 202
    with session() as db:
        for row in db.scalars(select(TrustCheck)):
            row.created_at = utcnow() - service.STALE * 2
        db.commit()
    assert {x["status"] for x in client.get("/api/trust").json()} == {"failed"}


@pytest.mark.parametrize("deleted", [False, True])
def test_reaped_while_it_runs(client, answer, monkeypatch, deleted):  # noqa: F811
    def collect(kind, target):
        with session() as db:
            [row] = db.scalars(select(TrustCheck))
            row.created_at = utcnow() - service.STALE * 2
            db.commit()
        [x] = client.get("/api/trust").json()
        assert x["status"] == "failed"
        if deleted:
            client.delete(f"/api/trust/{x['id']}")
        return [], {"trust": "ok"}
    monkeypatch.setattr(engine, "collect", collect)
    start(client)
    assert [(x["status"], x["error"]) for x in client.get("/api/trust").json()] == ([] if deleted else [("completed", None)])


@pytest.mark.parametrize("body", [{"target": "npm:\0x"}, {"note": NOTE + "\0"}])
def test_text_that_cannot_be_stored(client, answer, body):  # noqa: F811
    assert start(client, **body).status_code == 422


def test_only_the_latest_are_kept(client, answer, monkeypatch):  # noqa: F811
    monkeypatch.setattr(service, "TRUST_KEPT", 3)
    for n in range(5):
        start(client, f"npm:a{n}")
    assert [x["target"] for x in client.get("/api/trust").json()] == ["npm:a4", "npm:a3", "npm:a2"]


def test_queue(client, answer, monkeypatch):  # noqa: F811
    from unisec import worker
    sent = []
    monkeypatch.setenv("CELERY_BROKER_URL", "memory://")
    monkeypatch.setattr(worker.trust, "delay", sent.append)
    start(client)
    assert answer["asked"] == []
    worker.trust(sent[0])
    worker.trust(sent[0])  # delivered twice
    assert len(answer["asked"]) == 1
    monkeypatch.setattr(worker.trust, "delay", lambda _: 1 / 0)
    assert start(client, "npm:b").status_code == 503
    assert client.get("/api/trust").json()[0]["status"] == "failed"


def test_roles(client, answer):  # noqa: F811
    start(client)
    client.cookies.clear()
    assert client.get("/api/trust").status_code == 401
    login(client, "viewer")
    assert client.get("/api/trust").status_code == 200
    assert start(client).status_code == 403
    assert client.delete("/api/trust/1").status_code == 403
