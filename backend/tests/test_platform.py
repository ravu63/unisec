import io
import json
from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader
from sqlalchemy import select
from typer.testing import CliRunner

from unisec import ai, api, auth, cli, engine, service
from unisec.db import Asset, Audit, FindingRow, Scan, init_db, session, utcnow
from unisec.scanners import web

NOTE = "Approved by the owner, ticket 42"
PASSWORD = "correct horse battery"


@pytest.fixture
def client():
    with TestClient(api.app, base_url="https://testserver") as c:
        with session() as db:
            for role in auth.ROLES:
                auth.create_user(db, "test", role, PASSWORD, role)
        login(c, "analyst")
        yield c


def login(c, name):
    c.cookies.clear()
    r = c.post("/api/login", json={"username": name, "password": PASSWORD})
    assert r.status_code == 200
    return r


def cli_run(*args, code=0):
    r = CliRunner().invoke(cli.app, list(args))
    assert r.exit_code == code, (r.output, r.exception)
    return r


def add(c, kind, target, **kw):
    r = c.post("/api/assets", json={"kind": kind, "target": str(target), "authorization": NOTE, **kw})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def scan(c, asset):
    r = c.post("/api/scans", json={"asset_id": asset})
    assert r.status_code == 202, r.text
    return c.get(f"/api/scans/{r.json()['id']}").json()


def test_api_and_cli_give_the_same_results(client, repo, infra, site, banner_server, monkeypatch, tmp_path):
    monkeypatch.setenv("UNISEC_SCAN_ROOT", str(tmp_path))
    port = str(banner_server(b"SSH-2.0-OpenSSH_9.9\r\n"))
    for kind, target, extra in (("code", repo, []), ("cloud", infra, []), ("web", site.url, []),
                                ("network", "127.0.0.1", ["--ports", port])):
        s = scan(client, add(client, kind, target, ports=port if extra else None))
        assert s["status"] == "completed", s
        via_api = client.get("/api/findings", params={"scan_id": s["id"], "limit": 500}).json()
        out = cli_run("asset-add", kind, str(target), "--authorization", NOTE, *extra).stdout
        via_cli = json.loads(cli_run("scan", out.split()[1], "--json").stdout)
        strip = lambda rows: sorted(json.dumps({k: r[k] for k in (
            "rule_id", "title", "severity", "location", "cve", "cwe", "evidence", "remediation")}) for r in rows)
        assert via_api["total"] == len(via_cli) > 0
        assert strip(via_api["items"]) == strip(via_cli)


def test_finding_lifecycle(client, repo, monkeypatch, tmp_path):
    monkeypatch.setenv("UNISEC_SCAN_ROOT", str(tmp_path))
    asset = add(client, "code", repo)
    first = scan(client, asset)
    find = lambda **p: client.get("/api/findings", params={"asset_id": asset, "limit": 500, **p}).json()
    total = find()["total"]
    [shell] = [f for f in find(q="app.py:4")["items"]]
    assert client.patch(f"/api/findings/{shell['id']}", json={"status": "false_positive"}).status_code == 200
    source = (repo / "app.py").read_text()
    (repo / "app.py").write_text("\n\n" + source.replace("    return pickle.loads(x)\n", ""))
    second = scan(client, asset)
    assert find()["total"] == total  # nothing duplicated
    assert [f["status"] for f in find(q="app.py:6")["items"]] == ["false_positive"]  # moved, decision kept
    assert [f["title"] for f in find(status="fixed")["items"]] == ["Unsafe deserialisation"]
    (repo / "app.py").write_text(source)
    scan(client, asset)
    assert find(status="fixed")["total"] == 0  # came back, so it is open again
    assert find(scan_id=first["id"])["total"] == find(scan_id=second["id"])["total"] + 1  # history is kept


def test_failed_check_does_not_mark_findings_fixed(client, site, monkeypatch):
    asset = add(client, "web", site.url)
    scan(client, asset)

    def broken(*a):
        raise OSError("connection lost")
    monkeypatch.setattr(web, "exposed", broken)
    s = scan(client, asset)
    assert s["checks"]["exposed-files"].startswith("error")
    assert [f["status"] for f in client.get("/api/findings", params={"q": "Environment file"}).json()["items"]] == ["open"]


def test_authorisation_is_required(client, monkeypatch, site):
    r = client.post("/api/assets", json={"kind": "web", "target": site.url, "authorization": "ok"})
    assert r.status_code == 400
    asset = add(client, "web", site.url)
    with session() as db:
        queued = service.create_scan(db, "t", asset).id
    assert client.post("/api/scans", json={"asset_id": asset}).status_code == 409  # one at a time
    assert client.patch(f"/api/assets/{asset}", json={"authorized": False}).json()["authorized"] is False
    engine.execute(queued)  # revoked while it was waiting
    assert client.get(f"/api/scans/{queued}").json()["error"] == "Authorisation was revoked"
    assert client.post("/api/scans", json={"asset_id": asset}).status_code == 403
    monkeypatch.delenv("UNISEC_ALLOW_PRIVATE")
    r = client.post("/api/assets", json={"kind": "web", "target": site.url, "authorization": NOTE})
    assert r.status_code == 400
    # the rule is checked again when scanning, not only when registering
    client.patch(f"/api/assets/{asset}", json={"authorized": True, "note": NOTE})
    assert scan(client, asset)["status"] == "failed"


def test_api_cannot_read_server_paths(client, repo):
    r = client.post("/api/assets", json={"kind": "code", "target": str(repo), "authorization": NOTE})
    assert r.status_code == 400
    assert "UNISEC_SCAN_ROOT" in r.json()["detail"]


def test_dead_worker_does_not_block_the_asset(client, site):
    asset = add(client, "web", site.url)
    with session() as db:
        db.add(Scan(asset_id=asset, status="running", requested_by="t", checks={}, created_at=utcnow() - timedelta(hours=3)))
        db.commit()
    assert scan(client, asset)["status"] == "completed"


def test_roles_and_sessions(client):
    body = {"kind": "web", "target": "http://127.0.0.1/", "authorization": NOTE}
    assert client.get("/api/audit").status_code == 403
    login(client, "viewer")
    assert client.get("/api/findings").status_code == 200
    assert client.post("/api/assets", json=body).status_code == 403
    assert client.post("/api/users", json={"username": "x1", "password": PASSWORD, "role": "admin"}).status_code == 403
    cookie = login(client, "admin").headers["set-cookie"].lower()
    assert all(x in cookie for x in ("httponly", "secure", "samesite=strict"))
    assert client.get("/api/audit").status_code == 200
    assert client.post("/api/users", json={"username": "x1", "password": "short", "role": "viewer"}).status_code == 400
    token = client.cookies["unisec_session"]
    client.post("/api/logout")
    client.cookies.set("unisec_session", token)
    assert client.get("/api/me").status_code == 401  # logging out ends the session on the server
    client.cookies.clear()
    open_paths = {"/api/health", "/api/login", "/api/logout"}
    for path, methods in api.app.openapi()["paths"].items():
        for m in methods:
            if path not in open_paths:
                assert client.request(m, path.replace("{", "").replace("}", "")).status_code in (401, 422), path


def test_login_lockout(client):
    for _ in range(auth.MAX_FAILURES):
        assert client.post("/api/login", json={"username": "admin", "password": "no"}).status_code == 401
    assert client.post("/api/login", json={"username": "admin", "password": PASSWORD}).status_code == 429
    login(client, "viewer")


def seed(**kw):
    with session() as db:
        a = service.create_asset(db, "t", name="Shop", kind="web", target="http://127.0.0.1:8/", authorization=NOTE)
        f = FindingRow(asset_id=a.id, fingerprint=kw.get("title", "x"), **({
            "rule_id": "r", "title": "t", "severity": "high", "description": "d", "remediation": "m", "source": "s",
            "location": "http://127.0.0.1:8/x", "evidence": "e", "references": []} | kw))
        db.add(f)
        db.commit()
        return f.id


def test_reports(client, tmp_path):
    seed(title='=HYPERLINK("http://x")', description="<b>& \u2713 unbalanced <i>")
    data = client.get("/api/report", params={"fmt": "json", "severity": "high"}).json()
    assert (data["total"], data["by_severity"]["high"]) == (1, 1)
    csv = client.get("/api/report", params={"fmt": "csv"}).text
    assert "'=HYPERLINK" in csv
    pdf = client.get("/api/report").content
    assert "HYPERLINK" in PdfReader(io.BytesIO(pdf)).pages[0].extract_text()
    assert client.get("/api/report", params={"fmt": "json", "severity": "low"}).json()["findings"] == []
    cli_run("report", str(tmp_path / "r.csv"))
    assert "'=HYPERLINK" in (tmp_path / "r.csv").read_text("utf-8")
    with session() as db:
        assert len(list(db.scalars(select(Audit).where(Audit.action == "report.export")))) == 5


def test_ai_uses_only_redacted_stored_findings(client, monkeypatch):
    fid = seed(description="Shop at 127.0.0.1 is affected by CVE-2024-1111", evidence="private-evidence")
    r = client.post(f"/api/findings/{fid}/explain")
    assert r.status_code == 503  # no key: says so instead of inventing text
    monkeypatch.setenv("OPENAI_API_KEY", "k")
    monkeypatch.setenv("OPENAI_MODEL", "m")
    sent = []

    def post(url, **kw):
        sent.append(json.dumps(kw["json"]))
        return httpx.Response(200, request=httpx.Request("POST", url), json={
            "choices": [{"message": {"content": "See CVE-2024-1111 and CVE-2099-9999."}}]})
    monkeypatch.setattr(ai.httpx, "post", post)
    assert client.post(f"/api/findings/{fid}/explain").json()["text"] == "See CVE-2024-1111 and [CVE not in scan results]."
    assert client.post("/api/ai/summary", json={}).status_code == 200
    assert not any(s in x for x in sent for s in ("127.0.0.1", "Shop", "private-evidence"))
    with session() as db:
        assert len(list(db.scalars(select(FindingRow)))) == 1  # the assistant adds no findings


def test_ai_never_gets_resource_names():
    for kind, rule, title, want in [
        ("cloud", "aws.s3.public", "Public storage bucket: payroll: data", "Public storage bucket"),
        ("web", "web.xss.reflected", "Input reflected without encoding: customer", "Input reflected without encoding"),
    ]:
        row = FindingRow(rule_id=rule, title=title, severity="high", description="d", remediation="r", location="x")
        row.asset = Asset(kind=kind, name="Shop", target="https://shop.example/")
        assert ai.shareable(row)["title"] == want


def test_cli_exit_code_for_pipelines(repo):
    cli_run("asset-add", "code", str(repo), "--authorization", NOTE)
    cli_run("scan", "1", "--fail-on", "high", code=2)
    cli_run("scan", "1", "--fail-on", "critical")
    assert isinstance(CliRunner().invoke(cli.app, ["scan", "99"]).exception, service.Problem)


def test_celery_task_runs_the_engine(site):
    from unisec import worker
    init_db()
    with session() as db:
        a = service.create_asset(db, "t", name="", kind="web", target=site.url, authorization=NOTE)
        sid = service.create_scan(db, "t", a.id).id
    worker.scan.apply(args=[sid])
    with session() as db:
        assert db.get(Scan, sid).status == "completed"
