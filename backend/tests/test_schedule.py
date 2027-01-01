import http.server
import json
import socketserver
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from sqlalchemy import select, update
from test_platform import NOTE, cli_run

from unisec import engine, intel, jobs, notify, service, tools
from unisec.db import Asset, Audit, Scan, init_db, session, utcnow
from unisec.schema import Finding


def problem(name, severity="high", cve=None):
    return Finding(rule_id=name, title=f"Problem {name}", severity=severity, description="secret-description", remediation="r",
                   location=f"/secret/place/{name}", evidence="secret-evidence", cve=cve, source="x")


@pytest.fixture
def found(monkeypatch):
    """What the next scans find. An exception makes them fail."""
    state = {"rows": [], "checks": {"x": "ok"}}

    def run(*_):
        if isinstance(state["rows"], Exception):
            raise state["rows"]
        return list(state["rows"]), dict(state["checks"])
    monkeypatch.setattr(engine, "run_checks", run)
    init_db()
    return state


@pytest.fixture
def sent(monkeypatch):
    out = []
    monkeypatch.setenv("UNISEC_WEBHOOK_URL", "https://chat.example/hook")
    monkeypatch.setattr(notify, "send", lambda subject, text: out.append((subject, text)) or "ok")
    return out


def asset(name="Shop", every="daily"):
    with session() as db:
        a = Asset(name=name, kind="code", target="t", authorized_by="x", authorization_note="n")
        db.add(a)
        db.commit()
        service.set_schedule(db, "ana", a.id, every)
        return a.id


def due(asset_id, ago=timedelta(minutes=1)):
    with session() as db:
        planned = utcnow() - ago
        db.execute(update(Asset).where(Asset.id == asset_id).values(next_scan_at=planned))
        db.commit()
    return planned


def test_runs_when_due_and_plans_the_next_one(found):
    a = asset()
    assert jobs.start_due() == 0
    planned = due(a)
    assert jobs.start_due() == 1
    assert jobs.start_due() == 0
    with session() as db:
        assert db.get(Asset, a).next_scan_at == planned + timedelta(days=1)  # the time of day stays
        s = db.scalar(select(Scan))
        assert (s.requested_by, s.status) == ("schedule", "completed")


def test_a_long_pause_is_followed_by_one_scan(found):
    a = asset()
    planned = due(a, timedelta(days=5, hours=3))
    assert (jobs.start_due(), jobs.start_due()) == (1, 0)
    with session() as db:
        assert db.get(Asset, a).next_scan_at == planned + timedelta(days=6)


def test_two_servers_do_not_scan_twice(found):
    due(asset())
    with ThreadPoolExecutor(4) as pool:
        assert sum(pool.map(lambda _: jobs.start_due(), range(4))) == 1


def test_no_permission_no_automatic_scan(found):
    a = asset()
    due(a)
    with session() as db:
        service.set_authorized(db, "ana", a, False)
        assert db.get(Asset, a).schedule is None
        with pytest.raises(service.Problem):
            service.set_schedule(db, "ana", a, "daily")
        service.set_authorized(db, "ana", a, True, NOTE)
    assert jobs.start_due() == 0
    with session() as db:
        assert "asset.schedule" in set(db.scalars(select(Audit.action)))


def scan_now(a, by="schedule"):
    with session() as db:
        s = service.create_scan(db, by, a).id
    engine.execute(s)
    return s


def test_message_only_when_something_is_new(found, sent, monkeypatch):
    a = asset()
    found["rows"] = [problem("one"), problem("two", "medium"), problem("three", "info")]
    monkeypatch.setenv("UNISEC_URL", "https://scan.example/")
    n = scan_now(a)
    [(subject, text)] = sent
    assert subject == "unisec: 2 new problems in Shop"
    assert text.splitlines()[1:3] == ["- high: Problem one", "- medium: Problem two"]
    assert text.endswith(f"https://scan.example/findings?scan_id={n}")
    assert "secret" not in text  # no places, evidence or descriptions
    scan_now(a)
    assert len(sent) == 1
    found["rows"] = [problem("two", "medium")]  # one is fixed
    scan_now(a)
    assert len(sent) == 1
    found["rows"] = [problem("one"), problem("two", "medium")]  # and comes back
    scan_now(a)
    assert sent[1][0] == "unisec: 1 new problem in Shop"


def test_scans_by_hand_send_nothing(found, sent):
    found["rows"] = [problem("one")]
    scan_now(asset(), by="ana")
    assert sent == []


def test_failures_are_told_once(found, sent):
    a = asset()
    scan_now(a)
    found["rows"] = RuntimeError("secret path")
    scan_now(a)
    scan_now(a)
    assert [s for s, _ in sent] == ["unisec: the automatic scan of Shop failed"]
    assert "secret" not in sent[0][1]


def test_a_check_that_stops_working_is_told(found, sent):
    a = asset()
    scan_now(a)
    found["checks"] = {"x": "ok", "nuclei": "skipped: not installed"}
    scan_now(a)
    assert sent == []
    found["checks"] = {"x": "error: crash", "y": "ok"}
    scan_now(a)
    scan_now(a)
    assert [s for s, _ in sent] == ["unisec: a check of Shop stopped working"]


def test_known_problem_that_attackers_start_to_use(found, sent, monkeypatch):
    listed = {}
    monkeypatch.setattr(intel, "attack_data", lambda cves: {c: (listed.get(c), 0.1) for c in cves})
    old, other = asset("Old server"), asset("Shop")
    found["rows"] = [problem("p", cve="CVE-2024-1111")]
    scan_now(old, by="ana")
    assert sent == []  # the first look is not a change
    listed["CVE-2024-1111"] = "2026-12-31"
    with session() as db:
        db.execute(update(engine.Threat).values(checked_at=utcnow() - timedelta(days=2)))
        db.commit()
    found["rows"] = []
    scan_now(other, by="ana")  # any scan refreshes the data of all assets
    [(subject, text)] = sent
    assert subject == "unisec: known problems are now used in attacks"
    assert "- CVE-2024-1111 in Old server" in text


@pytest.fixture
def chat():
    got = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(404 if "gone" in self.path else 200)
            self.end_headers()

        def log_message(self, *_):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", got
    srv.shutdown()
    srv.server_close()


@pytest.fixture
def mail():
    got = []

    class H(socketserver.StreamRequestHandler):
        def handle(self):
            self.wfile.write(b"220 test\r\n")
            data = False
            for raw in self.rfile:
                line = raw.decode().rstrip("\r\n")
                got.append(line)
                if data:
                    data = line != "."
                    reply = None if data else b"250 ok\r\n"
                elif line.upper() == "DATA":
                    data, reply = True, b"354 go\r\n"
                elif line.upper() == "QUIT":
                    self.wfile.write(b"221 bye\r\n")
                    return
                else:
                    reply = b"250 ok\r\n"
                if reply:
                    self.wfile.write(reply)
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], got
    srv.shutdown()
    srv.server_close()


def test_real_delivery(chat, mail, monkeypatch):
    url, posts = chat
    port, lines = mail
    monkeypatch.setenv("UNISEC_WEBHOOK_URL", f"{url}/hook")
    monkeypatch.setenv("UNISEC_SMTP_URL", f"smtp://127.0.0.1:{port}?tls=off")
    monkeypatch.setenv("UNISEC_MAIL_TO", "team@example.com")
    assert cli_run("notify-test").stdout.strip() == "Sent."
    assert posts[0]["text"].startswith("unisec: test message\n")
    assert "Subject: unisec: test message" in lines
    assert "To: team@example.com" in lines


def test_password_is_not_sent_without_encryption(mail, monkeypatch):
    port, lines = mail
    monkeypatch.setenv("UNISEC_SMTP_URL", f"smtp://me:pass-word@127.0.0.1:{port}")
    monkeypatch.setenv("UNISEC_MAIL_TO", "team@example.com")
    assert notify.send("s", "t").startswith("error: email: ")
    assert not any("AUTH" in x or "MAIL FROM" in x.upper() for x in lines)


def test_failed_message_is_shown_without_the_secret_address(chat, found, monkeypatch):
    monkeypatch.setenv("UNISEC_WEBHOOK_URL", f"{chat[0]}/gone/T0KEN")
    found["rows"] = [problem("one")]
    n = scan_now(asset())
    with session() as db:
        s = db.get(Scan, n)
        assert (s.status, s.checks["message"]) == ("completed", "error: chat: HTTP 404")


def test_titles_cannot_ping_everyone_or_hide_links(chat, monkeypatch):
    sent = []
    monkeypatch.setattr(notify.httpx, "post", lambda url, json, **_: sent.append(json) or notify.httpx.Response(200, request=notify.httpx.Request("POST", url)))
    bad = "<!channel> [x](http://evil) @everyone"
    notify._webhook("https://hooks.slack.com/services/x", "s", bad)
    notify._webhook("https://discord.com/api/webhooks/x", "s", bad)
    assert "<!channel>" not in sent[0]["text"]
    assert "[x](" not in sent[1]["content"]
    assert sent[1]["allowed_mentions"] == {"parse": []}


def test_scanners_do_not_get_the_addresses(monkeypatch):
    seen = {}
    monkeypatch.setenv("UNISEC_WEBHOOK_URL", "https://x")
    monkeypatch.setenv("UNISEC_SMTP_URL", "smtp://x")
    monkeypatch.setattr(tools, "available", lambda _: "tool")
    monkeypatch.setattr(tools.subprocess, "run", lambda *_, env, **__: seen.update(env) or tools.subprocess.CompletedProcess([], 0, "ok", ""))
    tools.run("tool")
    assert seen
    assert not any(k.startswith(("UNISEC_WEBHOOK", "UNISEC_SMTP")) for k in seen)


def test_command_line(found, monkeypatch):
    a = str(asset(every=None))
    assert "Next automatic scan" in cli_run("schedule", a, "weekly").stdout
    assert cli_run("run-due").stdout.strip() == "0 started."
    assert "No automatic" in cli_run("schedule", a, "off").stdout
    cli_run("schedule", a, "hourly", code=1)
    cli_run("notify-test", code=1)


def test_dead_worker_is_told_once(found, sent):
    a = asset()
    with session() as db:
        s = service.create_scan(db, "schedule", a)
        s.status, s.created_at = "running", utcnow() - timedelta(hours=3)
        db.commit()
    jobs.start_due()
    jobs.start_due()
    assert [s for s, _ in sent] == ["unisec: the automatic scan of Shop failed"]
    found["rows"] = RuntimeError("x")
    scan_now(a)  # still the same trouble
    scan_now(a)
    assert len(sent) == 1


def test_failure_that_nobody_told_does_not_silence_the_next(found, sent):
    a = asset()
    with session() as db:
        s = service.create_scan(db, "schedule", a)
        s.status, s.finished_at = "failed", utcnow()
        db.commit()
    found["rows"] = RuntimeError("x")
    scan_now(a)
    assert len(sent) == 1


def test_queue_down_is_told_and_tried_again(found, sent, monkeypatch):
    from unisec import worker

    def down(_):
        raise OSError("no redis")
    monkeypatch.setenv("CELERY_BROKER_URL", "redis://x")
    monkeypatch.setattr(worker.scan, "delay", down)
    a = asset(every="monthly")
    due(a)
    assert jobs.start_due() == 0
    assert len(sent) == 1
    with session() as db:
        assert db.get(Asset, a).next_scan_at < utcnow() + timedelta(minutes=11)
    due(a)
    jobs.start_due()
    assert len(sent) == 1


def test_withdrawn_permission_is_no_failure_to_report(found, sent):
    a = asset()
    with session() as db:
        s = service.create_scan(db, "schedule", a).id
        service.set_authorized(db, "ana", a, False)
    engine.execute(s)
    jobs.start_due()
    assert sent == []
