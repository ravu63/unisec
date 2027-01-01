"""Progress over time."""
from datetime import timedelta

from sqlalchemy import text

from unisec import config, db, service
from unisec.db import Asset, FindingRow, utcnow


def add(s, severity="high", status="open", first=0, closed=None):
    f = FindingRow(asset_id=1, fingerprint=str(len(s.new)) + severity + status, rule_id="r", title="t", severity=severity, status=status, description="", remediation="",
                   location="", evidence="", references=[], source="x", first_seen=utcnow() - timedelta(days=first))
    if closed is not None:
        f.closed_at = utcnow() - timedelta(days=closed)
    s.add(f)
    return f


def start():
    db.init_db()
    s = db.session()
    s.add(Asset(id=1, name="a", kind="web", target="t", authorized_by="x", authorization_note="n"))
    s.flush()
    return s


def test_trend():
    with start() as s:
        assert service.trend(s) == {"days": [], "repairs": []}
        add(s, first=200)
        add(s, first=10, closed=4, status="fixed")
        add(s, first=12, closed=4, status="accepted_risk")
        add(s, first=5, severity="low", status="acknowledged")
        add(s, first=120, closed=100, status="fixed", severity="critical")  # before the period
        add(s, first=3, severity="critical", status="false_positive", closed=1)
        add(s, first=3, severity="info")
        s.commit()
        t = service.trend(s)
    high = [d["high"] for d in t["days"]]
    assert len(high) == 90
    assert (high[0], high[-13], high[-11], high[-6], high[-5], high[-1]) == (1, 2, 3, 3, 1, 1)
    assert [d["low"] for d in t["days"]][-7:] == [0, 1, 1, 1, 1, 1, 1]
    assert {d["critical"] for d in t["days"]} == {0}
    assert t["repairs"][1] == {"severity": "high", "repaired": 1, "typical_days": 6.0, "open": 1, "oldest_days": 200.0}
    assert t["repairs"][0]["typical_days"] is None


def test_starts_with_the_first_finding():
    with start() as s:
        add(s, first=2)
        s.commit()
        assert [d["high"] for d in service.trend(s)["days"]] == [1, 1, 1]


def test_closing_and_opening_again():
    with start() as s:
        f = add(s)
        s.commit()
        assert f.closed_at is None
        service.set_status(s, "x", f.id, "accepted_risk")
        first = f.closed_at
        assert first
        service.set_status(s, "x", f.id, "fixed")
        assert f.closed_at == first
        service.set_status(s, "x", f.id, "open")
        assert f.closed_at is None


def test_older_data_gets_a_date(monkeypatch):
    from alembic import command
    upgrade = command.upgrade
    with monkeypatch.context() as m:
        m.setattr(command, "upgrade", lambda c, _: upgrade(c, "0004"))
        db.init_db()
    con = db._engine(config.database_url())
    with con.begin() as c:
        c.execute(text("INSERT INTO assets (id, name, kind, target, authorized, authorized_by, authorization_note, authorized_at, created_at)"
                       " VALUES (1, 'a', 'web', 't', TRUE, 'x', 'n', '2026-01-01', '2026-01-01')"))
        for n, status in enumerate(("fixed", "open")):
            c.execute(text("INSERT INTO findings (asset_id, fingerprint, rule_id, title, severity, description, remediation, location, evidence, refs, source,"
                           f" status, first_seen, last_seen) VALUES (1, '{n}', 'r', 't', 'high', '', '', '', '', '[]', 'x', '{status}', '2026-01-01', '2026-01-05')"))
    db.init_db()
    with con.begin() as c:
        assert [str(x)[:10] for x in c.scalars(text("SELECT closed_at FROM findings ORDER BY id"))] == ["2026-01-05", "None"]
