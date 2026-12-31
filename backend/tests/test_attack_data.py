import gzip
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select, update

from unisec import engine, intel, service
from unisec.db import Asset, FindingRow, Scan, Threat, init_db, session, utcnow
from unisec.schema import Finding

KEV = {"vulnerabilities": [{"cveID": "CVE-2023-44487", "dateAdded": "2023-10-10"}]}
EPSS = b"#model_version:v1,score_date:2026-01-01\ncve,epss,percentile\nCVE-2021-3618,0.02,0.8\nCVE-2023-44487,0.99,0.99\nCVE-1999-1,0.5,0.9\n"


@pytest.fixture
def feeds(monkeypatch):
    asked = []

    def answer(req):
        asked.append(str(req.url))
        return httpx.Response(200, json=KEV) if "cisa" in req.url.host else httpx.Response(200, content=gzip.compress(EPSS))
    monkeypatch.setattr(intel, "_client", lambda: httpx.Client(transport=httpx.MockTransport(answer)))
    return asked


def scan(monkeypatch, *cves, severity="medium"):
    rows = [Finding(rule_id=f"cve.{c}", title=c or "none", severity=severity if c != "CVE-2023-44487" else "low", description="d",
                    remediation="r", location="h:1", cve=c, dedup_key=c or "none") for c in cves]
    monkeypatch.setattr(engine, "run_checks", lambda *_: (rows, {"cve": "ok"}))
    for f in rows:
        f.source = "cve"
    init_db()
    with session() as db:
        asset = db.scalar(select(Asset)) or Asset(name="a", kind="network", target="h", authorized_by="x", authorization_note="n")
        s = Scan(asset=asset, requested_by="t", checks={})
        db.add(s)
        db.commit()
    engine.execute(s.id)
    with session() as db:
        s = db.get(Scan, s.id)
        return s.status, s.checks["attack-data"], s.finding_count


def test_exploited_first_and_visible(feeds, monkeypatch):
    assert scan(monkeypatch, "CVE-2021-3618", "CVE-2023-44487", "CVE-2099-1000", None) == ("completed", "ok", 4)
    with session() as db:
        found = [service.finding_dict(f) for f in service.list_findings(db)[0]]
    assert (found[0]["cve"], found[0]["exploited"], found[0]["epss"], found[0]["severity"]) == ("CVE-2023-44487", True, 0.99, "low")
    assert {f["cve"]: (f["exploited"], f["epss"]) for f in found[1:]} == {
        "CVE-2021-3618": (False, 0.02), "CVE-2099-1000": (False, None), None: (False, None)}


def test_nobody_learns_which_cves_we_have(feeds, monkeypatch):
    scan(monkeypatch, "CVE-2021-3618")
    assert feeds == [intel.KEV, intel.EPSS]


def test_downloaded_once_a_day_and_for_old_findings_too(feeds, monkeypatch):
    scan(monkeypatch, "CVE-2023-44487")
    scan(monkeypatch, "CVE-2023-44487")
    assert len(feeds) == 2
    with session() as db:
        db.execute(update(Threat).values(checked_at=utcnow() - timedelta(days=2), exploited_since=None))
        db.commit()
    scan(monkeypatch, "CVE-2023-44487")
    assert len(feeds) == 4
    with session() as db:
        assert db.scalar(select(FindingRow)).exploited


def test_a_scan_does_not_fail_without_the_data(monkeypatch):
    assert scan(monkeypatch, "CVE-2021-3618") == ("completed", "skipped: UNISEC_OFFLINE is set", 1)
    assert scan(monkeypatch, None)[1].startswith("skipped: no finding")

    def broken():
        return httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(503)))
    monkeypatch.setattr(intel, "_client", broken)
    status, data, _ = scan(monkeypatch, "CVE-2021-3618")
    assert (status, data[:6]) == ("completed", "error:")
