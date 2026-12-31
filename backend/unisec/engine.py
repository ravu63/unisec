"""The one scanning engine. The API worker and the CLI both end up in execute()."""
import logging
import re
from collections.abc import Callable
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.dialects import postgresql, sqlite

from . import intel
from .db import Asset, FindingRow, Scan, ScanFinding, Threat, session, utcnow
from .scanners import SCANNERS
from .schema import SEVERITIES, CheckSkipped, Finding

log = logging.getLogger("unisec")


def run_checks(kind: str, target: str, ports: str | None = None) -> tuple[list[Finding], dict[str, str]]:
    """Run every check of a domain. A scan in which no check worked is a failure, not a clean result."""
    found, outcome = collect(kind, target, ports)
    if "ok" not in outcome.values():
        raise RuntimeError("No check could run: " + "; ".join(f"{k}: {v}" for k, v in outcome.items()))
    return found, outcome


def collect(kind: str, target: str, ports: str | None = None, skip: tuple[str, ...] = ()) -> tuple[list[Finding], dict[str, str]]:
    """One failing check never hides the results of the others."""
    found: dict[str, Finding] = {}
    outcome: dict[str, str] = {}
    with SCANNERS[kind](target, ports) as checks:
        for name, check in checks.items():
            if name in skip:
                continue
            try:
                results = _call(check)
                outcome[name] = "ok"
            except CheckSkipped as e:
                outcome[name] = f"skipped: {e}"
                continue
            except Exception as e:
                log.exception("check %s failed", name)
                outcome[name] = f"error: {type(e).__name__}: {e}"[:500]
                continue
            for f in results:
                f.source = name
                old = found.get(f.fingerprint)
                if not old or SEVERITIES.index(f.severity) < SEVERITIES.index(old.severity):
                    found[f.fingerprint] = f
    return sorted(found.values(), key=lambda f: (SEVERITIES.index(f.severity), f.location, f.rule_id)), outcome


def _call(check: Callable[[], list[Finding]]) -> list[Finding]:
    return list(check())


def execute(scan_id: int) -> None:
    with session() as db:
        scan = db.get(Scan, scan_id)
        if not scan or scan.status != "queued":
            return  # delivered twice, or reaped
        asset = scan.asset
        if not asset.authorized:  # may have been revoked while the scan was queued
            scan.status, scan.error, scan.finished_at = "failed", "Authorisation was revoked", utcnow()
            db.commit()
            return
        scan.status, scan.started_at = "running", utcnow()
        db.commit()
        try:
            findings, scan.checks = run_checks(asset.kind, asset.target, asset.ports)
            _store(db, scan, asset, findings)
            scan.checks = scan.checks | {"attack-data": _refresh_threats(db)}
            scan.status = "completed"
        except Exception as e:
            db.rollback()
            log.exception("scan %s failed", scan_id)
            scan.status, scan.error = "failed", f"{type(e).__name__}: {e}"[:2000]
        scan.finished_at = utcnow()
        db.commit()


def _store(db, scan: Scan, asset: Asset, findings: list[Finding]) -> None:
    known = {r.fingerprint: r for r in db.scalars(select(FindingRow).where(FindingRow.asset_id == asset.id))}
    seen = set()
    for f in findings:
        data = {k: v.replace("\0", "") if isinstance(v, str) else v
                for k, v in f.model_dump(exclude={"dedup_key"}).items()}
        row = known.get(f.fingerprint)
        if row:
            for k, v in data.items():
                setattr(row, k, v)
            row.last_seen = utcnow()
            if row.status == "fixed":
                row.status = "open"  # it came back
        else:
            row = FindingRow(asset_id=asset.id, fingerprint=f.fingerprint, **data)
            db.add(row)
        db.flush()
        db.add(ScanFinding(scan_id=scan.id, finding_id=row.id))
        seen.add(f.fingerprint)
    for fp, row in known.items():
        # Gone counts as fixed only if the check that found it ran properly this time.
        if fp not in seen and row.status in ("open", "acknowledged") and scan.checks.get(row.source) == "ok":
            row.status = "fixed"
    scan.finding_count = len(findings)


def _refresh_threats(db) -> str:
    """Once a day, for every unresolved CVE of every asset: attacks also start on old findings."""
    cves = {c for c in db.scalars(select(FindingRow.cve).where(FindingRow.status.in_(("open", "acknowledged"))).distinct())
            if c and re.fullmatch(r"CVE-\d{4}-\d{4,}", c)}
    if not cves:
        return "skipped: no finding has a CVE"
    if cves <= set(db.scalars(select(Threat.cve).where(Threat.checked_at > utcnow() - timedelta(days=1)))):
        return "ok"
    try:
        data = intel.attack_data(cves)
    except CheckSkipped as e:
        return f"skipped: {e}"
    except Exception as e:  # the scan itself is fine; the ranking keeps what it knew
        log.exception("no attack data")
        return f"error: {type(e).__name__}: {e}"[:500]
    insert = postgresql.insert if db.get_bind().dialect.name == "postgresql" else sqlite.insert
    # sorted, so that two scans finishing together cannot block each other
    add = insert(Threat).values([{"cve": c, "exploited_since": k, "epss": p, "checked_at": utcnow()} for c, (k, p) in sorted(data.items())])
    db.execute(add.on_conflict_do_update(index_elements=["cve"], set_={
        c: add.excluded[c] for c in ("exploited_since", "epss", "checked_at")}))
    return "ok"
