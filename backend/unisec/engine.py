"""The one scanning engine. The API worker and the CLI both end up in execute()."""
import logging
from collections.abc import Callable

from sqlalchemy import select

from .db import Asset, FindingRow, Scan, ScanFinding, session, utcnow
from .scanners import SCANNERS
from .schema import SEVERITIES, CheckSkipped, Finding

log = logging.getLogger("unisec")


def run_checks(kind: str, target: str, ports: str | None = None) -> tuple[list[Finding], dict[str, str]]:
    """Run every check of a domain. One failing check never hides the results of the others."""
    found: dict[str, Finding] = {}
    outcome: dict[str, str] = {}
    with SCANNERS[kind](target, ports) as checks:
        for name, check in checks.items():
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
    if "ok" not in outcome.values():
        raise RuntimeError("No check could run: " + "; ".join(f"{k}: {v}" for k, v in outcome.items()))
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
