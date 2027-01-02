"""The one scanning engine. The API worker and the CLI both end up in execute()."""
import logging
import re
from collections.abc import Callable
from datetime import timedelta

from sqlalchemy import select, update
from sqlalchemy.dialects import postgresql, sqlite

from . import intel, notify, targets
from .db import Asset, FindingRow, Scan, ScanFinding, Threat, TrustCheck, session, utcnow
from .scanners import SCANNERS, trust
from .schema import SEVERITIES, CheckPartial, CheckSkipped, Component, Finding

log = logging.getLogger("unisec")
MAX_SHOWN = 200  # signs of a trust check in the dashboard


def run_checks(kind: str, target: str, ports: str | None = None, parts: list[Component] | None = None, unseen: dict | None = None) -> tuple[list[Finding], dict[str, str]]:
    """Run every check of a domain. A scan in which no check worked is a failure, not a clean result."""
    found, outcome = collect(kind, target, ports, parts=parts, unseen=unseen)
    if "ok" not in outcome.values():
        raise RuntimeError("No check could run: " + "; ".join(f"{k}: {v}" for k, v in outcome.items()))
    return found, outcome


def collect(kind: str, target: str, ports: str | None = None, skip: tuple[str, ...] = (),
            parts: list[Component] | None = None, unseen: dict | None = None) -> tuple[list[Finding], dict[str, str]]:
    """One failing check never hides the results of the others. parts: receives the packages that were seen."""
    found: dict[str, Finding] = {}
    outcome: dict[str, str] = {}
    with SCANNERS[kind](target, ports) as checks:
        for name, check in checks.items():
            if name in skip:
                continue
            try:
                results = _call(check)
                outcome[name] = "ok"
            except CheckPartial as e:
                results, outcome[name] = e.findings, f"partial: {e}"
                if unseen is not None and e.unseen is not None:
                    unseen[name] = e.unseen
            except CheckSkipped as e:
                outcome[name] = f"skipped: {e}"
                continue
            except Exception as e:
                log.exception("check %s failed", name)
                outcome[name] = f"error: {type(e).__name__}: {e}"[:500]
                continue
            for f in results:
                if isinstance(f, Component):
                    if parts is not None:
                        parts.append(f)
                    continue
                f.source = name
                for k in ("title", "description", "location", "evidence", "dedup_key"):  # a file name can hold bytes that are no text
                    setattr(f, k, getattr(f, k).encode("utf-8", "replace").decode())
                old = found.get(f.fingerprint)
                if not old or SEVERITIES.index(f.severity) < SEVERITIES.index(old.severity):
                    found[f.fingerprint] = f
    return sorted(found.values(), key=lambda f: (SEVERITIES.index(f.severity), f.location, f.rule_id)), outcome


def _call(check: Callable[[], list[Finding | Component]]) -> list[Finding | Component]:
    return list(check())


def execute(scan_id: int) -> None:
    new, attacked = [], set()
    with session() as db:
        scan = db.get(Scan, scan_id)
        if not scan or scan.status != "queued":
            return  # delivered twice, or reaped
        asset = scan.asset
        if not asset.authorized:  # may have been revoked while the scan was queued
            scan.status, scan.error, scan.finished_at, scan.told = "failed", "Authorisation was revoked", utcnow(), True
            db.commit()
            return
        scan.status, scan.started_at = "running", utcnow()
        db.commit()
        try:
            parts: list[Component] = []
            unseen: dict[str, set[str]] = {}
            findings, scan.checks = run_checks(asset.kind, asset.target, asset.ports, parts, unseen)
            if not scan.checks.get("components", "error").startswith("error"):  # keep the last good list
                asset.components = [p.model_dump() for p in parts] or None
                asset.components_at = utcnow() if parts else None
            new = _store(db, scan, asset, findings, unseen)
            state, attacked = _refresh_threats(db)
            scan.checks = scan.checks | {"attack-data": state}
            scan.status = "completed"
        except Exception as e:
            db.rollback()
            log.exception("scan %s failed", scan_id)
            scan.status, scan.error = "failed", f"{type(e).__name__}: {e}"[:2000]
        scan.finished_at = utcnow()
        db.commit()
        if notify.configured():
            _tell(db, scan, new, attacked)


def check_trust(check_id: int) -> None:
    with session() as db:
        row = db.get(TrustCheck, check_id)
        if not row or row.status != "queued":
            return  # delivered twice, or reaped
        row.status = "running"
        db.commit()
        try:
            found, checks = collect("trust", row.target)
            result, _ = trust.answer(found, checks)
            found.sort(key=lambda f: SEVERITIES.index(f.severity))
            shown = [f.model_dump(include={"rule_id", "title", "severity", "location", "description", "evidence", "remediation", "references"}) for f in found]
            for f in shown:  # names of files can hold characters that turn a line around
                f["title"], f["location"] = trust.clean(f["title"], 500), trust.clean(f["location"], 1000)
            is_overview = lambda f: f["rule_id"].endswith(".overview")
            signs = [f for f in shown if not is_overview(f)]
            # what an update brings must not be cut off behind what was there before
            kept = sorted(sorted(signs, key=lambda f: not trust.fresh(f))[:MAX_SHOWN], key=lambda f: SEVERITIES.index(f["severity"]))
            details = {"checks": checks, "overviews": sorted((f for f in shown if is_overview(f)), key=lambda f: f["rule_id"] != "update.overview"), "findings": kept, "more": max(0, len(signs) - MAX_SHOWN)}
            done = {"status": "completed", "result": result, "details": details, "error": None}
        except (targets.TargetError, CheckSkipped) as e:  # a wrong name, or a repository that does not exist
            done = {"status": "failed", "error": trust.clean(str(e), 2000)}
        except Exception as e:
            log.exception("trust check %s failed", check_id)
            done = {"status": "failed", "error": trust.clean(f"{type(e).__name__}: {e}", 2000)}
        # Not through row: meanwhile it may have been reaped or deleted
        db.execute(update(TrustCheck).where(TrustCheck.id == check_id).values(finished_at=utcnow(), **done))
        db.commit()


def tell_failures(db) -> None:
    """Scans that failed where nobody could write: the worker died, or the queue was not reachable."""
    for scan in db.scalars(select(Scan).where(Scan.requested_by == "schedule", Scan.status == "failed", Scan.told.is_(None),
                                              Scan.finished_at > utcnow() - timedelta(days=1)).order_by(Scan.id)).all():
        _tell(db, scan, [], set())


def _mine_to_tell(db, scan: Scan) -> bool:
    """Only one process may write about a scan."""
    won = db.execute(update(Scan).where(Scan.id == scan.id, Scan.told.is_(None)).values(told=True)).rowcount
    db.commit()
    return bool(won)


def _tell(db, scan: Scan, new: list[FindingRow], attacked: set[str]) -> None:
    """Whoever starts a scan by hand sees the result; automatic scans have to speak up."""
    broken, failed = [], False
    if automatic := scan.requested_by == "schedule":
        before = db.scalar(select(Scan).where(Scan.asset_id == scan.asset_id, Scan.id < scan.id, Scan.finished_at.is_not(None))
                           .order_by(Scan.id.desc()).limit(1))
        # once, not every day
        failed = scan.status == "failed" and _mine_to_tell(db, scan) and not (before and before.status == "failed" and before.told)
        broken = [c for c, r in scan.checks.items() if r.startswith("error") and before and before.checks.get(c, "").startswith(("ok", "partial"))]
    known = db.scalars(select(FindingRow).where(FindingRow.cve.in_(attacked), FindingRow.status.in_(("open", "acknowledged"))))
    new_ids = {f.id for f in new}
    news = [f for f in new if f.severity != "info"] if automatic else []
    message = notify.compose(scan, news, [f for f in known if f.id not in new_ids] if attacked else [], broken, failed)
    if message:
        scan.checks = scan.checks | {"message": notify.send(*message)}
        db.commit()


def _store(db, scan: Scan, asset: Asset, findings: list[Finding], unseen: dict[str, set[str]]) -> list[FindingRow]:
    """Returns the findings that are new or came back."""
    known = {r.fingerprint: r for r in db.scalars(select(FindingRow).where(FindingRow.asset_id == asset.id))}
    seen, new = set(), []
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
                new.append(row)
        else:
            row = FindingRow(asset_id=asset.id, fingerprint=f.fingerprint, **data)
            db.add(row)
            new.append(row)
        db.flush()
        db.add(ScanFinding(scan_id=scan.id, finding_id=row.id))
        seen.add(f.fingerprint)
    for fp, row in known.items():
        # Gone counts as fixed only if the check that found it ran properly this time.
        if fp not in seen and row.status in ("open", "acknowledged") and (
                scan.checks.get(row.source) == "ok" or row.source in unseen and row.location.rpartition(":")[0] not in unseen[row.source]):
            row.status = "fixed"
    scan.finding_count = len(findings)
    return new


def _refresh_threats(db) -> tuple[str, set[str]]:
    """(result, CVEs that attackers have started to use since the last look). Once a day, for every unresolved CVE of every asset: attacks also start on old findings."""
    cves = {c for c in db.scalars(select(FindingRow.cve).where(FindingRow.status.in_(("open", "acknowledged"))).distinct())
            if c and re.fullmatch(r"CVE-\d{4}-\d{4,}", c)}
    if not cves:
        return "skipped: no finding has a CVE", set()
    if cves <= set(db.scalars(select(Threat.cve).where(Threat.checked_at > utcnow() - timedelta(days=1)))):
        return "ok", set()
    try:
        data = intel.attack_data(cves)
    except CheckSkipped as e:
        return f"skipped: {e}", set()
    except Exception as e:  # the scan itself is fine; the ranking keeps what it knew
        log.exception("no attack data")
        return f"error: {type(e).__name__}: {e}"[:500], set()
    quiet = set(db.scalars(select(Threat.cve).where(Threat.exploited_since.is_(None))))
    insert = postgresql.insert if db.get_bind().dialect.name == "postgresql" else sqlite.insert
    # sorted, so that two scans finishing together cannot block each other
    add = insert(Threat).values([{"cve": c, "exploited_since": k, "epss": p, "checked_at": utcnow()} for c, (k, p) in sorted(data.items())])
    db.execute(add.on_conflict_do_update(index_elements=["cve"], set_={
        c: add.excluded[c] for c in ("exploited_since", "epss", "checked_at")}))
    return "ok", {c for c, (since, _) in data.items() if since and c in quiet}
