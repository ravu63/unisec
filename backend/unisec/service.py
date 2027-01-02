"""Everything the API and the CLI can do. Each function that changes something writes an audit entry."""
from collections import Counter
from datetime import timedelta
from statistics import median

from sqlalchemy import and_, case, func, or_, select, text, update
from sqlalchemy.orm import Session, joinedload

from . import components, targets
from .db import Asset, Audit, FindingRow, Scan, ScanFinding, Threat, TrustCheck, Watched, utcnow
from .schema import SEVERITIES

STALE = timedelta(hours=2)
MAX_ROWS = 10_000
EVERY = {"daily": 1, "weekly": 7, "monthly": 30}  # days
SCHEDULE = "schedule"  # who started an automatic scan


class Problem(ValueError):
    """A request that cannot be carried out; the message is shown to the user."""

    def __init__(self, message: str, code: int = 400):
        super().__init__(message)
        self.code = code


def audit(db: Session, actor: str, action: str, subject: str, **detail) -> None:
    db.add(Audit(actor=actor, action=action, subject=subject[:300], detail=detail))


def get(db: Session, model, item_id: int):
    row = db.get(model, item_id)
    if not row:
        raise Problem(f"{model.__name__.removesuffix('Row')} {item_id} not found", 404)
    return row


def create_asset(db: Session, actor: str, *, name: str, kind: str, target: str, authorization: str,
                 ports: str | None = None, local: bool = False) -> Asset:
    if len(authorization.strip()) < 10:
        raise Problem("State who authorised scanning this asset and on what basis (at least 10 characters)")
    try:
        target = targets.validate(kind, target, ports, local)
    except targets.TargetError as e:
        audit(db, actor, "asset.refused", target, kind=kind, reason=str(e))
        db.commit()
        raise Problem(str(e)) from e
    asset = Asset(name=name.strip() or target[:200], kind=kind, target=target, ports=ports or None,
                  authorized_by=actor, authorization_note=authorization.strip())
    db.add(asset)
    db.flush()
    audit(db, actor, "asset.create", f"asset {asset.id}", kind=kind, target=target, authorization=authorization.strip())
    db.commit()
    return asset


def set_authorized(db: Session, actor: str, asset_id: int, authorized: bool, note: str = "") -> Asset:
    asset = get(db, Asset, asset_id)
    if authorized and not asset.authorized:
        if len(note.strip()) < 10:
            raise Problem("State who authorised scanning this asset and on what basis (at least 10 characters)")
        asset.authorized_by, asset.authorization_note, asset.authorized_at = actor, note.strip(), utcnow()
    asset.authorized = authorized
    if not authorized:  # a later permission does not bring the automatic scans back by itself
        asset.schedule = asset.next_scan_at = None
    audit(db, actor, "asset.authorize" if authorized else "asset.revoke", f"asset {asset.id}", note=note.strip())
    db.commit()
    return asset


def set_schedule(db: Session, actor: str, asset_id: int, every: str | None) -> Asset:
    asset = get(db, Asset, asset_id)
    if every and every not in EVERY:
        raise Problem(f"The schedule must be one of {', '.join(EVERY)}")
    if every and not asset.authorized:
        raise Problem("Scanning this asset is not authorised", 403)
    asset.schedule, asset.next_scan_at = every or None, utcnow() + timedelta(days=EVERY[every]) if every else None
    audit(db, actor, "asset.schedule", f"asset {asset.id}", every=every or "off")
    db.commit()
    return asset


def create_scan(db: Session, actor: str, asset_id: int) -> Scan:
    # The row lock makes two simultaneous requests wait for each other (PostgreSQL; SQLite has a single writer)
    asset = db.scalar(select(Asset).where(Asset.id == asset_id).with_for_update())
    if not asset:
        raise Problem(f"Asset {asset_id} not found", 404)
    if not asset.authorized:
        raise Problem("Scanning this asset is not authorised", 403)
    reap(db)
    if db.scalar(select(Scan.id).where(Scan.asset_id == asset_id, Scan.status.in_(("queued", "running")))):
        raise Problem("A scan of this asset is already running", 409)
    scan = Scan(asset=asset, requested_by=actor, status="queued", checks={})
    db.add(scan)
    db.flush()
    audit(db, actor, "scan.start", f"scan {scan.id}", asset=asset_id, target=asset.target)
    db.commit()
    return scan


def reap(db: Session) -> None:
    """Scans whose worker died would otherwise stay 'running' and block their asset."""
    db.execute(update(Scan).where(Scan.status.in_(("queued", "running")), Scan.created_at < utcnow() - STALE)
               .values(status="failed", error="The worker stopped before the scan finished", finished_at=utcnow()))
    db.execute(update(TrustCheck).where(TrustCheck.status.in_(("queued", "running")), TrustCheck.created_at < utcnow() - STALE)
               .values(status="failed", error="The worker stopped before the check finished", finished_at=utcnow()))


TRUST_WAITING = 3  # at once: the worker also has scans to do
TRUST_KEPT = 50


def lock(db: Session) -> None:
    """Simultaneous requests wait for each other, see create_scan"""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(7203151)"))


def create_trust_check(db: Session, actor: str, target: str, authorization: str) -> TrustCheck:
    """For a public repository or package. Folders of the server are left to assets and the command line."""
    target = target.strip()
    if len(authorization.strip()) < 10:
        raise Problem("State who allowed reading it and why (at least 10 characters), for example: public package that I want to install")
    try:
        if target.startswith(("npm:", "pypi:")):
            targets.package_versions(target)
        elif targets.is_git_url(target):
            targets.web_url(target)
        else:
            raise targets.TargetError("Write an https address such as https://github.com/somebody/project, or a package such as npm:name or pypi:name")
    except targets.TargetError as e:
        audit(db, actor, "trust.refused", target, reason=str(e))
        db.commit()
        raise Problem(str(e)) from e
    lock(db)
    reap(db)
    waiting = db.scalars(select(TrustCheck.target).where(TrustCheck.status.in_(("queued", "running")), TrustCheck.requested_by != SCHEDULE)).all()
    if target in waiting:
        raise Problem("This is being checked already", 409)
    if len(waiting) >= TRUST_WAITING:
        raise Problem(f"{len(waiting)} checks are waiting already. Try again when one of them has finished", 429)
    row = TrustCheck(target=target, requested_by=actor, authorization_note=authorization.strip(), status="queued")
    db.add(row)
    db.flush()
    audit(db, actor, "trust.start", f"trust check {row.id}", target=target, authorization=authorization.strip())
    keep_latest(db)
    db.commit()
    return row


def keep_latest(db: Session, automatic: bool = False) -> None:
    """Counted apart: watched packages must not push out what somebody asked for."""
    mine = TrustCheck.requested_by != SCHEDULE
    if automatic:  # what still waits for somebody to look at it stays
        mine = and_(~mine, TrustCheck.id.not_in(select(Watched.check_id).where(Watched.result.is_not(None), Watched.check_id.is_not(None))))
    for x in db.scalars(select(TrustCheck).where(mine, TrustCheck.status.not_in(("queued", "running"))).order_by(TrustCheck.id.desc()).offset(TRUST_KEPT - 1)).all():
        db.delete(x)


def delete_trust_check(db: Session, actor: str, check_id: int) -> None:
    """Also one that has not finished: after a restart nobody works on it, and it would keep its place until reap()."""
    row = get(db, TrustCheck, check_id)
    if waiting := db.scalar(select(Watched.package).where(Watched.check_id == check_id, Watched.result.is_not(None))):
        raise Problem(f"The update of {waiting} waits for somebody to look at this. Accept it first, or stop watching the package", 409)
    audit(db, actor, "trust.delete", f"trust check {row.id}", target=row.target)
    db.delete(row)
    db.commit()


def trust_dict(row: TrustCheck, details: bool = False) -> dict:
    return {k: getattr(row, k) for k in ("id", "target", "status", "requested_by", "authorization_note", "error", "result")} | {
        "created_at": stamp(row.created_at), "finished_at": stamp(row.finished_at)} | ({"details": row.details} if details else {})


def findings_query(*, asset_id=None, scan_id=None, kind=None, severity=None, status=None, q=None):
    s = select(FindingRow).options(joinedload(FindingRow.asset))
    if asset_id:
        s = s.where(FindingRow.asset_id == asset_id)
    if scan_id:
        s = s.join(ScanFinding, ScanFinding.finding_id == FindingRow.id).where(ScanFinding.scan_id == scan_id)
    if kind:
        s = s.where(FindingRow.asset.has(Asset.kind == kind))
    if severity:
        s = s.where(FindingRow.severity.in_(severity))
    if status:
        s = s.where(FindingRow.status.in_(status))
    if q:
        s = s.where(or_(*(c.icontains(q, autoescape=True) for c in (
            FindingRow.title, FindingRow.location, FindingRow.cve, FindingRow.cwe, FindingRow.rule_id))))
    return s


def list_findings(db: Session, limit: int = 100, offset: int = 0, **filters) -> tuple[list[FindingRow], int]:
    s = findings_query(**filters)
    total = db.scalar(select(func.count()).select_from(s.with_only_columns(FindingRow.id).subquery()))
    rank = case({x: i for i, x in enumerate(SEVERITIES)}, value=FindingRow.severity)
    s = s.outerjoin(Threat, Threat.cve == FindingRow.cve)
    rows = db.scalars(s.order_by(Threat.exploited_since.is_(None), rank, FindingRow.id.desc()).limit(min(limit, MAX_ROWS)).offset(offset))
    return list(rows), total


def set_status(db: Session, actor: str, finding_id: int, status: str, note: str = "") -> FindingRow:
    f = get(db, FindingRow, finding_id)
    audit(db, actor, "finding.status", f"finding {f.id}", old=f.status, new=status, note=note)
    f.status = status
    db.commit()
    return f


def summary(db: Session) -> dict:
    rows = db.execute(select(FindingRow.severity, func.count()).where(FindingRow.status.in_(("open", "acknowledged")))
                      .group_by(FindingRow.severity)).all()
    counts = dict(rows)
    return {"open": {s: counts.get(s, 0) for s in SEVERITIES}, "assets": db.scalar(select(func.count(Asset.id))),
            "scans": db.scalar(select(func.count(Scan.id)))}


def trend(db: Session, days: int = 90) -> dict:
    """Unresolved findings on each day, and how long repairs took. Without info, and without false positives: those never were problems."""
    now = utcnow()
    rows = db.execute(select(FindingRow.severity, FindingRow.status, FindingRow.first_seen, FindingRow.closed_at)
                      .where(FindingRow.severity != "info", FindingRow.status != "false_positive")).all()
    if not rows:
        return {"days": [], "repairs": []}
    start = max(now.date() - timedelta(days=days - 1), min(r.first_seen for r in rows).date())
    change = {s: Counter() for s in SEVERITIES[:-1]}
    for severity, _, first, closed in rows:
        change[severity][max(first.date(), start)] += 1
        if closed:
            change[severity][max(closed.date(), start)] -= 1
    out, count = [], dict.fromkeys(change, 0)
    for n in range((now.date() - start).days + 1):
        day = start + timedelta(days=n)
        count = {s: count[s] + change[s][day] for s in count}
        out.append({"date": day.isoformat(), **count})
    age = lambda a, b: round((b - a).total_seconds() / 86400, 1)
    repairs = []
    for s in change:
        took = [age(r.first_seen, r.closed_at) for r in rows if r.severity == s and r.status == "fixed" and r.closed_at > now - timedelta(days=days)]
        waiting = [age(r.first_seen, now) for r in rows if r.severity == s and not r.closed_at]
        repairs.append({"severity": s, "repaired": len(took), "typical_days": median(took) if took else None,
                        "open": len(waiting), "oldest_days": max(waiting, default=None)})
    return {"days": out, "repairs": repairs}


def finding_dict(f: FindingRow) -> dict:
    keys = ("id", "asset_id", "rule_id", "title", "severity", "status", "cvss", "cve", "cwe", "location", "description",
            "remediation", "evidence", "references", "source", "exploited", "epss")
    return {k: getattr(f, k) for k in keys} | {
        "asset": f.asset.name, "kind": f.asset.kind, "first_seen": stamp(f.first_seen), "last_seen": stamp(f.last_seen)}


def scan_dict(s: Scan) -> dict:
    keys = ("id", "asset_id", "status", "requested_by", "error", "checks", "finding_count")
    return {k: getattr(s, k) for k in keys} | {"asset": s.asset.name, "kind": s.asset.kind} | {
        k: stamp(getattr(s, k)) for k in ("created_at", "started_at", "finished_at")}


def asset_dict(a: Asset) -> dict:
    keys = ("id", "name", "kind", "target", "ports", "authorized", "authorized_by", "authorization_note", "schedule")
    return {k: getattr(a, k) for k in keys} | {k: stamp(getattr(a, k)) for k in ("authorized_at", "next_scan_at", "components_at")}


def component_list(db: Session, actor: str, asset_id: int) -> bytes:
    a = get(db, Asset, asset_id)
    if not a.components:
        raise Problem("No list of packages. Scan a code asset or a container image first", 404)
    out = components.cyclonedx(a.name, a.target.startswith("image:"), a.components_at, a.components)
    audit(db, actor, "components.export", f"asset {asset_id}")
    db.commit()
    return out


def stamp(t) -> str | None:
    return t.isoformat(timespec="seconds") + "Z" if t else None
