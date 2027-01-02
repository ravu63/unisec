"""Packages that are looked at every day. A new version is compared with the last one that was fine, and a message is sent if it looks bad.

No message must mean that the comparison finished and found nothing. So whatever goes wrong is shown, and told if it goes wrong again.
"""
import logging
import re
from datetime import timedelta

from sqlalchemy import func, select, update

from . import engine, intel, notify, service, targets
from .db import TrustCheck, Watched, session, utcnow
from .scanners import package, trust
from .schema import CheckSkipped

log = logging.getLogger("unisec")
MAX_WATCHED = 200
EVERY = timedelta(days=1)


def add(db, actor: str, packages: str, authorization: str) -> list[Watched]:
    """packages: one or several, separated by blanks or commas. With a version, that one counts as the one in use."""
    if len(authorization.strip()) < 10:
        raise service.Problem("State who allowed reading them and why (at least 10 characters), for example: public packages that we use")
    wanted = {}
    try:
        for x in re.split(r"[\s,]+", packages.strip()):
            if len(targets.package_versions(x)) > 1:
                raise targets.TargetError("Write one version, the one that you use: npm:name@1.0.0")
            ecosystem, name, version = targets.package_name(x)
            # PyPI takes these for the same name
            wanted[f"{ecosystem}:{name if ecosystem == 'npm' else re.sub(r'[-_.]+', '-', name).lower()}"] = version or None
    except targets.TargetError as e:
        service.audit(db, actor, "watch.refused", packages, reason=str(e))
        db.commit()
        raise service.Problem(str(e)) from e
    service.lock(db)
    if known := db.scalars(select(Watched.package).where(Watched.package.in_(wanted))).all():
        raise service.Problem(f"Already watched: {', '.join(sorted(known))}", 409)
    if db.scalar(select(func.count(Watched.id))) + len(wanted) > MAX_WATCHED:
        raise service.Problem(f"At most {MAX_WATCHED} packages can be watched")
    rows = [Watched(package=p, version=v, requested_by=actor, authorization_note=authorization.strip()) for p, v in wanted.items()]
    db.add_all(rows)
    service.audit(db, actor, "watch.add", ", ".join(wanted), authorization=authorization.strip())
    db.commit()
    return rows


def accept(db, actor: str, watch_id: int, seen: str) -> Watched:
    """Somebody looked at the update. From now on, later ones are compared with it. seen: the version that they looked at; meanwhile there may be another."""
    row = service.get(db, Watched, watch_id)
    if not row.seen or row.seen == row.version or row.seen != seen:
        raise service.Problem("There is no such update to accept. Load the list again", 409)
    service.audit(db, actor, "watch.accept", row.package, before=row.version, now=seen, result=row.result)
    row.version, row.result = seen, None
    row.malware = seen if seen in _recorded(row) else None
    db.commit()
    return row


def remove(db, actor: str, watch_id: int) -> None:
    row = service.get(db, Watched, watch_id)
    service.audit(db, actor, "watch.remove", row.package)
    db.delete(row)
    db.commit()


def _recorded(row: Watched) -> list[str]:
    return row.malware.split(", ") if row.malware else []


def _matters(row: Watched) -> dict[str, str]:
    """What somebody should look at: what tells one matter from another -> how it is said. None may hide another"""
    out = {x: x for x in (f"version {v} is recorded as malware" for v in _recorded(row))}
    if row.result:
        what = f"{row.version} to {row.seen}: {row.result}"
        out[what if row.check_id else row.result] = what  # a withdrawn version is no news with every later one
    if row.failures > 1:
        out["failed"] = "could not be checked, several times in a row"
    return out


def alert(row: Watched) -> str | None:
    return "; ".join(_matters(row).values()) or None


def as_dict(row: Watched) -> dict:
    return {k: getattr(row, k) for k in ("id", "package", "version", "seen", "error", "check_id", "requested_by", "authorization_note")} | {
        "alert": alert(row), "accept": bool(row.result), "checked_at": service.stamp(row.checked_at)}


def begin(db, row: Watched) -> None:
    """Runs in the process that plans, which can also count and write if the worker is gone."""
    _tell(db, row)  # what an earlier check could not tell, also because it was stopped
    row.failures, row.error = Watched.failures + 1, "The last check has not finished"
    db.commit()


def check(watch_id: int) -> None:
    """Runs in the worker: only that one reaches the internet."""
    with session() as db:
        row = db.get(Watched, watch_id)
        if not row:
            return
        name, version, failures = row.package, row.version, row.failures  # with this one, see begin()
        try:
            done = _look(db, row) | {"error": None, "failures": 0}
        except CheckSkipped as e:  # switched off on purpose
            done = {"error": str(e), "failures": max(failures - 1, 0)}
        except Exception as e:
            if not isinstance(e, targets.TargetError):
                log.exception("watched package %s could not be checked", name)
            done = {"error": trust.clean(str(e) if isinstance(e, targets.TargetError) else f"{type(e).__name__}: {e}", 2000), "failures": failures}
        # Not through row: meanwhile somebody may have accepted the update, or removed the package. Then tomorrow's check counts
        same = (Watched.id == watch_id, Watched.package == name)  # SQLite gives the number of a removed one to the next
        db.execute(update(Watched).where(*same).values(checked_at=utcnow(), error=done.pop("error"), failures=done.pop("failures")))
        mine = Watched.version == version if version else Watched.version.is_(None)
        if done:
            db.execute(update(Watched).where(*same, mine).values(**done))
        db.commit()
        db.expire_all()
        if row := db.get(Watched, watch_id):
            _tell(db, row)


def _malware(ecosystem: str, name: str, *versions: str) -> str | None:
    """Those that are recorded as malware, separated by commas"""
    bad = {f.evidence.rpartition("==")[2] for f in intel.osv_lookup([(ecosystem, name, v, "") for v in dict.fromkeys(versions)]) if f.rule_id.startswith("malicious.")}
    return ", ".join(v for v in dict.fromkeys(versions) if v in bad) or None


def _look(db, row: Watched) -> dict:
    ecosystem, name, _ = targets.package_name(row.package)
    at = lambda version: f"{row.package}@{version}"
    try:
        newest = package.find(row.package)
    except targets.NotFound:  # bad packages are often removed as a whole
        if row.version and (bad := _malware("npm" if ecosystem == "npm" else "PyPI", name, row.version)):
            return {"malware": bad}
        raise
    latest = newest.version
    targets.package_versions(at(latest))  # the registry wrote it, and it becomes part of other names
    if len(latest) > 100:
        raise targets.TargetError("The registry names a version that is too long")
    version = row.version or latest
    bad = _malware(newest.ecosystem, newest.name, version, latest)
    out = {"version": version, "seen": latest, "malware": bad}
    if latest == version:
        return out | {"result": None}
    if latest == row.seen and row.result:
        return out  # compared already, and nobody has accepted it
    try:
        used = package.find(at(version))
    except targets.NotFound:
        return out | {"result": f"{version} is not in the registry. It may be written wrongly, or withdrawn, as bad versions often are", "check_id": None}
    if newest.published < used.published:  # such as a test version in use, or an older line that is still looked after
        return out | {"seen": version, "result": None}
    c = TrustCheck(target=f"{at(version)}..{latest}", requested_by=service.SCHEDULE, authorization_note=row.authorization_note, status="queued")
    db.add(c)
    service.audit(db, service.SCHEDULE, "trust.start", f"watched {row.package}", target=c.target, ecosystem=ecosystem)
    db.flush()
    service.keep_latest(db, automatic=True)
    db.commit()
    engine.check_trust(c.id)
    db.refresh(c)
    if c.status != "completed" or c.result.startswith("unknown"):
        raise targets.TargetError(f"{latest}: {c.error or c.result}")
    if suspicious(c):
        return out | {"result": c.result, "check_id": c.id}
    if not trust.finished(c.details["checks"]):  # the result does not say so if there are strong signs
        raise targets.TargetError(f"{latest}: the check did not finish")
    if bad:  # the same payload is not new, and a version like this must not become the last one that was fine
        return out | {"result": f"nothing new, but {bad} is a recorded bad version, so look at what both have", "check_id": c.id}
    return out | {"version": latest, "result": None, "check_id": c.id}


def suspicious(c: TrustCheck) -> bool:
    """Something rated medium or worse is new, or may be. What an honest package always had must not be told with every version."""
    return any(trust.fresh(f) for f in c.details["findings"])


def _tell(db, row: Watched) -> None:
    """One message for each matter. What was not sent is tried again tomorrow, also if somebody sets up messages only then."""
    matters = _matters(row)
    told = [x for x in (row.told or "").split("\n") if x in matters]
    for key, what in matters.items() if notify.configured() else ():
        if key in told:
            continue
        titles = []
        if row.result and row.result in what and (c := db.get(TrustCheck, row.check_id) if row.check_id else None) and c.details:
            titles = [f"{f['severity']}: {f['title']}" for f in c.details["findings"] if trust.fresh(f)]
        if not notify.send(*notify.compose_watched(row.package, what, titles)).startswith("error"):  # one way is enough, or that one gets it every day
            told.append(key)
    row.told = "\n".join(told) or None
    db.commit()
