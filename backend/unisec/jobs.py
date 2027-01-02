"""Starts scans: on the queue if there is one, and by themselves when an asset has a schedule."""
import logging
import threading
from datetime import timedelta

from sqlalchemy import select, update

from . import config, engine, notify, service, watch
from .db import Asset, Scan, TrustCheck, Watched, session, utcnow

log = logging.getLogger("unisec")
TICK = 60  # seconds
RETRY = timedelta(minutes=10)


def enqueue(db, scan: Scan | TrustCheck | Watched) -> bool:
    """False: there is no queue, and the caller has to run it."""
    if not config.broker_url():
        return False
    from . import worker
    task = {TrustCheck: worker.trust, Watched: worker.watched}.get(type(scan), worker.scan)
    try:
        task.delay(scan.id)
    except Exception as e:
        if not isinstance(scan, Watched):
            scan.status, scan.error, scan.finished_at = "failed", "The job queue is not reachable", utcnow()
            db.commit()
        raise service.Problem("The job queue is not reachable", 503) from e
    return True


def start_due() -> int:
    """Start every scan that is due. Safe to call from several processes at once."""
    started = 0
    with session() as db:
        service.reap(db)
        db.commit()
        due = db.execute(select(Asset.id, Asset.schedule, Asset.next_scan_at).where(
            Asset.schedule.is_not(None), Asset.authorized, Asset.next_scan_at <= utcnow())).all()
        for asset_id, schedule, planned in due:
            # Keeps the time of day. After a long pause one scan follows, not one for every day missed.
            step = timedelta(days=service.EVERY[schedule])
            following = planned + step * ((utcnow() - planned) // step + 1)
            mine = db.execute(update(Asset).where(Asset.id == asset_id, Asset.next_scan_at == planned).values(next_scan_at=following))
            db.commit()
            if not mine.rowcount:
                continue  # another process was faster
            scan = None
            try:
                scan = service.create_scan(db, service.SCHEDULE, asset_id)
                if not enqueue(db, scan):
                    engine.execute(scan.id)
                started += 1
            except service.Problem as e:  # for example: somebody is scanning it right now
                log.warning("automatic scan of asset %s not started: %s", asset_id, e)
                if scan:  # the queue is down: do not wait for a whole day or month. This moves the time of day a little
                    db.execute(update(Asset).where(Asset.id == asset_id, Asset.next_scan_at == following).values(next_scan_at=utcnow() + RETRY))
                    db.commit()
        if notify.configured():
            engine.tell_failures(db)
        started += _start_watched(db)
    return started


def _start_watched(db) -> int:
    started = 0
    for watch_id, planned in db.execute(select(Watched.id, Watched.next_check_at).where(Watched.next_check_at <= utcnow()).order_by(Watched.next_check_at)).all():
        mine = db.execute(update(Watched).where(Watched.id == watch_id, Watched.next_check_at == planned).values(next_check_at=utcnow() + watch.EVERY))
        db.commit()
        if not mine.rowcount or not (row := db.get(Watched, watch_id)):
            continue
        watch.begin(db, row)
        try:
            if not enqueue(db, row):
                watch.check(watch_id)
            started += 1
        except service.Problem as e:
            log.warning("watched package %s not checked: %s", watch_id, e)
            db.execute(update(Watched).where(Watched.id == watch_id).values(next_check_at=utcnow() + RETRY, error=str(e)))
            db.commit()
            break  # the others would fail in the same way
    return started


def run_schedule(stop: threading.Event) -> None:
    while not stop.wait(TICK):
        try:
            start_due()
        except Exception:
            log.exception("the schedule could not be read")
