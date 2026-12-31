"""Starts scans: on the queue if there is one, and by themselves when an asset has a schedule."""
import logging
import threading
from datetime import timedelta

from sqlalchemy import select, update

from . import config, engine, service
from .db import Asset, Scan, session, utcnow

log = logging.getLogger("unisec")
TICK = 60  # seconds


def enqueue(db, scan: Scan) -> bool:
    """False: there is no queue, and the caller has to run the scan."""
    if not config.broker_url():
        return False
    from .worker import scan as task
    try:
        task.delay(scan.id)
    except Exception as e:
        scan.status, scan.error = "failed", "The job queue is not reachable"
        db.commit()
        raise service.Problem(scan.error, 503) from e
    return True


def start_due() -> int:
    """Start every scan that is due. Safe to call from several processes at once."""
    started = 0
    with session() as db:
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
            try:
                scan = service.create_scan(db, service.SCHEDULE, asset_id)
                if not enqueue(db, scan):
                    engine.execute(scan.id)
                started += 1
            except service.Problem as e:  # for example: somebody is scanning it right now
                log.warning("automatic scan of asset %s not started: %s", asset_id, e)
    return started


def run_schedule(stop: threading.Event) -> None:
    while not stop.wait(TICK):
        try:
            start_due()
        except Exception:
            log.exception("the schedule could not be read")
