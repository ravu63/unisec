from celery import Celery

from . import config, engine, watch

celery = Celery("unisec", broker=config.broker_url() or "memory://")
celery.conf.update(task_ignore_result=True, task_time_limit=5400, worker_prefetch_multiplier=1,
                   task_serializer="json", accept_content=["json"], broker_connection_retry_on_startup=True)


@celery.task(name="unisec.scan")
def scan(scan_id: int) -> None:
    engine.execute(scan_id)


@celery.task(name="unisec.trust")
def trust(check_id: int) -> None:
    engine.check_trust(check_id)


@celery.task(name="unisec.watch")
def watched(watch_id: int) -> None:
    watch.check(watch_id)
