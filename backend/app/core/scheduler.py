import logging
from typing import Optional

from apscheduler.schedulers.background import BackgroundScheduler

from backend.app.core.config import settings
from backend.app.db.session import SessionLocal
from backend.app.services.ml_ops_service import retrain_model


logger = logging.getLogger(__name__)
_scheduler: Optional[BackgroundScheduler] = None


def _nightly_retrain_job() -> None:
    with SessionLocal() as db:
        run = retrain_model(db, run_type="scheduled")
        logger.info("Nightly model retrain finished with status=%s, samples=%s", run.status, run.sample_count)


def start_scheduler() -> None:
    global _scheduler
    if not settings.scheduler_enabled:
        logger.info("Scheduler disabled by configuration.")
        return
    if _scheduler and _scheduler.running:
        return

    scheduler = BackgroundScheduler()
    scheduler.add_job(_nightly_retrain_job, trigger="cron", hour=2, minute=0, id="nightly_retrain", replace_existing=True)
    scheduler.start()
    _scheduler = scheduler
    logger.info("Background scheduler started.")


def stop_scheduler() -> None:
    global _scheduler
    if _scheduler and _scheduler.running:
        _scheduler.shutdown(wait=False)
        logger.info("Background scheduler stopped.")
    _scheduler = None
