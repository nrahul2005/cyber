import json
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.models.access_log import AccessLog
from backend.app.models.model_run import ModelRun
from models.anomaly_model import scorer


def _build_vectors_from_logs(logs: list[AccessLog]) -> list[list[float]]:
    vectors: list[list[float]] = []
    ip_hour_count: dict[tuple[str, int], int] = {}

    for log in logs:
        key = (log.public_ip, log.timestamp.hour if log.timestamp else 0)
        ip_hour_count[key] = ip_hour_count.get(key, 0) + 1

    for log in logs:
        details = (log.details or "").lower()
        unusual_country = 1.0 if "\"unusual_country\": true" in details else 0.0
        hour = float(log.timestamp.hour if log.timestamp else 0)
        key = (log.public_ip, int(hour))
        freq = min(10.0, ip_hour_count.get(key, 0) / 5.0)
        vectors.append(
            [
                1.0 if log.status == "failed" else 0.0,
                1.0 if log.event_type == "honeypot_access" else 0.0,
                unusual_country,
                float(log.threat_delta or 0),
                hour,
                freq,
            ]
        )
    return vectors


def retrain_model(db: Session, run_type: str = "manual", lookback_days: int = 30, limit: int = 2000) -> ModelRun:
    run = ModelRun(run_type=run_type, status="started", sample_count=0, metrics_json="{}")
    db.add(run)
    db.commit()
    db.refresh(run)

    since = datetime.utcnow() - timedelta(days=lookback_days)
    logs = (
        db.query(AccessLog)
        .filter(AccessLog.timestamp >= since)
        .order_by(desc(AccessLog.timestamp))
        .limit(limit)
        .all()
    )
    vectors = _build_vectors_from_logs(logs)
    model_path = str(Path(settings.model_storage) / "isolation_forest.joblib")
    scorer.set_model_path(model_path)
    metrics = scorer.train(vectors)

    run.sample_count = len(vectors)
    run.status = "completed" if metrics.get("trained") else "skipped"
    run.metrics_json = json.dumps(metrics)
    run.completed_at = datetime.utcnow()
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def latest_model_status(db: Session) -> ModelRun | None:
    return db.query(ModelRun).order_by(ModelRun.started_at.desc()).first()

