import csv
import hashlib
import json
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.models.access_log import AccessLog
from backend.app.models.audit_export import AuditExport


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def export_audit_logs(
    db: Session,
    *,
    export_format: str,
    from_ts: datetime,
    to_ts: datetime,
    created_by: int,
) -> AuditExport:
    logs = (
        db.query(AccessLog)
        .filter(AccessLog.timestamp >= from_ts, AccessLog.timestamp <= to_ts)
        .order_by(AccessLog.timestamp.asc())
        .all()
    )

    export_dir = Path(settings.export_storage)
    export_dir.mkdir(parents=True, exist_ok=True)
    base_name = f"audit_{from_ts.strftime('%Y%m%d%H%M%S')}_{to_ts.strftime('%Y%m%d%H%M%S')}_{uuid4().hex[:8]}"

    if export_format == "json":
        path = export_dir / f"{base_name}.json"
        payload = [
            {
                "id": log.id,
                "user_id": log.user_id,
                "event_type": log.event_type,
                "status": log.status,
                "public_ip": log.public_ip,
                "local_ip": log.local_ip,
                "country": log.country,
                "device_info": log.device_info,
                "details": log.details,
                "threat_delta": log.threat_delta,
                "risk_score": log.risk_score,
                "timestamp": log.timestamp.isoformat(),
                "previous_hash": log.previous_hash,
                "current_hash": log.current_hash,
            }
            for log in logs
        ]
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    else:
        path = export_dir / f"{base_name}.csv"
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(
                [
                    "id",
                    "user_id",
                    "event_type",
                    "status",
                    "public_ip",
                    "local_ip",
                    "country",
                    "device_info",
                    "details",
                    "threat_delta",
                    "risk_score",
                    "timestamp",
                    "previous_hash",
                    "current_hash",
                ]
            )
            for log in logs:
                writer.writerow(
                    [
                        log.id,
                        log.user_id,
                        log.event_type,
                        log.status,
                        log.public_ip,
                        log.local_ip,
                        log.country,
                        log.device_info,
                        log.details,
                        log.threat_delta,
                        log.risk_score,
                        log.timestamp.isoformat(),
                        log.previous_hash,
                        log.current_hash,
                    ]
                )

    checksum = _sha256_file(path)
    record = AuditExport(
        format=export_format,
        from_ts=from_ts,
        to_ts=to_ts,
        file_path=str(path),
        sha256=checksum,
        created_by=created_by,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record

