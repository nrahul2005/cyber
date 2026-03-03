from datetime import datetime, timedelta
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.app.api.deps import get_admin_user, get_db
from backend.app.core.hash_chain import verify_log_chain
from backend.app.models.access_log import AccessLog
from backend.app.models.audit_export import AuditExport
from backend.app.models.encrypted_file import EncryptedFile
from backend.app.models.incident import Incident
from backend.app.models.user import User
from backend.app.schemas.admin import (
    AttackStat,
    AuditExportOut,
    BackupRestoreRequest,
    BackupSnapshotOut,
    EncryptedFileAdminOut,
    IncidentCreateRequest,
    IncidentOut,
    IncidentUpdateRequest,
    IntegrityResponse,
    ModelRunOut,
    OverviewResponse,
    SecurityConfigOut,
    SecurityConfigUpdateRequest,
    ThreatTrendPoint,
)
from backend.app.services.audit_service import export_audit_logs
from backend.app.services.backup_service import create_backup_snapshot, list_backups, prune_old_backups, restore_backup_snapshot
from backend.app.services.incident_service import create_incident
from backend.app.services.ml_ops_service import latest_model_status, retrain_model
from backend.app.services.security_policy_service import get_security_config


router = APIRouter(prefix="/admin", tags=["Admin Dashboard"])


@router.get("/overview", response_model=OverviewResponse)
def overview(
    _: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    config = get_security_config(db)
    total_users = db.query(func.count(User.id)).scalar() or 0
    total_encrypted_files = db.query(func.count(EncryptedFile.id)).scalar() or 0
    total_logs = db.query(func.count(AccessLog.id)).scalar() or 0
    failed_events = db.query(func.count(AccessLog.id)).filter(AccessLog.status == "failed").scalar() or 0
    high_risk_events = (
        db.query(func.count(AccessLog.id))
        .filter(AccessLog.risk_score >= config.risk_alert_threshold)
        .scalar()
        or 0
    )

    return OverviewResponse(
        total_users=total_users,
        total_encrypted_files=total_encrypted_files,
        total_logs=total_logs,
        failed_events=failed_events,
        high_risk_events=high_risk_events,
    )


@router.get("/threat-trend", response_model=list[ThreatTrendPoint])
def threat_trend(
    days: int = Query(default=30, ge=1, le=90),
    _: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    since = datetime.utcnow() - timedelta(days=days)
    rows = (
        db.query(
            func.date(AccessLog.timestamp).label("day"),
            func.avg(AccessLog.risk_score).label("avg_risk_score"),
        )
        .filter(AccessLog.timestamp >= since)
        .group_by(func.date(AccessLog.timestamp))
        .order_by(func.date(AccessLog.timestamp))
        .all()
    )
    return [ThreatTrendPoint(day=row.day, avg_risk_score=float(row.avg_risk_score)) for row in rows]


@router.get("/attack-stats", response_model=list[AttackStat])
def attack_stats(
    _: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(
            AccessLog.event_type,
            AccessLog.status,
            func.count(AccessLog.id).label("count"),
        )
        .group_by(AccessLog.event_type, AccessLog.status)
        .order_by(func.count(AccessLog.id).desc())
        .all()
    )
    return [AttackStat(event_type=row.event_type, status=row.status, count=row.count) for row in rows]


@router.get("/log-integrity-check", response_model=IntegrityResponse)
def log_integrity_check(
    _: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    logs = db.query(AccessLog).order_by(AccessLog.id.asc()).all()
    valid, message = verify_log_chain(logs)
    return IntegrityResponse(valid=valid, message=message)


@router.get("/encrypted-files", response_model=list[EncryptedFileAdminOut])
def encrypted_files(
    _: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(EncryptedFile, User.username)
        .join(User, EncryptedFile.owner_id == User.id)
        .order_by(EncryptedFile.created_at.desc())
        .all()
    )
    return [
        EncryptedFileAdminOut(
            id=record.id,
            owner_username=username,
            original_filename=record.original_filename,
            mime_type=record.mime_type,
            size_bytes=record.size_bytes,
            created_at=record.created_at.isoformat(),
        )
        for record, username in rows
    ]


@router.get("/security-config", response_model=SecurityConfigOut)
def get_security_policy(
    _: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    return get_security_config(db)


@router.put("/security-config", response_model=SecurityConfigOut)
def update_security_policy(
    payload: SecurityConfigUpdateRequest,
    _: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    config = get_security_config(db)
    config.risk_alert_threshold = payload.risk_alert_threshold
    config.lockout_threshold = payload.lockout_threshold
    config.lockout_minutes = payload.lockout_minutes
    config.login_rate_limit_per_5m = payload.login_rate_limit_per_5m
    config.allowed_countries = payload.allowed_countries
    config.backup_retention_days = payload.backup_retention_days
    config.updated_at = datetime.utcnow()
    db.add(config)
    db.commit()
    db.refresh(config)
    return config


@router.post("/incidents", response_model=IncidentOut)
def create_manual_incident(
    payload: IncidentCreateRequest,
    _: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    return create_incident(
        db,
        title=payload.title,
        severity=payload.severity,
        summary=payload.summary,
        source_ip=payload.source_ip,
        related_log_id=payload.related_log_id,
        assigned_to=payload.assigned_to,
    )


@router.get("/incidents", response_model=list[IncidentOut])
def get_incidents(
    status: str | None = Query(default=None),
    _: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    query = db.query(Incident)
    if status:
        query = query.filter(Incident.status == status)
    return query.order_by(Incident.created_at.desc()).all()


@router.patch("/incidents/{incident_id}", response_model=IncidentOut)
def update_incident(
    incident_id: int,
    payload: IncidentUpdateRequest,
    _: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    if payload.status is not None:
        incident.status = payload.status
    if payload.severity is not None:
        incident.severity = payload.severity
    if payload.summary is not None:
        incident.summary = payload.summary
    if payload.assigned_to is not None:
        incident.assigned_to = payload.assigned_to
    incident.updated_at = datetime.utcnow()
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident


@router.get("/audit/export", response_model=AuditExportOut)
def export_audit(
    format: str = Query(pattern="^(json|csv)$"),
    from_ts: datetime = Query(alias="from"),
    to_ts: datetime = Query(alias="to"),
    admin: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    if from_ts >= to_ts:
        raise HTTPException(status_code=400, detail="'from' must be earlier than 'to'")
    return export_audit_logs(db, export_format=format, from_ts=from_ts, to_ts=to_ts, created_by=admin.id)


@router.get("/audit/export/{export_id}/manifest")
def export_manifest(
    export_id: int,
    _: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    row = db.query(AuditExport).filter(AuditExport.id == export_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Audit export not found")
    return {
        "id": row.id,
        "format": row.format,
        "sha256": row.sha256,
        "file_path": row.file_path,
        "created_at": row.created_at.isoformat(),
    }


@router.get("/audit/export/{export_id}/download")
def download_export(
    export_id: int,
    _: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    row = db.query(AuditExport).filter(AuditExport.id == export_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Audit export not found")

    path = Path(row.file_path)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Export file missing on disk")
    return FileResponse(path=str(path), filename=path.name)


@router.post("/backup/create", response_model=BackupSnapshotOut)
def create_backup(
    admin: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    snapshot = create_backup_snapshot(db, created_by=admin.id)
    config = get_security_config(db)
    prune_old_backups(db, config.backup_retention_days)
    return snapshot


@router.get("/backup/list", response_model=list[BackupSnapshotOut])
def get_backup_list(
    _: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    return list_backups(db)


@router.post("/backup/restore")
def restore_backup(
    payload: BackupRestoreRequest,
    _: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    try:
        return restore_backup_snapshot(db, snapshot_id=payload.snapshot_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/ml/retrain", response_model=ModelRunOut)
def trigger_retrain(
    _: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    return retrain_model(db, run_type="manual")


@router.get("/ml/status", response_model=ModelRunOut | None)
def model_status(
    _: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    return latest_model_status(db)
