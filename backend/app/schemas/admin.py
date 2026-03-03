from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class OverviewResponse(BaseModel):
    total_users: int
    total_encrypted_files: int
    total_logs: int
    failed_events: int
    high_risk_events: int


class ThreatTrendPoint(BaseModel):
    day: str
    avg_risk_score: float


class AttackStat(BaseModel):
    event_type: str
    status: str
    count: int


class IntegrityResponse(BaseModel):
    valid: bool
    message: str


class EncryptedFileAdminOut(BaseModel):
    id: int
    owner_username: str
    original_filename: str
    mime_type: str
    size_bytes: int
    created_at: str


class SecurityConfigOut(BaseModel):
    risk_alert_threshold: int
    lockout_threshold: int
    lockout_minutes: int
    login_rate_limit_per_5m: int
    allowed_countries: str
    backup_retention_days: int
    updated_at: datetime

    model_config = {"from_attributes": True}


class SecurityConfigUpdateRequest(BaseModel):
    risk_alert_threshold: int = Field(ge=1, le=100)
    lockout_threshold: int = Field(ge=1, le=50)
    lockout_minutes: int = Field(ge=1, le=1440)
    login_rate_limit_per_5m: int = Field(ge=1, le=500)
    allowed_countries: str
    backup_retention_days: int = Field(ge=1, le=365)


class IncidentCreateRequest(BaseModel):
    title: str
    severity: str
    summary: str
    source_ip: Optional[str] = None
    related_log_id: Optional[int] = None
    assigned_to: Optional[str] = None


class IncidentUpdateRequest(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None
    summary: Optional[str] = None
    assigned_to: Optional[str] = None


class IncidentOut(BaseModel):
    id: int
    title: str
    severity: str
    status: str
    source_ip: Optional[str]
    related_log_id: Optional[int]
    summary: str
    assigned_to: Optional[str]
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class AuditExportOut(BaseModel):
    id: int
    format: str
    from_ts: datetime
    to_ts: datetime
    file_path: str
    sha256: str
    created_by: int
    created_at: datetime

    model_config = {"from_attributes": True}


class BackupSnapshotOut(BaseModel):
    id: int
    snapshot_name: str
    db_path: str
    archive_path: str
    sha256: str
    created_by: int
    restore_tested: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class BackupRestoreRequest(BaseModel):
    snapshot_id: int


class ModelRunOut(BaseModel):
    id: int
    run_type: str
    sample_count: int
    status: str
    metrics_json: str
    started_at: datetime
    completed_at: Optional[datetime]

    model_config = {"from_attributes": True}
