import hashlib
import json
from datetime import datetime
from pathlib import Path
from uuid import uuid4
from zipfile import ZIP_DEFLATED, ZipFile

from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.models.backup_snapshot import BackupSnapshot
from backend.app.models.encrypted_file import EncryptedFile
from backend.app.models.security_config import SecurityConfig


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _db_path() -> Path:
    return Path(settings.database_url.replace("sqlite:///", ""))


def create_backup_snapshot(db: Session, created_by: int) -> BackupSnapshot:
    backup_dir = Path(settings.backup_storage)
    backup_dir.mkdir(parents=True, exist_ok=True)

    now = datetime.utcnow()
    snapshot_name = f"snapshot_{now.strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:6]}"
    archive_path = backup_dir / f"{snapshot_name}.zip"

    db_file = _db_path()
    encrypted_files = db.query(EncryptedFile).all()
    security_config = db.query(SecurityConfig).first()
    metadata_payload = {
        "created_at": now.isoformat(),
        "encrypted_files_count": len(encrypted_files),
        "encrypted_files": [
            {
                "id": item.id,
                "owner_id": item.owner_id,
                "original_filename": item.original_filename,
                "encrypted_path": item.encrypted_path,
                "created_at": item.created_at.isoformat(),
            }
            for item in encrypted_files
        ],
        "security_config": {
            "risk_alert_threshold": security_config.risk_alert_threshold if security_config else None,
            "lockout_threshold": security_config.lockout_threshold if security_config else None,
            "lockout_minutes": security_config.lockout_minutes if security_config else None,
            "login_rate_limit_per_5m": security_config.login_rate_limit_per_5m if security_config else None,
            "allowed_countries": security_config.allowed_countries if security_config else None,
        },
    }

    with ZipFile(archive_path, "w", compression=ZIP_DEFLATED) as archive:
        if db_file.exists():
            archive.write(db_file, arcname="database/cyber_security.db")
        archive.writestr("metadata/encrypted_files.json", json.dumps(metadata_payload, indent=2))

    checksum = _sha256_file(archive_path)
    record = BackupSnapshot(
        snapshot_name=snapshot_name,
        db_path=str(db_file),
        archive_path=str(archive_path),
        sha256=checksum,
        created_by=created_by,
        restore_tested=False,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return record


def list_backups(db: Session) -> list[BackupSnapshot]:
    return db.query(BackupSnapshot).order_by(BackupSnapshot.created_at.desc()).all()


def restore_backup_snapshot(db: Session, snapshot_id: int) -> dict:
    snapshot = db.query(BackupSnapshot).filter(BackupSnapshot.id == snapshot_id).first()
    if not snapshot:
        raise ValueError("Backup snapshot not found")

    archive_path = Path(snapshot.archive_path)
    if not archive_path.exists():
        raise ValueError("Backup archive is missing on disk")

    restore_root = archive_path.parent / "restored"
    restore_root.mkdir(parents=True, exist_ok=True)
    restore_path = restore_root / f"restored_{snapshot.snapshot_name}_{uuid4().hex[:6]}"
    restore_path.mkdir(parents=True, exist_ok=True)

    with ZipFile(archive_path, "r") as archive:
        archive.extractall(restore_path)

    db_file = restore_path / "database" / "cyber_security.db"
    if not db_file.exists():
        raise ValueError("Restored backup did not include database file")

    snapshot.restore_tested = True
    db.add(snapshot)
    db.commit()

    return {"restore_path": str(restore_path), "restored_db": str(db_file)}


def prune_old_backups(db: Session, keep_days: int) -> int:
    cutoff = datetime.utcnow().timestamp() - (keep_days * 86400)
    removed = 0
    for row in db.query(BackupSnapshot).all():
        archive = Path(row.archive_path)
        if not archive.exists():
            continue
        if archive.stat().st_mtime < cutoff:
            archive.unlink(missing_ok=True)
            db.delete(row)
            removed += 1
    if removed:
        db.commit()
    return removed
