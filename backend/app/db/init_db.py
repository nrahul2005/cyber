from pathlib import Path

from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.core.security import ensure_rsa_keys, hash_password
from backend.app.db.base import Base
from backend.app.db.migrations import run_migrations
from backend.app.db.session import SessionLocal, engine
from backend.app import models  # noqa: F401
from backend.app.models.security_config import SecurityConfig
from backend.app.models.user import User


def _ensure_storage_dirs() -> None:
    for directory in [
        settings.encrypted_storage,
        settings.original_storage,
        settings.decrypted_storage,
        settings.honeypot_storage,
        settings.export_storage,
        settings.backup_storage,
        settings.model_storage,
        str(Path(settings.database_url.replace("sqlite:///", "")).parent),
    ]:
        Path(directory).mkdir(parents=True, exist_ok=True)


def _ensure_security_config(db: Session) -> None:
    config = db.query(SecurityConfig).first()
    if config:
        return

    config = SecurityConfig(
        risk_alert_threshold=settings.risk_alert_threshold,
        lockout_threshold=settings.lockout_threshold,
        lockout_minutes=settings.lockout_minutes,
        login_rate_limit_per_5m=settings.login_rate_limit_per_5m,
        allowed_countries=settings.allowed_countries,
        backup_retention_days=settings.backup_retention_days,
    )
    db.add(config)
    db.commit()


def init_db() -> None:
    _ensure_storage_dirs()
    ensure_rsa_keys()
    Base.metadata.create_all(bind=engine)
    run_migrations()

    with SessionLocal() as db:
        existing_admin = db.query(User).filter(User.username == settings.admin_username).first()
        if not existing_admin:
            admin = User(
                username=settings.admin_username,
                email=settings.admin_email,
                password_hash=hash_password(settings.admin_password),
                role="admin",
                is_active=True,
            )
            db.add(admin)
            db.commit()

        _ensure_security_config(db)
