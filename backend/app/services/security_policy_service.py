from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.models.access_log import AccessLog
from backend.app.models.security_config import SecurityConfig
from backend.app.models.user import User


def get_security_config(db: Session) -> SecurityConfig:
    config = db.query(SecurityConfig).first()
    if not config:
        raise RuntimeError("Security configuration missing. Initialize DB first.")
    return config


def allowed_country_list(config: SecurityConfig) -> list[str]:
    return [item.strip().upper() for item in (config.allowed_countries or "").split(",") if item.strip()]


def is_rate_limited(db: Session, username: str, public_ip: str) -> bool:
    config = get_security_config(db)
    since = datetime.utcnow() - timedelta(minutes=5)

    recent_failed = (
        db.query(AccessLog)
        .filter(
            AccessLog.event_type == "login_attempt",
            AccessLog.status == "failed",
            AccessLog.timestamp >= since,
            AccessLog.public_ip == public_ip,
        )
        .order_by(desc(AccessLog.timestamp))
        .all()
    )
    count_for_user = 0
    for log in recent_failed:
        detail_text = log.details or "{}"
        try:
            import json

            detail_data = json.loads(detail_text)
        except Exception:
            detail_data = {}
        if str(detail_data.get("username", "")).lower() == username.lower():
            count_for_user += 1

    return count_for_user >= config.login_rate_limit_per_5m


def is_user_locked(user: User) -> bool:
    if not user.locked_until:
        return False
    return user.locked_until > datetime.utcnow()


def register_failed_login(db: Session, user: Optional[User]) -> None:
    if not user:
        return
    config = get_security_config(db)
    user.failed_login_count = int(user.failed_login_count or 0) + 1
    user.last_failed_login_at = datetime.utcnow()
    if user.failed_login_count >= config.lockout_threshold:
        user.locked_until = datetime.utcnow() + timedelta(minutes=config.lockout_minutes)
        user.failed_login_count = 0
    db.add(user)
    db.commit()


def clear_failed_login_state(db: Session, user: User) -> None:
    user.failed_login_count = 0
    user.last_failed_login_at = None
    user.locked_until = None
    db.add(user)
    db.commit()
