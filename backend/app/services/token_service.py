from datetime import datetime
from typing import Optional

from sqlalchemy.orm import Session

from backend.app.models.refresh_token import RefreshToken


def create_refresh_token_record(
    db: Session,
    *,
    user_id: int,
    token_jti: str,
    expires_at: datetime,
    ip: str,
    device_info: str,
) -> RefreshToken:
    record = RefreshToken(
        user_id=user_id,
        token_jti=token_jti,
        expires_at=expires_at,
        ip=ip,
        device_info=device_info,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def get_active_refresh_token(db: Session, token_jti: str) -> Optional[RefreshToken]:
    return (
        db.query(RefreshToken)
        .filter(
            RefreshToken.token_jti == token_jti,
            RefreshToken.revoked_at.is_(None),
            RefreshToken.expires_at > datetime.utcnow(),
        )
        .first()
    )


def revoke_refresh_token(db: Session, token_jti: str) -> None:
    record = db.query(RefreshToken).filter(RefreshToken.token_jti == token_jti).first()
    if not record or record.revoked_at:
        return
    record.revoked_at = datetime.utcnow()
    db.add(record)
    db.commit()


def revoke_user_refresh_tokens(db: Session, user_id: int) -> int:
    records = (
        db.query(RefreshToken)
        .filter(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        .all()
    )
    now = datetime.utcnow()
    for record in records:
        record.revoked_at = now
        db.add(record)
    db.commit()
    return len(records)


def list_user_active_sessions(db: Session, user_id: int) -> list[RefreshToken]:
    return (
        db.query(RefreshToken)
        .filter(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        .order_by(RefreshToken.created_at.desc())
        .all()
    )
