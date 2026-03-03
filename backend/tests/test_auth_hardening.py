from datetime import datetime, timedelta

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.core.security import create_refresh_token, decode_token, hash_password, token_exp_to_datetime
from backend.app.db.base import Base
from backend.app.models.access_log import AccessLog
from backend.app.models.security_config import SecurityConfig
from backend.app.models.user import User
from backend.app.services.security_policy_service import is_rate_limited, register_failed_login
from backend.app.services.token_service import create_refresh_token_record, get_active_refresh_token, revoke_refresh_token


def _session():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    return sessionmaker(bind=engine, autocommit=False, autoflush=False)()


def test_refresh_token_rotation_primitives():
    db = _session()
    user = User(username="alice", email="alice@example.com", password_hash=hash_password("Password123!"), role="user")
    db.add(user)
    db.add(SecurityConfig(updated_at=datetime.utcnow()))
    db.commit()
    db.refresh(user)

    refresh = create_refresh_token(subject=user.username, role=user.role)
    payload = decode_token(refresh)
    assert payload and payload.get("jti")

    record = create_refresh_token_record(
        db,
        user_id=user.id,
        token_jti=payload["jti"],
        expires_at=token_exp_to_datetime(payload),
        ip="1.1.1.1",
        device_info="pytest",
    )
    assert get_active_refresh_token(db, record.token_jti) is not None
    revoke_refresh_token(db, record.token_jti)
    assert get_active_refresh_token(db, record.token_jti) is None


def test_rate_limit_and_lockout_tracking():
    db = _session()
    user = User(username="bob", email="bob@example.com", password_hash=hash_password("Password123!"), role="user")
    db.add(user)
    db.add(
        SecurityConfig(
            risk_alert_threshold=70,
            lockout_threshold=3,
            lockout_minutes=30,
            login_rate_limit_per_5m=2,
            allowed_countries="US,CA",
            backup_retention_days=14,
            updated_at=datetime.utcnow(),
        )
    )
    db.commit()
    db.refresh(user)

    now = datetime.utcnow()
    db.add(
        AccessLog(
            user_id=user.id,
            event_type="login_attempt",
            status="failed",
            public_ip="2.2.2.2",
            local_ip="127.0.0.1",
            country="US",
            device_info="pytest",
            details='{"username":"bob"}',
            threat_delta=10,
            risk_score=40,
            timestamp=now - timedelta(minutes=1),
            previous_hash="0" * 64,
            current_hash="a" * 64,
        )
    )
    db.add(
        AccessLog(
            user_id=user.id,
            event_type="login_attempt",
            status="failed",
            public_ip="2.2.2.2",
            local_ip="127.0.0.1",
            country="US",
            device_info="pytest",
            details='{"username":"bob"}',
            threat_delta=12,
            risk_score=50,
            timestamp=now - timedelta(minutes=2),
            previous_hash="a" * 64,
            current_hash="b" * 64,
        )
    )
    db.commit()

    assert is_rate_limited(db, "bob", "2.2.2.2") is True

    register_failed_login(db, user)
    register_failed_login(db, user)
    register_failed_login(db, user)
    db.refresh(user)
    assert user.locked_until is not None

