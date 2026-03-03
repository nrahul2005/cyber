from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.app.api.deps import RequestContext, get_current_user, get_db, get_request_context
from backend.app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    token_exp_to_datetime,
    verify_password,
)
from backend.app.models.user import User
from backend.app.schemas.auth import (
    ChangePasswordRequest,
    LoginRequest,
    LogoutRequest,
    RefreshTokenRequest,
    RegisterRequest,
    SessionOut,
    TokenResponse,
    UserOut,
)
from backend.app.services.intrusion_service import log_security_event
from backend.app.services.security_policy_service import (
    clear_failed_login_state,
    is_rate_limited,
    is_user_locked,
    register_failed_login,
)
from backend.app.services.token_service import (
    create_refresh_token_record,
    get_active_refresh_token,
    list_user_active_sessions,
    revoke_refresh_token,
    revoke_user_refresh_tokens,
)


router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    if db.query(User).filter(User.username == payload.username).first():
        raise HTTPException(status_code=400, detail="Username already exists")
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(status_code=400, detail="Email already exists")

    user = User(
        username=payload.username,
        email=payload.email,
        password_hash=hash_password(payload.password),
        role="user",
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    context: RequestContext = Depends(get_request_context),
    db: Session = Depends(get_db),
):
    if is_rate_limited(db, payload.username, context.public_ip):
        log_security_event(
            db,
            event_type="login_attempt",
            status="failed",
            public_ip=context.public_ip,
            local_ip=context.local_ip,
            device_info=context.device_info,
            details={"username": payload.username, "reason": "rate_limited"},
            base_threat=20,
        )
        raise HTTPException(status_code=429, detail="Too many login attempts. Try again shortly.")

    user = db.query(User).filter(User.username == payload.username).first()
    if user and is_user_locked(user):
        log_security_event(
            db,
            event_type="login_attempt",
            status="failed",
            public_ip=context.public_ip,
            local_ip=context.local_ip,
            device_info=context.device_info,
            details={"username": payload.username, "reason": "account_locked"},
            user_id=user.id,
            base_threat=25,
        )
        raise HTTPException(status_code=423, detail="Account locked due to repeated failed login attempts.")

    if not user or not verify_password(payload.password, user.password_hash):
        register_failed_login(db, user)
        log_security_event(
            db,
            event_type="login_attempt",
            status="failed",
            public_ip=context.public_ip,
            local_ip=context.local_ip,
            device_info=context.device_info,
            details={"username": payload.username, "reason": "invalid_credentials"},
            base_threat=10,
        )
        raise HTTPException(status_code=401, detail="Invalid username or password")

    if not user.is_active:
        raise HTTPException(status_code=403, detail="User is inactive")

    clear_failed_login_state(db, user)
    access_token = create_access_token(subject=user.username, role=user.role)
    refresh_token = create_refresh_token(subject=user.username, role=user.role)
    refresh_payload = decode_token(refresh_token)
    create_refresh_token_record(
        db,
        user_id=user.id,
        token_jti=refresh_payload["jti"],
        expires_at=token_exp_to_datetime(refresh_payload),
        ip=context.public_ip,
        device_info=context.device_info,
    )

    log_security_event(
        db,
        event_type="login_attempt",
        status="success",
        public_ip=context.public_ip,
        local_ip=context.local_ip,
        device_info=context.device_info,
        details={"username": payload.username, "reason": "login_success"},
        user_id=user.id,
        base_threat=0,
    )

    return TokenResponse(access_token=access_token, refresh_token=refresh_token, user=user)


@router.post("/refresh", response_model=TokenResponse)
def refresh_token(
    payload: RefreshTokenRequest,
    context: RequestContext = Depends(get_request_context),
    db: Session = Depends(get_db),
):
    decoded = decode_token(payload.refresh_token)
    if not decoded or decoded.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    jti = decoded.get("jti")
    if not jti:
        raise HTTPException(status_code=401, detail="Invalid refresh token payload")
    active = get_active_refresh_token(db, jti)
    if not active:
        raise HTTPException(status_code=401, detail="Refresh token revoked or expired")

    username = decoded.get("sub")
    user = db.query(User).filter(User.username == username, User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    revoke_refresh_token(db, jti)
    access_token = create_access_token(subject=user.username, role=user.role)
    refresh_token = create_refresh_token(subject=user.username, role=user.role)
    refresh_payload = decode_token(refresh_token)
    create_refresh_token_record(
        db,
        user_id=user.id,
        token_jti=refresh_payload["jti"],
        expires_at=token_exp_to_datetime(refresh_payload),
        ip=context.public_ip,
        device_info=context.device_info,
    )
    return TokenResponse(access_token=access_token, refresh_token=refresh_token, user=user)


@router.get("/me", response_model=UserOut)
def me(current_user: User = Depends(get_current_user)):
    return current_user


@router.post("/logout")
def logout(payload: LogoutRequest, db: Session = Depends(get_db)):
    decoded = decode_token(payload.refresh_token)
    if decoded and decoded.get("jti"):
        revoke_refresh_token(db, decoded["jti"])
    return {"message": "Logged out"}


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    if payload.current_password == payload.new_password:
        raise HTTPException(status_code=400, detail="New password must be different from current password")

    current_user.password_hash = hash_password(payload.new_password)
    db.add(current_user)
    db.commit()
    revoked = revoke_user_refresh_tokens(db, current_user.id)
    return {"message": "Password changed successfully", "revoked_sessions": revoked}


@router.get("/sessions", response_model=list[SessionOut])
def list_sessions(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return list_user_active_sessions(db, current_user.id)


@router.post("/sessions/revoke-all")
def revoke_all_sessions(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    revoked = revoke_user_refresh_tokens(db, current_user.id)
    return {"message": "All active sessions revoked", "revoked_sessions": revoked}
