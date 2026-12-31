"""Authentication, registration, profile, and session management routes."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import User, UserSession
from app.schemas import (
    PasswordChangeRequest,
    SessionOut,
    TokenResponse,
    UserDetail,
    UserLoginRequest,
    UserProfileUpdate,
    UserRegisterRequest,
)
from app.security import (
    bearer_scheme,
    create_access_token,
    decode_token,
    get_client_ip,
    get_current_user,
    hash_password,
    log_activity,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.get("/demo-accounts")
def list_demo_accounts(db: Session = Depends(get_db)):
    if not settings.demo_mode:
        return {"demo_mode": False, "accounts": []}
    demo_users = (
        db.query(User)
        .filter(User.is_demo.is_(True), User.is_active.is_(True))
        .order_by(User.id.asc())
        .all()
    )
    return {
        "demo_mode": True,
        "note": "Sample evaluation accounts only. Never use demo passwords in production.",
        "accounts": [
            {
                "username": u.username,
                "email": u.email,
                "full_name": u.full_name,
                "role": u.role,
                "title": u.title,
                "avatar_url": u.avatar_url,
                "department": u.department,
            }
            for u in demo_users
        ],
    }


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(payload: UserRegisterRequest, request: Request, db: Session = Depends(get_db)):
    existing = (
        db.query(User)
        .filter(
            or_(
                func.lower(User.email) == payload.email.lower(),
                func.lower(User.username) == payload.username.lower(),
            )
        )
        .first()
    )
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with that email or username already exists.")

    total_users = db.query(User).count()
    assigned_role = "admin" if total_users == 0 else "forensic_analyst"
    badge_num = f"TRC-{1000 + total_users + 1}"

    user = User(
        email=payload.email.lower(),
        username=payload.username.lower(),
        full_name=payload.full_name.strip(),
        role=assigned_role,
        badge_number=badge_num,
        department=payload.department or "Digital Forensics Unit",
        title=payload.title or "Forensic Analyst",
        status="online",
        is_active=True,
        is_demo=False,
        password_hash=hash_password(payload.password),
        last_login_at=datetime.now(timezone.utc),
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    token, _ = create_access_token(user, db, request)
    log_activity(
        db,
        user.id,
        "user.register",
        "user",
        f"Registered new account '{user.username}' with role '{user.role}'.",
        entity_id=str(user.id),
        ip_address=get_client_ip(request),
    )
    return TokenResponse(access_token=token, user=UserDetail.model_validate(user))


@router.post("/login", response_model=TokenResponse)
def login(payload: UserLoginRequest, request: Request, db: Session = Depends(get_db)):
    ident = payload.identifier.strip().lower()
    user = (
        db.query(User)
        .filter(or_(func.lower(User.email) == ident, func.lower(User.username) == ident))
        .first()
    )
    if not user or not verify_password(payload.password, user.password_hash):
        log_activity(
            db,
            None,
            "auth.login_failed",
            "user",
            f"Failed login attempt for identifier '{ident}'.",
            severity="warning",
            ip_address=get_client_ip(request),
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="This account has been deactivated.")

    user.last_login_at = datetime.now(timezone.utc)
    user.status = "online"
    db.commit()
    db.refresh(user)

    token, _ = create_access_token(user, db, request)
    log_activity(
        db,
        user.id,
        "auth.login",
        "user",
        f"Investigator '{user.username}' signed in.",
        entity_id=str(user.id),
        ip_address=get_client_ip(request),
    )
    return TokenResponse(access_token=token, user=UserDetail.model_validate(user))


@router.post("/logout")
def logout(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if credentials:
        payload = decode_token(credentials.credentials)
        jti = payload.get("jti")
        if jti:
            session = db.query(UserSession).filter(UserSession.token_jti == jti).first()
            if session:
                session.is_revoked = True
                db.commit()
    log_activity(
        db,
        current_user.id,
        "auth.logout",
        "user",
        f"Investigator '{current_user.username}' signed out.",
        entity_id=str(current_user.id),
        ip_address=get_client_ip(request),
    )
    return {"message": "Logged out successfully."}


@router.get("/me", response_model=UserDetail)
def get_me(current_user: User = Depends(get_current_user)):
    return UserDetail.model_validate(current_user)


@router.patch("/me", response_model=UserDetail)
def update_me(
    payload: UserProfileUpdate,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(current_user, field, value)
    db.commit()
    db.refresh(current_user)
    log_activity(
        db,
        current_user.id,
        "user.profile_updated",
        "user",
        f"Updated profile settings for '{current_user.username}'.",
        entity_id=str(current_user.id),
        ip_address=get_client_ip(request),
    )
    return UserDetail.model_validate(current_user)


@router.post("/change-password")
def change_password(
    payload: PasswordChangeRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if current_user.is_demo:
        raise HTTPException(status_code=400, detail="Password changes are disabled on shared demo accounts.")
    if not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    current_user.password_hash = hash_password(payload.new_password)
    db.commit()
    log_activity(
        db,
        current_user.id,
        "auth.password_changed",
        "user",
        "Investigator updated account password.",
        entity_id=str(current_user.id),
        severity="warning",
        ip_address=get_client_ip(request),
    )
    return {"message": "Password updated successfully."}


@router.get("/sessions", response_model=list[SessionOut])
def list_sessions(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    current_jti = decode_token(credentials.credentials).get("jti") if credentials else None
    sessions = (
        db.query(UserSession)
        .filter(UserSession.user_id == current_user.id)
        .order_by(UserSession.created_at.desc())
        .limit(20)
        .all()
    )
    out = []
    for s in sessions:
        item = SessionOut.model_validate(s)
        item.is_current = s.token_jti == current_jti
        out.append(item)
    return out


@router.delete("/sessions/{session_id}")
def revoke_session(
    session_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    session = (
        db.query(UserSession)
        .filter(UserSession.id == session_id, UserSession.user_id == current_user.id)
        .first()
    )
    if not session:
        raise HTTPException(status_code=404, detail="Session not found.")
    session.is_revoked = True
    db.commit()
    return {"message": "Session revoked."}
