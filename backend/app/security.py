"""Security utilities: bcrypt hashing, JWT auth, RBAC, safe file handling, rate limiting."""

from __future__ import annotations

import hashlib
import os
import re
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterable, Optional

import bcrypt
import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import ActivityLog, ChainOfCustodyEvent, Evidence, User, UserSession

bearer_scheme = HTTPBearer(auto_error=False)

ALLOWED_EXTENSIONS = {
    ".pdf", ".docx", ".txt", ".csv", ".jpg", ".jpeg", ".png",
    ".zip", ".pcap", ".pcapng", ".evtx", ".log", ".json", ".eml",
}

ROLE_HIERARCHY = {
    "viewer": 1,
    "forensic_analyst": 2,
    "lead_investigator": 3,
    "admin": 4,
}


def hash_password(password: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False


def create_access_token(user: User, db: Session, request: Optional[Request] = None) -> tuple[str, UserSession]:
    jti = uuid.uuid4().hex
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=settings.access_token_expire_minutes)
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, settings.secret_key, algorithm=settings.algorithm)
    session = UserSession(
        user_id=user.id,
        token_jti=jti,
        user_agent=(request.headers.get("user-agent", "")[:250] if request else "TRACE-Client"),
        ip_address=get_client_ip(request),
        expires_at=expires_at,
    )
    db.add(session)
    db.commit()
    db.refresh(session)
    return token, session


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, settings.secret_key, algorithms=[settings.algorithm])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session token expired. Please log in again.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication token.")


def get_client_ip(request: Optional[Request]) -> str:
    if not request:
        return "127.0.0.1"
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return request.client.host if request.client else "127.0.0.1"


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if not credentials or not credentials.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    payload = decode_token(credentials.credentials)
    jti = payload.get("jti")
    sub = payload.get("sub")
    if not sub or not jti:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed authentication token.")

    session = db.query(UserSession).filter(UserSession.token_jti == jti).first()
    if not session or session.is_revoked:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session has been revoked.")

    user = db.query(User).filter(User.id == int(sub), User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account not found or inactive.")
    return user


def require_roles(allowed_roles: Iterable[str]) -> Callable:
    allowed = set(allowed_roles)

    def _checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions. Required role: {', '.join(sorted(allowed))}.",
            )
        return current_user

    return _checker


def require_write_access(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role == "viewer":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Viewer accounts have read-only access.",
        )
    return current_user


def sanitize_filename(filename: str) -> str:
    """Prevent path traversal and control characters while preserving readability."""
    base = os.path.basename(filename or "evidence.bin")
    base = re.sub(r"[\x00-\x1f\x7f<>:\"/\\|?*]+", "_", base).strip(" .")
    if not base:
        base = "evidence.bin"
    return base[:200]


def validate_safe_path(base_dir: str, candidate_path: str) -> Path:
    base = Path(base_dir).resolve()
    target = Path(candidate_path).resolve()
    try:
        target.relative_to(base)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid file path detected.")
    return target


def log_activity(
    db: Session,
    user_id: Optional[int],
    action: str,
    entity_type: str,
    description: str,
    entity_id: Optional[str] = None,
    severity: str = "info",
    ip_address: Optional[str] = None,
    metadata: Optional[dict] = None,
) -> ActivityLog:
    entry = ActivityLog(
        user_id=user_id,
        action=action,
        entity_type=entity_type,
        entity_id=str(entity_id) if entity_id is not None else None,
        description=description,
        severity=severity,
        ip_address=ip_address,
        metadata_json=metadata or {},
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    try:
        from app.realtime import event_bus

        event_bus.publish(
            "activity",
            {
                "id": entry.id,
                "action": entry.action,
                "entity_type": entry.entity_type,
                "entity_id": entry.entity_id,
                "description": entry.description,
                "severity": entry.severity,
                "user_id": entry.user_id,
                "created_at": entry.created_at.isoformat() if entry.created_at else None,
            },
        )
    except Exception:
        pass
    return entry


GENESIS_PREV_HASH = "0" * 64


def compute_custody_event_hash(
    evidence_id: int,
    case_id: int,
    actor_id: int,
    action: str,
    evidence_hash_snapshot: str,
    prev_event_hash: str,
    notes: str,
    timestamp_iso: str,
) -> str:
    payload = "|".join([
        str(evidence_id),
        str(case_id),
        str(actor_id),
        action,
        evidence_hash_snapshot,
        prev_event_hash,
        notes,
        timestamp_iso,
    ])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def append_custody_event(
    db: Session,
    evidence: Evidence,
    actor_id: int,
    action: str,
    notes: str,
    hash_snapshot: Optional[str] = None,
    ip_address: Optional[str] = None,
    created_at: Optional[datetime] = None,
) -> ChainOfCustodyEvent:
    last_event = (
        db.query(ChainOfCustodyEvent)
        .filter(ChainOfCustodyEvent.evidence_id == evidence.id)
        .order_by(ChainOfCustodyEvent.id.desc())
        .first()
    )
    prev_hash = last_event.event_hash if last_event else GENESIS_PREV_HASH
    ts = created_at or datetime.now(timezone.utc)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    ts_iso = ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    snapshot = hash_snapshot or evidence.sha256_hash
    event_hash = compute_custody_event_hash(
        evidence_id=evidence.id,
        case_id=evidence.case_id,
        actor_id=actor_id,
        action=action,
        evidence_hash_snapshot=snapshot,
        prev_event_hash=prev_hash,
        notes=notes,
        timestamp_iso=ts_iso,
    )
    event = ChainOfCustodyEvent(
        evidence_id=evidence.id,
        case_id=evidence.case_id,
        actor_id=actor_id,
        action=action,
        evidence_hash_snapshot=snapshot,
        prev_event_hash=prev_hash,
        event_hash=event_hash,
        notes=notes,
        ip_address=ip_address,
        created_at=ts,
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    try:
        from app.realtime import event_bus

        event_bus.publish(
            "custody",
            {
                "id": event.id,
                "evidence_id": event.evidence_id,
                "evidence_uid": evidence.evidence_uid,
                "case_id": event.case_id,
                "action": event.action,
                "notes": event.notes,
                "event_hash": event.event_hash[:16],
                "created_at": event.created_at.isoformat() if event.created_at else None,
            },
        )
    except Exception:
        pass
    return event


def verify_custody_chain(events: list[ChainOfCustodyEvent]) -> dict:
    """Recompute SHA-256 chain linkage for a single evidence item's custody ledger."""
    if not events:
        return {"valid": True, "checked_events": 0, "broken_at_id": None, "message": "No events recorded."}
    expected_prev = GENESIS_PREV_HASH
    for ev in sorted(events, key=lambda e: e.id):
        if ev.prev_event_hash != expected_prev:
            return {
                "valid": False,
                "checked_events": len(events),
                "broken_at_id": ev.id,
                "message": f"Previous hash mismatch at event #{ev.id}.",
            }
        ts = ev.created_at
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        ts_iso = ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        recomputed = compute_custody_event_hash(
            evidence_id=ev.evidence_id,
            case_id=ev.case_id,
            actor_id=ev.actor_id,
            action=ev.action,
            evidence_hash_snapshot=ev.evidence_hash_snapshot,
            prev_event_hash=ev.prev_event_hash,
            notes=ev.notes,
            timestamp_iso=ts_iso,
        )
        if recomputed != ev.event_hash:
            return {
                "valid": False,
                "checked_events": len(events),
                "broken_at_id": ev.id,
                "message": f"Event hash tampered or altered at event #{ev.id}.",
            }
        expected_prev = ev.event_hash
    return {
        "valid": True,
        "checked_events": len(events),
        "broken_at_id": None,
        "message": f"All {len(events)} chain-of-custody events cryptographically verified.",
    }


class InMemoryRateLimiter:
    def __init__(self, max_requests: int, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def is_allowed(self, key: str) -> bool:
        now = time.monotonic()
        dq = self._hits[key]
        cutoff = now - self.window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= self.max_requests:
            return False
        dq.append(now)
        return True


rate_limiter = InMemoryRateLimiter(max_requests=settings.rate_limit_requests_per_minute, window_seconds=60)
