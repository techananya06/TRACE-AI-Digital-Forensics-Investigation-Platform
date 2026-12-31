"""Real-time Server-Sent Events (SSE) stream router."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from app.database import SessionLocal, get_db
from app.models import Case, ChainOfCustodyEvent, Evidence, IOC, User, UserSession
from app.realtime import event_bus, format_sse
from app.security import bearer_scheme, decode_token

router = APIRouter(prefix="/api/stream", tags=["Real-Time Stream"])


def _authenticate_stream(
    token: Optional[str],
    credentials: Optional[HTTPAuthorizationCredentials],
    db: Session,
) -> User:
    raw = (credentials.credentials if credentials else None) or token
    if not raw:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    payload = decode_token(raw)
    jti = payload.get("jti")
    sub = payload.get("sub")
    if not sub or not jti:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed token.")
    session = db.query(UserSession).filter(UserSession.token_jti == jti).first()
    if not session or session.is_revoked:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session revoked.")
    user = db.query(User).filter(User.id == int(sub), User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account inactive.")
    return user


def _snapshot_counts() -> dict:
    db = SessionLocal()
    try:
        evidences = db.query(Evidence).all()
        return {
            "cases": db.query(Case).count(),
            "evidence": len(evidences),
            "verified": sum(1 for e in evidences if e.integrity_status == "verified"),
            "tampered": sum(1 for e in evidences if e.integrity_status == "tampered"),
            "custody_events": db.query(ChainOfCustodyEvent).count(),
            "iocs": db.query(IOC).count(),
            "subscribers": event_bus.subscriber_count,
            "server_time_utc": datetime.now(timezone.utc).isoformat(),
        }
    finally:
        db.close()


@router.get("")
async def realtime_stream(
    request: Request,
    token: Optional[str] = Query(default=None),
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    _authenticate_stream(token, credentials, db)
    queue = event_bus.subscribe()

    async def event_generator():
        try:
            yield format_sse("connected", {"message": "TRACE live telemetry stream active", "counts": _snapshot_counts()})
            while True:
                if await request.is_disconnected():
                    break
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=10.0)
                    yield format_sse(event["type"], event)
                except asyncio.TimeoutError:
                    yield format_sse("heartbeat", {"counts": _snapshot_counts()})
        finally:
            event_bus.unsubscribe(queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
