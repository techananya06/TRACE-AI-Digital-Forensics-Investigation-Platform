"""TRACE FastAPI application entry point."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import settings
from app.database import Base, SessionLocal, engine
from app.realtime import event_bus
from app.routers import analysis, auth, cases, custody, dashboard, evidence, iocs, stream
from app.routers.platform import (
    ai_router,
    audit_router,
    reports_router,
    settings_router,
    team_router,
)
from app.security import get_client_ip, rate_limiter
from app.seed import seed_database


@asynccontextmanager
async def lifespan(_app: FastAPI):
    event_bus.bind_loop(asyncio.get_running_loop())
    settings.ensure_directories()
    Base.metadata.create_all(bind=engine)
    if settings.demo_mode:
        db = SessionLocal()
        try:
            seed_database(db)
        finally:
            db.close()
    yield


app = FastAPI(
    title="TRACE API — Trusted Research and Analysis for Cyber Evidence",
    version=settings.app_version,
    description="Open-source digital forensics investigation platform API.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_and_rate_limit_middleware(request: Request, call_next):
    # Rate limiting (skip health probe & long-lived SSE stream)
    if request.url.path not in ("/api/health", "/api/stream"):
        ip = get_client_ip(request)
        if not rate_limiter.is_allowed(f"{ip}"):
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Please slow down requests."},
            )

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["X-TRACE-Engine"] = "1.0"
    return response


@app.get("/api/health", tags=["System"])
def health_check():
    return {
        "status": "operational",
        "service": "TRACE Forensic Platform API",
        "version": settings.app_version,
        "demo_mode": settings.demo_mode,
        "realtime_subscribers": event_bus.subscriber_count,
    }


app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(cases.router)
app.include_router(evidence.router)
app.include_router(custody.router)
app.include_router(analysis.router)
app.include_router(iocs.router)
app.include_router(stream.router)
app.include_router(ai_router)
app.include_router(reports_router)
app.include_router(team_router)
app.include_router(audit_router)
app.include_router(settings_router)
