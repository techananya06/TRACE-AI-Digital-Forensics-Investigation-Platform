"""AI Assistant, Reports, Team, Audit Logs, and System Settings API routers."""

from __future__ import annotations

import csv
import io
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, StreamingResponse
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.forensics.ai_assistant import check_ollama_status, run_ai_assistant
from app.forensics.engine import get_tool_availability
from app.forensics.report_generator import generate_case_report
from app.models import ActivityLog, AppSetting, Case, CaseMember, Evidence, Report, User
from app.schemas import (
    AIQueryRequest,
    ActivityLogOut,
    AdminUserUpdate,
    ReportCreateRequest,
    ReportOut,
    UserDetail,
)
from app.security import (
    ALLOWED_EXTENSIONS,
    get_client_ip,
    get_current_user,
    log_activity,
    require_roles,
    require_write_access,
    validate_safe_path,
)

# --- AI Router ---
ai_router = APIRouter(prefix="/api/ai", tags=["AI Assistant"])


@ai_router.get("/status")
def ai_status(current_user: User = Depends(get_current_user)):
    return check_ollama_status()


@ai_router.post("/query")
def ai_query(
    payload: AIQueryRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    case = db.query(Case).filter(Case.id == payload.case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    result = run_ai_assistant(db, case, task=payload.task, user_prompt=payload.prompt or "", evidence_id=payload.evidence_id)
    log_activity(
        db,
        current_user.id,
        "ai.query",
        "case",
        f"Ran '{payload.task}' assistant query on {case.case_number} (mode={result['mode']}).",
        entity_id=case.case_number,
        ip_address=get_client_ip(request),
    )
    return result


# --- Reports Router ---
reports_router = APIRouter(prefix="/api/reports", tags=["Reports"])


def _serialize_report(r: Report) -> ReportOut:
    out = ReportOut.model_validate(r)
    out.case_number = r.case.case_number if r.case else None
    out.case_title = r.case.title if r.case else None
    return out


@reports_router.get("", response_model=list[ReportOut])
def list_reports(
    case_id: Optional[int] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(Report)
    if case_id:
        q = q.filter(Report.case_id == case_id)
    reports = q.order_by(Report.created_at.desc()).all()
    return [_serialize_report(r) for r in reports]


@reports_router.post("/generate", response_model=ReportOut)
def create_report(
    payload: ReportCreateRequest,
    request: Request,
    current_user: User = Depends(require_write_access),
    db: Session = Depends(get_db),
):
    case = db.query(Case).filter(Case.id == payload.case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Investigation case not found.")

    meta = generate_case_report(
        db=db,
        case=case,
        generated_by=current_user,
        fmt=payload.format,
        title=payload.title,
        sections=payload.sections,
        include_ai_summary=payload.include_ai_summary,
    )
    report = Report(
        report_uid=meta["report_uid"],
        case_id=case.id,
        title=meta["title"],
        format=meta["format"],
        generated_by_id=current_user.id,
        file_path=meta["file_path"],
        file_size=meta["file_size"],
        sha256_hash=meta["sha256_hash"],
        included_sections=meta["included_sections"],
        ai_summary_included=meta["ai_summary_included"],
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    log_activity(
        db,
        current_user.id,
        "report.generated",
        "report",
        f"Generated {report.format.upper()} report {report.report_uid} for {case.case_number}.",
        entity_id=report.report_uid,
        ip_address=get_client_ip(request),
    )
    return _serialize_report(report)


@reports_router.get("/{report_id}/download")
def download_report(
    report_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found.")
    path = validate_safe_path(settings.reports_dir, report.file_path)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Report file missing on disk.")
    media = "application/pdf" if report.format == "pdf" else "text/csv"
    return FileResponse(path, filename=f"{report.report_uid}.{report.format}", media_type=media)


# --- Team Router ---
team_router = APIRouter(prefix="/api/team", tags=["Investigator Team"])


@team_router.get("")
def list_team(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    users = db.query(User).order_by(User.id.asc()).all()
    out = []
    for u in users:
        owned = db.query(Case).filter(Case.owner_id == u.id).count()
        assigned = db.query(CaseMember).filter(CaseMember.user_id == u.id).count()
        uploaded_ev = db.query(Evidence).filter(Evidence.uploaded_by_id == u.id).count()
        d = UserDetail.model_validate(u).model_dump()
        d["owned_cases_count"] = owned
        d["assigned_cases_count"] = assigned
        d["uploaded_evidence_count"] = uploaded_ev
        out.append(d)
    return out


@team_router.patch("/{user_id}", response_model=UserDetail)
def update_team_member(
    user_id: int,
    payload: AdminUserUpdate,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Investigator not found.")
    for k, v in payload.model_dump(exclude_unset=True).items():
        setattr(user, k, v)
    db.commit()
    db.refresh(user)
    log_activity(
        db,
        current_user.id,
        "team.user_updated",
        "user",
        f"Updated investigator '{user.username}' role/status.",
        entity_id=str(user.id),
        severity="warning",
        ip_address=get_client_ip(request),
    )
    return UserDetail.model_validate(user)


# --- Audit Logs Router ---
audit_router = APIRouter(prefix="/api/audit", tags=["Audit Logs"])


@audit_router.get("", response_model=list[ActivityLogOut])
def list_audit_logs(
    search: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    entity_type: Optional[str] = Query(default=None),
    limit: int = Query(default=150, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(ActivityLog)
    if search:
        term = f"%{search.strip()}%"
        q = q.filter(or_(ActivityLog.action.ilike(term), ActivityLog.description.ilike(term), ActivityLog.entity_id.ilike(term)))
    if severity and severity != "all":
        q = q.filter(ActivityLog.severity == severity)
    if entity_type and entity_type != "all":
        q = q.filter(ActivityLog.entity_type == entity_type)
    logs = q.order_by(ActivityLog.created_at.desc()).limit(limit).all()
    return [ActivityLogOut.model_validate(l) for l in logs]


@audit_router.get("/export")
def export_audit_logs(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    logs = db.query(ActivityLog).order_by(ActivityLog.created_at.desc()).limit(1000).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Timestamp (UTC)", "Severity", "Action", "Entity Type", "Entity ID", "User", "IP Address", "Description"])
    for l in logs:
        writer.writerow([
            l.id, l.created_at.isoformat(), l.severity, l.action, l.entity_type, l.entity_id or "",
            l.user.full_name if l.user else "System", l.ip_address or "", l.description,
        ])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="trace_audit_logs.csv"'},
    )


# --- Settings Router ---
settings_router = APIRouter(prefix="/api/settings", tags=["Settings"])


@settings_router.get("")
def get_system_settings(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    stored = {s.key: s.value for s in db.query(AppSetting).all()}
    return {
        "app_name": settings.app_name,
        "version": settings.app_version,
        "environment": settings.app_env,
        "database_backend": "PostgreSQL" if settings.database_url.startswith("postgresql") else "SQLite (WAL Mode)",
        "demo_mode": settings.demo_mode,
        "max_upload_mb": settings.max_upload_mb,
        "allowed_extensions": sorted(ALLOWED_EXTENSIONS),
        "rate_limit_rpm": settings.rate_limit_requests_per_minute,
        "allow_external_threat_intel": stored.get("allow_external_threat_intel", str(settings.allow_external_threat_intel)).lower() == "true",
        "organization_name": stored.get("organization_name", "TRACE Digital Forensics Lab"),
        "ollama": check_ollama_status(),
        "tools": get_tool_availability(),
        "security_controls": [
            "bcrypt password hashing (cost 12)",
            "JWT bearer tokens with server-side session revocation",
            "Role-based access control (Admin / Lead / Analyst / Viewer)",
            "Append-only SHA-256 hash-chained custody ledger",
            "Chunked streaming evidence upload & hashing",
            "Path traversal sanitization & strict extension allowlist",
            "In-memory per-IP rate limiting middleware",
            "Strict X-Content-Type-Options, X-Frame-Options & CSP headers",
            "Zero automatic execution of uploaded evidence files",
        ],
    }


@settings_router.patch("")
def update_system_settings(
    payload: dict,
    request: Request,
    current_user: User = Depends(require_roles(["admin", "lead_investigator"])),
    db: Session = Depends(get_db),
):
    allowed_keys = {"organization_name", "allow_external_threat_intel"}
    for key, val in payload.items():
        if key not in allowed_keys:
            continue
        row = db.query(AppSetting).filter(AppSetting.key == key).first()
        if row:
            row.value = str(val)
        else:
            db.add(AppSetting(key=key, value=str(val), description=f"System setting: {key}"))
    db.commit()
    log_activity(db, current_user.id, "settings.updated", "system", f"Updated system preferences: {', '.join(k for k in payload if k in allowed_keys)}.", ip_address=get_client_ip(request))
    return {"message": "Settings updated."}
