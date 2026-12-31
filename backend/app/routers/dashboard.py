"""Dashboard analytics router — strictly database-backed real statistics."""

from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (
    ActivityLog,
    AnalysisResult,
    Case,
    ChainOfCustodyEvent,
    Evidence,
    IOC,
    Report,
    User,
)
from app.security import get_current_user

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("")
def get_dashboard_summary(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    cases = db.query(Case).all()
    evidences = db.query(Evidence).all()
    analyses = db.query(AnalysisResult).order_by(AnalysisResult.created_at.desc()).all()
    ioc_count = db.query(IOC).count()
    report_count = db.query(Report).count()
    coc_count = db.query(ChainOfCustodyEvent).count()

    active_statuses = {"open", "in_progress", "under_review"}
    active_cases = [c for c in cases if c.status in active_statuses]
    completed_cases = [c for c in cases if c.status in {"closed", "archived"}]
    pending_cases = [c for c in cases if c.status in {"open", "under_review"}]

    verified_evidence = sum(1 for e in evidences if e.integrity_status == "verified")
    tampered_evidence = sum(1 for e in evidences if e.integrity_status == "tampered")
    pending_evidence = sum(1 for e in evidences if e.integrity_status == "pending")
    missing_evidence = sum(1 for e in evidences if e.integrity_status == "missing")
    total_storage_bytes = sum(e.file_size for e in evidences)

    # Severity distribution across cases
    sev_counts = Counter(c.severity for c in cases)
    status_counts = Counter(c.status for c in cases)
    category_counts = Counter(c.category for c in cases)

    # Real findings extracted from analyses
    ev_map = {e.id: e for e in evidences}
    case_map = {c.id: c for c in cases}
    all_findings = []
    critical_findings_count = 0
    high_findings_count = 0
    for a in analyses:
        ev = ev_map.get(a.evidence_id)
        cs = case_map.get(a.case_id)
        for fd in a.findings or []:
            sev = fd.get("severity", "info")
            if sev == "critical":
                critical_findings_count += 1
            elif sev == "high":
                high_findings_count += 1
            all_findings.append({
                "analysis_id": a.id,
                "evidence_id": a.evidence_id,
                "evidence_uid": ev.evidence_uid if ev else f"EVD#{a.evidence_id}",
                "evidence_filename": ev.original_filename if ev else "unknown",
                "case_id": a.case_id,
                "case_number": cs.case_number if cs else f"CASE#{a.case_id}",
                "analyzer_type": a.analyzer_type,
                "severity": sev,
                "title": fd.get("title", "Finding"),
                "category": fd.get("category", "General"),
                "evidence_detail": fd.get("evidence_detail", ""),
                "created_at": a.created_at.isoformat(),
            })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    recent_findings = sorted(all_findings, key=lambda x: (sev_rank.get(x["severity"], 0), x["created_at"]), reverse=True)[:8]

    # Analyzer stats
    analyzer_counts = Counter(a.analyzer_type for a in analyses)

    # High priority cases
    high_priority_cases = [
        {
            "id": c.id,
            "case_number": c.case_number,
            "title": c.title,
            "category": c.category,
            "priority": c.priority,
            "severity": c.severity,
            "status": c.status,
            "owner_name": c.owner.full_name if c.owner else "-",
            "owner_avatar": c.owner.avatar_url if c.owner else None,
            "evidence_count": sum(1 for e in evidences if e.case_id == c.id),
            "updated_at": c.updated_at.isoformat(),
        }
        for c in sorted(cases, key=lambda x: (sev_rank.get(x.priority, 0), x.updated_at), reverse=True)
        if c.status in active_statuses
    ][:6]

    # Recent activity
    recent_logs = (
        db.query(ActivityLog)
        .order_by(ActivityLog.created_at.desc())
        .limit(12)
        .all()
    )
    recent_activity = [
        {
            "id": log.id,
            "action": log.action,
            "entity_type": log.entity_type,
            "entity_id": log.entity_id,
            "description": log.description,
            "severity": log.severity,
            "created_at": log.created_at.isoformat(),
            "user_name": log.user.full_name if log.user else "System",
            "user_role": log.user.role if log.user else "system",
            "user_avatar": log.user.avatar_url if log.user else None,
        }
        for log in recent_logs
    ]

    # Recent terminal execution logs from latest analysis
    latest_engine_logs = []
    if analyses:
        latest = analyses[0]
        latest_engine_logs = latest.execution_logs[-10:] if latest.execution_logs else []

    # Timeline from recent CoC events
    recent_coc = (
        db.query(ChainOfCustodyEvent)
        .order_by(ChainOfCustodyEvent.created_at.desc())
        .limit(10)
        .all()
    )
    timeline = [
        {
            "id": c.id,
            "action": c.action,
            "evidence_uid": ev_map[c.evidence_id].evidence_uid if c.evidence_id in ev_map else f"EVD#{c.evidence_id}",
            "case_number": case_map[c.case_id].case_number if c.case_id in case_map else f"CASE#{c.case_id}",
            "actor_name": c.actor.full_name if c.actor else "System",
            "notes": c.notes,
            "hash_prefix": c.evidence_hash_snapshot[:12],
            "created_at": c.created_at.isoformat(),
        }
        for c in recent_coc
    ]

    return {
        "metrics": {
            "total_cases": len(cases),
            "active_cases": len(active_cases),
            "completed_cases": len(completed_cases),
            "pending_investigations": len(pending_cases),
            "total_evidence": len(evidences),
            "verified_evidence": verified_evidence,
            "tampered_evidence": tampered_evidence,
            "pending_evidence": pending_evidence,
            "missing_evidence": missing_evidence,
            "total_storage_bytes": total_storage_bytes,
            "total_analyses": len(analyses),
            "total_findings": len(all_findings),
            "critical_findings": critical_findings_count,
            "high_findings": high_findings_count,
            "total_iocs": ioc_count,
            "total_reports": report_count,
            "custody_events": coc_count,
        },
        "case_by_severity": [
            {"name": sev.capitalize(), "key": sev, "count": sev_counts.get(sev, 0)}
            for sev in ("critical", "high", "medium", "low")
        ],
        "case_by_status": [
            {"name": st.replace("_", " ").title(), "key": st, "count": status_counts.get(st, 0)}
            for st in ("open", "in_progress", "under_review", "closed", "archived")
        ],
        "case_by_category": [
            {"name": cat, "count": cnt}
            for cat, cnt in category_counts.most_common()
        ],
        "analysis_by_type": [
            {"name": t.replace("_", " / ").title(), "key": t, "count": cnt}
            for t, cnt in analyzer_counts.most_common()
        ],
        "high_priority_cases": high_priority_cases,
        "recent_findings": recent_findings,
        "recent_activity": recent_activity,
        "investigation_timeline": timeline,
        "latest_engine_logs": latest_engine_logs,
        "integrity_summary": {
            "verified": verified_evidence,
            "tampered": tampered_evidence,
            "pending": pending_evidence,
            "missing": missing_evidence,
            "percent_verified": round((verified_evidence / len(evidences)) * 100, 1) if evidences else 100.0,
        },
    }
