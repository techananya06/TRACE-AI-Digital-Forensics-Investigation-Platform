"""Investigation case management API router."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (
    AnalysisResult,
    Case,
    CaseIOC,
    CaseMember,
    CaseNote,
    ChainOfCustodyEvent,
    Evidence,
    User,
)
from app.schemas import (
    CASE_CATEGORIES,
    CaseCreate,
    CaseMemberOut,
    CaseNoteCreate,
    CaseNoteOut,
    CaseOut,
    CaseUpdate,
)
from app.security import (
    get_client_ip,
    get_current_user,
    log_activity,
    require_roles,
    require_write_access,
)

router = APIRouter(prefix="/api/cases", tags=["Cases"])


def _serialize_case(case: Case, db: Session) -> CaseOut:
    ev_count = db.query(Evidence).filter(Evidence.case_id == case.id).count()
    analyses = db.query(AnalysisResult).filter(AnalysisResult.case_id == case.id).all()
    findings_count = sum(len(a.findings or []) for a in analyses)
    members_count = db.query(CaseMember).filter(CaseMember.case_id == case.id).count()
    out = CaseOut.model_validate(case)
    out.evidence_count = ev_count
    out.findings_count = findings_count
    out.members_count = members_count
    return out


def _next_case_number(db: Session) -> str:
    year = datetime.now(timezone.utc).year
    prefix = f"TRC-{year}-"
    existing = db.query(Case.case_number).filter(Case.case_number.like(f"{prefix}%")).all()
    max_seq = 0
    for (num,) in existing:
        try:
            seq = int(num.split("-")[-1])
            max_seq = max(max_seq, seq)
        except Exception:
            pass
    return f"{prefix}{max_seq + 1:04d}"


@router.get("/categories")
def get_categories():
    return {"categories": CASE_CATEGORIES}


@router.get("", response_model=list[CaseOut])
def list_cases(
    search: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    category: Optional[str] = Query(default=None),
    priority: Optional[str] = Query(default=None),
    include_archived: bool = Query(default=True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(Case)
    if search:
        term = f"%{search.strip()}%"
        q = q.filter(or_(Case.title.ilike(term), Case.case_number.ilike(term), Case.description.ilike(term), Case.category.ilike(term)))
    if status_filter and status_filter != "all":
        q = q.filter(Case.status == status_filter)
    elif not include_archived:
        q = q.filter(Case.status != "archived")
    if category and category != "all":
        q = q.filter(Case.category == category)
    if priority and priority != "all":
        q = q.filter(Case.priority == priority)

    cases = q.order_by(Case.updated_at.desc()).all()
    return [_serialize_case(c, db) for c in cases]


@router.post("", response_model=CaseOut, status_code=status.HTTP_201_CREATED)
def create_case(
    payload: CaseCreate,
    request: Request,
    current_user: User = Depends(require_write_access),
    db: Session = Depends(get_db),
):
    case_number = _next_case_number(db)
    case = Case(
        case_number=case_number,
        title=payload.title.strip(),
        description=payload.description.strip(),
        objective=payload.objective.strip(),
        category=payload.category,
        priority=payload.priority,
        severity=payload.severity,
        status="open",
        owner_id=current_user.id,
        tags=[t.strip() for t in payload.tags if t.strip()][:12],
    )
    db.add(case)
    db.commit()
    db.refresh(case)

    # Always add owner as lead member
    db.add(CaseMember(case_id=case.id, user_id=current_user.id, assigned_role="lead"))
    for mid in set(payload.member_ids):
        if mid != current_user.id and db.query(User).filter(User.id == mid).first():
            db.add(CaseMember(case_id=case.id, user_id=mid, assigned_role="analyst"))
    db.commit()

    log_activity(
        db,
        current_user.id,
        "case.created",
        "case",
        f"Created investigation {case.case_number}: {case.title}",
        entity_id=case.case_number,
        severity="info" if case.priority != "critical" else "warning",
        ip_address=get_client_ip(request),
    )
    return _serialize_case(case, db)


@router.get("/{case_id}")
def get_case_detail(
    case_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Investigation case not found.")

    members = db.query(CaseMember).filter(CaseMember.case_id == case.id).all()
    notes = db.query(CaseNote).filter(CaseNote.case_id == case.id).order_by(CaseNote.created_at.desc()).all()
    evidences = db.query(Evidence).filter(Evidence.case_id == case.id).order_by(Evidence.created_at.desc()).all()
    coc = (
        db.query(ChainOfCustodyEvent)
        .filter(ChainOfCustodyEvent.case_id == case.id)
        .order_by(ChainOfCustodyEvent.created_at.desc())
        .all()
    )
    analyses = (
        db.query(AnalysisResult)
        .filter(AnalysisResult.case_id == case.id)
        .order_by(AnalysisResult.created_at.desc())
        .all()
    )
    case_iocs = db.query(CaseIOC).filter(CaseIOC.case_id == case.id).all()
    ev_map = {e.id: e for e in evidences}

    findings = []
    for a in analyses:
        ev = ev_map.get(a.evidence_id)
        for fd in a.findings or []:
            findings.append({
                "analysis_id": a.id,
                "evidence_id": a.evidence_id,
                "evidence_uid": ev.evidence_uid if ev else f"EVD#{a.evidence_id}",
                "evidence_filename": ev.original_filename if ev else "unknown",
                "analyzer_type": a.analyzer_type,
                "created_at": a.created_at.isoformat(),
                **fd,
            })

    return {
        "case": _serialize_case(case, db),
        "members": [CaseMemberOut.model_validate(m) for m in members],
        "notes": [CaseNoteOut.model_validate(n) for n in notes],
        "evidence": [
            {
                "id": e.id,
                "evidence_uid": e.evidence_uid,
                "original_filename": e.original_filename,
                "mime_type": e.mime_type,
                "file_extension": e.file_extension,
                "file_size": e.file_size,
                "sha256_hash": e.sha256_hash,
                "md5_hash": e.md5_hash,
                "entropy": e.entropy,
                "integrity_status": e.integrity_status,
                "last_verified_at": e.last_verified_at,
                "collection_source": e.collection_source,
                "uploaded_by_name": e.uploaded_by.full_name if e.uploaded_by else "-",
                "uploaded_by_avatar": e.uploaded_by.avatar_url if e.uploaded_by else None,
                "created_at": e.created_at,
                "analysis_count": sum(1 for a in analyses if a.evidence_id == e.id),
            }
            for e in evidences
        ],
        "findings": findings,
        "custody_events": [
            {
                "id": c.id,
                "evidence_id": c.evidence_id,
                "evidence_uid": ev_map[c.evidence_id].evidence_uid if c.evidence_id in ev_map else str(c.evidence_id),
                "action": c.action,
                "notes": c.notes,
                "evidence_hash_snapshot": c.evidence_hash_snapshot,
                "event_hash": c.event_hash,
                "actor_name": c.actor.full_name if c.actor else "System",
                "actor_role": c.actor.role if c.actor else "system",
                "created_at": c.created_at,
            }
            for c in coc
        ],
        "iocs": [
            {
                "id": ci.ioc.id,
                "value": ci.ioc.value,
                "ioc_type": ci.ioc.ioc_type,
                "classification": ci.ioc.classification,
                "threat_level": ci.ioc.threat_level,
                "source": ci.ioc.source,
                "context": ci.context,
                "evidence_id": ci.evidence_id,
            }
            for ci in case_iocs
            if ci.ioc
        ],
    }


@router.patch("/{case_id}", response_model=CaseOut)
def update_case(
    case_id: int,
    payload: CaseUpdate,
    request: Request,
    current_user: User = Depends(require_write_access),
    db: Session = Depends(get_db),
):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Investigation case not found.")

    changes = payload.model_dump(exclude_unset=True)
    for k, v in changes.items():
        setattr(case, k, v)
    if changes.get("status") in {"closed", "archived"} and not case.closed_at:
        case.closed_at = datetime.now(timezone.utc)
    case.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(case)

    log_activity(
        db,
        current_user.id,
        "case.updated",
        "case",
        f"Updated {case.case_number} ({', '.join(changes.keys())}).",
        entity_id=case.case_number,
        ip_address=get_client_ip(request),
    )
    return _serialize_case(case, db)


@router.post("/{case_id}/archive", response_model=CaseOut)
def archive_case(
    case_id: int,
    request: Request,
    current_user: User = Depends(require_roles(["admin", "lead_investigator"])),
    db: Session = Depends(get_db),
):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    case.status = "archived"
    case.closed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(case)
    log_activity(db, current_user.id, "case.archived", "case", f"Archived investigation {case.case_number}.", entity_id=case.case_number, ip_address=get_client_ip(request))
    return _serialize_case(case, db)


@router.delete("/{case_id}")
def delete_case(
    case_id: int,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
    db: Session = Depends(get_db),
):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    num = case.case_number
    db.delete(case)
    db.commit()
    log_activity(db, current_user.id, "case.deleted", "case", f"Deleted investigation {num}.", entity_id=num, severity="critical", ip_address=get_client_ip(request))
    return {"message": f"Case {num} deleted."}


@router.post("/{case_id}/members", response_model=CaseMemberOut)
def add_case_member(
    case_id: int,
    user_id: int,
    assigned_role: str = "analyst",
    request: Request = None,
    current_user: User = Depends(require_roles(["admin", "lead_investigator"])),
    db: Session = Depends(get_db),
):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Investigator not found.")
    existing = db.query(CaseMember).filter(CaseMember.case_id == case_id, CaseMember.user_id == user_id).first()
    if existing:
        existing.assigned_role = assigned_role
        db.commit()
        db.refresh(existing)
        return CaseMemberOut.model_validate(existing)
    member = CaseMember(case_id=case_id, user_id=user_id, assigned_role=assigned_role)
    db.add(member)
    db.commit()
    db.refresh(member)
    log_activity(
        db,
        current_user.id,
        "case.member_assigned",
        "case",
        f"Assigned {user.full_name} to {case.case_number} as {assigned_role}.",
        entity_id=case.case_number,
        ip_address=get_client_ip(request),
    )
    return CaseMemberOut.model_validate(member)


@router.delete("/{case_id}/members/{user_id}")
def remove_case_member(
    case_id: int,
    user_id: int,
    current_user: User = Depends(require_roles(["admin", "lead_investigator"])),
    db: Session = Depends(get_db),
):
    member = db.query(CaseMember).filter(CaseMember.case_id == case_id, CaseMember.user_id == user_id).first()
    if not member:
        raise HTTPException(status_code=404, detail="Case assignment not found.")
    db.delete(member)
    db.commit()
    return {"message": "Member removed from case."}


@router.post("/{case_id}/notes", response_model=CaseNoteOut, status_code=status.HTTP_201_CREATED)
def add_case_note(
    case_id: int,
    payload: CaseNoteCreate,
    request: Request,
    current_user: User = Depends(require_write_access),
    db: Session = Depends(get_db),
):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    note = CaseNote(
        case_id=case_id,
        author_id=current_user.id,
        note_type=payload.note_type,
        content=payload.content.strip(),
    )
    case.updated_at = datetime.now(timezone.utc)
    db.add(note)
    db.commit()
    db.refresh(note)
    log_activity(
        db,
        current_user.id,
        "case.note_added",
        "case",
        f"Added {payload.note_type} note to {case.case_number}.",
        entity_id=case.case_number,
        ip_address=get_client_ip(request),
    )
    return CaseNoteOut.model_validate(note)
