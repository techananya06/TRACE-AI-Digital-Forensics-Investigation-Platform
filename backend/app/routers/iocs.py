"""IOC Intelligence & local threat database router with import/export and case correlation."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import StreamingResponse
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import Case, CaseIOC, Evidence, IOC, User
from app.schemas import IOCCreate, IOCOut
from app.security import get_client_ip, get_current_user, log_activity, require_write_access

router = APIRouter(prefix="/api/iocs", tags=["IOC Intelligence"])


def _serialize_ioc(ioc: IOC) -> IOCOut:
    linked = []
    seen_cases = set()
    for ci in ioc.case_links:
        if ci.case and ci.case.id not in seen_cases:
            seen_cases.add(ci.case.id)
            linked.append({
                "case_id": ci.case.id,
                "case_number": ci.case.case_number,
                "title": ci.case.title,
                "status": ci.case.status,
            })
    return IOCOut(
        id=ioc.id,
        value=ioc.value,
        ioc_type=ioc.ioc_type,
        classification=ioc.classification,
        threat_level=ioc.threat_level,
        source=ioc.source,
        description=ioc.description,
        tags=ioc.tags or [],
        first_seen=ioc.first_seen,
        last_seen=ioc.last_seen,
        case_count=len(linked),
        linked_cases=linked,
    )


@router.get("", response_model=list[IOCOut])
def list_iocs(
    search: Optional[str] = Query(default=None),
    ioc_type: Optional[str] = Query(default=None),
    classification: Optional[str] = Query(default=None),
    threat_level: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(IOC)
    if search:
        term = f"%{search.strip()}%"
        q = q.filter(or_(IOC.value.ilike(term), IOC.description.ilike(term), IOC.source.ilike(term)))
    if ioc_type and ioc_type != "all":
        q = q.filter(IOC.ioc_type == ioc_type)
    if classification and classification != "all":
        q = q.filter(IOC.classification == classification)
    if threat_level and threat_level != "all":
        q = q.filter(IOC.threat_level == threat_level)
    iocs = q.order_by(IOC.last_seen.desc()).limit(300).all()
    return [_serialize_ioc(i) for i in iocs]


@router.post("", response_model=IOCOut, status_code=status.HTTP_201_CREATED)
def create_ioc(
    payload: IOCCreate,
    request: Request,
    current_user: User = Depends(require_write_access),
    db: Session = Depends(get_db),
):
    val = payload.value.strip()
    existing = db.query(IOC).filter(IOC.value == val, IOC.ioc_type == payload.ioc_type).first()
    now = datetime.now(timezone.utc)
    if existing:
        existing.classification = payload.classification
        existing.threat_level = payload.threat_level
        existing.description = payload.description or existing.description
        existing.last_seen = now
        ioc = existing
    else:
        ioc = IOC(
            value=val,
            ioc_type=payload.ioc_type,
            classification=payload.classification,
            threat_level=payload.threat_level,
            source=payload.source,
            description=payload.description,
            tags=payload.tags,
            first_seen=now,
            last_seen=now,
            created_by_id=current_user.id,
        )
        db.add(ioc)
    db.commit()
    db.refresh(ioc)

    if payload.case_id:
        case = db.query(Case).filter(Case.id == payload.case_id).first()
        if case:
            exists_link = db.query(CaseIOC).filter(CaseIOC.case_id == case.id, CaseIOC.ioc_id == ioc.id).first()
            if not exists_link:
                db.add(CaseIOC(case_id=case.id, ioc_id=ioc.id, evidence_id=payload.evidence_id, context="Analyst-linked indicator"))
                db.commit()

    log_activity(db, current_user.id, "ioc.created", "ioc", f"Added IOC [{ioc.ioc_type}] {ioc.value} ({ioc.classification}).", entity_id=str(ioc.id), ip_address=get_client_ip(request))
    db.refresh(ioc)
    return _serialize_ioc(ioc)


@router.get("/correlations")
def get_ioc_correlations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    iocs = db.query(IOC).all()
    shared = []
    for i in iocs:
        serialized = _serialize_ioc(i)
        if serialized.case_count >= 2:
            shared.append(serialized)
    return {
        "external_api_enabled": settings.allow_external_threat_intel,
        "privacy_notice": "Uploaded evidence and IOCs are NEVER transmitted to external services without explicit user consent.",
        "correlated_count": len(shared),
        "correlations": shared,
    }


@router.delete("/{ioc_id}")
def delete_ioc(
    ioc_id: int,
    current_user: User = Depends(require_write_access),
    db: Session = Depends(get_db),
):
    ioc = db.query(IOC).filter(IOC.id == ioc_id).first()
    if not ioc:
        raise HTTPException(status_code=404, detail="IOC not found.")
    db.delete(ioc)
    db.commit()
    return {"message": "IOC deleted."}


@router.post("/import")
async def import_iocs(
    file: UploadFile = File(...),
    current_user: User = Depends(require_write_access),
    db: Session = Depends(get_db),
):
    content = (await file.read(2 * 1024 * 1024)).decode("utf-8", errors="ignore")
    imported = 0
    now = datetime.now(timezone.utc)
    valid_types = {"ipv4", "ipv6", "domain", "url", "sha256", "md5", "email", "filename"}

    rows: list[dict] = []
    if (file.filename or "").lower().endswith(".json"):
        data = json.loads(content)
        rows = data if isinstance(data, list) else data.get("iocs", [])
    else:
        reader = csv.DictReader(io.StringIO(content))
        rows = list(reader)

    for row in rows[:500]:
        val = str(row.get("value") or "").strip()
        ioc_type = str(row.get("ioc_type") or row.get("type") or "domain").strip().lower()
        if not val or ioc_type not in valid_types:
            continue
        exists = db.query(IOC).filter(IOC.value == val, IOC.ioc_type == ioc_type).first()
        if exists:
            exists.last_seen = now
            continue
        db.add(IOC(
            value=val[:500],
            ioc_type=ioc_type,
            classification=str(row.get("classification") or "suspicious").lower(),
            threat_level=str(row.get("threat_level") or "medium").lower(),
            source=str(row.get("source") or f"Imported ({file.filename})")[:120],
            description=str(row.get("description") or "")[:500],
            tags=["imported"],
            first_seen=now,
            last_seen=now,
            created_by_id=current_user.id,
        ))
        imported += 1
    db.commit()
    return {"imported": imported, "message": f"Imported {imported} new indicator(s) into local threat database."}


@router.get("/export")
def export_iocs(
    fmt: str = Query(default="csv", pattern=r"^(csv|json)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    iocs = db.query(IOC).order_by(IOC.last_seen.desc()).all()
    if fmt == "json":
        payload = [
            {
                "value": i.value,
                "ioc_type": i.ioc_type,
                "classification": i.classification,
                "threat_level": i.threat_level,
                "source": i.source,
                "description": i.description,
                "first_seen": i.first_seen.isoformat(),
                "last_seen": i.last_seen.isoformat(),
            }
            for i in iocs
        ]
        return StreamingResponse(
            iter([json.dumps({"iocs": payload}, indent=2)]),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="trace_iocs.json"'},
        )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["value", "ioc_type", "classification", "threat_level", "source", "description", "first_seen", "last_seen"])
    for i in iocs:
        writer.writerow([i.value, i.ioc_type, i.classification, i.threat_level, i.source, i.description, i.first_seen.isoformat(), i.last_seen.isoformat()])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="trace_iocs.csv"'},
    )
