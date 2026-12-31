"""Chain of custody ledger, cryptographic verification, and export router."""

from __future__ import annotations

import csv
import io
from typing import Optional

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ChainOfCustodyEvent, Evidence, User
from app.schemas import CustodyEventOut
from app.security import get_current_user, verify_custody_chain

router = APIRouter(prefix="/api/custody", tags=["Chain of Custody"])


def _serialize_event(ev: ChainOfCustodyEvent) -> CustodyEventOut:
    out = CustodyEventOut.model_validate(ev)
    out.evidence_uid = ev.evidence.evidence_uid if ev.evidence else None
    out.evidence_filename = ev.evidence.original_filename if ev.evidence else None
    out.case_number = ev.case.case_number if ev.case else None
    return out


@router.get("", response_model=list[CustodyEventOut])
def list_custody_events(
    evidence_id: Optional[int] = Query(default=None),
    case_id: Optional[int] = Query(default=None),
    action: Optional[str] = Query(default=None),
    limit: int = Query(default=150, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(ChainOfCustodyEvent)
    if evidence_id:
        q = q.filter(ChainOfCustodyEvent.evidence_id == evidence_id)
    if case_id:
        q = q.filter(ChainOfCustodyEvent.case_id == case_id)
    if action and action != "all":
        q = q.filter(ChainOfCustodyEvent.action == action)
    events = q.order_by(ChainOfCustodyEvent.id.desc()).limit(limit).all()
    return [_serialize_event(e) for e in events]


@router.post("/verify-all")
def verify_all_chains(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    evidences = db.query(Evidence).order_by(Evidence.id.asc()).all()
    results = []
    total_events = 0
    broken_chains = 0
    for ev in evidences:
        events = (
            db.query(ChainOfCustodyEvent)
            .filter(ChainOfCustodyEvent.evidence_id == ev.id)
            .order_by(ChainOfCustodyEvent.id.asc())
            .all()
        )
        total_events += len(events)
        check = verify_custody_chain(events)
        if not check["valid"]:
            broken_chains += 1
        results.append({
            "evidence_id": ev.id,
            "evidence_uid": ev.evidence_uid,
            "filename": ev.original_filename,
            "case_number": ev.case.case_number if ev.case else "-",
            **check,
        })
    return {
        "all_valid": broken_chains == 0,
        "evidence_checked": len(evidences),
        "total_events_checked": total_events,
        "broken_chains": broken_chains,
        "results": results,
    }


@router.get("/export")
def export_custody_csv(
    case_id: Optional[int] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(ChainOfCustodyEvent)
    if case_id:
        q = q.filter(ChainOfCustodyEvent.case_id == case_id)
    events = q.order_by(ChainOfCustodyEvent.id.asc()).all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Event ID", "Evidence UID", "Case Number", "Action", "Actor", "Timestamp (UTC)", "Evidence SHA-256 Snapshot", "Prev Event Hash", "Event Hash", "Notes", "IP Address"])
    for e in events:
        writer.writerow([
            e.id,
            e.evidence.evidence_uid if e.evidence else e.evidence_id,
            e.case.case_number if e.case else e.case_id,
            e.action,
            e.actor.full_name if e.actor else e.actor_id,
            e.created_at.isoformat(),
            e.evidence_hash_snapshot,
            e.prev_event_hash,
            e.event_hash,
            e.notes,
            e.ip_address or "",
        ])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="trace_chain_of_custody.csv"'},
    )
