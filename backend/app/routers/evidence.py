"""Digital evidence management, hashing, verification, preview, and transfer router."""

from __future__ import annotations

import mimetypes
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import FileResponse
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.forensics.hashing import compute_file_hashes, compute_shannon_entropy
from app.models import AnalysisResult, Case, ChainOfCustodyEvent, Evidence, User
from app.schemas import CustodyTransferRequest, EvidenceOut
from app.security import (
    ALLOWED_EXTENSIONS,
    append_custody_event,
    get_client_ip,
    get_current_user,
    log_activity,
    require_roles,
    require_write_access,
    sanitize_filename,
    validate_safe_path,
    verify_custody_chain,
)

router = APIRouter(prefix="/api/evidence", tags=["Evidence"])


def _serialize_evidence(ev: Evidence, db: Session) -> EvidenceOut:
    out = EvidenceOut.model_validate(ev)
    out.case_number = ev.case.case_number if ev.case else None
    out.case_title = ev.case.title if ev.case else None
    out.analysis_count = db.query(AnalysisResult).filter(AnalysisResult.evidence_id == ev.id).count()
    return out


def _next_evidence_uid(db: Session) -> str:
    year = datetime.now(timezone.utc).year
    prefix = f"EVD-{year}-"
    existing = db.query(Evidence.evidence_uid).filter(Evidence.evidence_uid.like(f"{prefix}%")).all()
    max_seq = 0
    for (uid,) in existing:
        try:
            max_seq = max(max_seq, int(uid.split("-")[-1]))
        except Exception:
            pass
    return f"{prefix}{max_seq + 1:04d}"


@router.get("", response_model=list[EvidenceOut])
def list_evidence(
    search: Optional[str] = Query(default=None),
    case_id: Optional[int] = Query(default=None),
    integrity_status: Optional[str] = Query(default=None),
    file_extension: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(Evidence)
    if case_id:
        q = q.filter(Evidence.case_id == case_id)
    if integrity_status and integrity_status != "all":
        q = q.filter(Evidence.integrity_status == integrity_status)
    if file_extension and file_extension != "all":
        ext = file_extension if file_extension.startswith(".") else f".{file_extension}"
        q = q.filter(Evidence.file_extension == ext.lower())
    if search:
        term = f"%{search.strip()}%"
        q = q.filter(
            or_(
                Evidence.evidence_uid.ilike(term),
                Evidence.original_filename.ilike(term),
                Evidence.sha256_hash.ilike(term),
                Evidence.md5_hash.ilike(term),
                Evidence.collection_source.ilike(term),
            )
        )
    items = q.order_by(Evidence.created_at.desc()).all()
    return [_serialize_evidence(e, db) for e in items]


@router.post("/upload", response_model=EvidenceOut, status_code=status.HTTP_201_CREATED)
async def upload_evidence(
    request: Request,
    file: UploadFile = File(...),
    case_id: int = Form(...),
    description: str = Form(default=""),
    collection_source: str = Form(default="Direct Submission"),
    collection_method: str = Form(default="Direct Digital Acquisition"),
    current_user: User = Depends(require_write_access),
    db: Session = Depends(get_db),
):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Target investigation case not found.")

    original_name = sanitize_filename(file.filename or "evidence.bin")
    ext = Path(original_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported evidence extension '{ext or 'none'}'. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}",
        )

    settings.ensure_directories()
    stored_name = f"{uuid.uuid4().hex}{ext}"
    target_path = validate_safe_path(settings.evidence_dir, str(Path(settings.evidence_dir) / stored_name))

    # Stream write with size enforcement (never buffers entire file in RAM)
    written = 0
    try:
        with open(target_path, "wb") as out_f:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > settings.max_upload_bytes:
                    out_f.close()
                    target_path.unlink(missing_ok=True)
                    raise HTTPException(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        detail=f"File exceeds maximum allowed size of {settings.max_upload_mb} MB.",
                    )
                out_f.write(chunk)
    except HTTPException:
        raise
    except Exception as exc:
        target_path.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail=f"Failed to persist evidence file: {exc}")

    if written == 0:
        target_path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail="Uploaded file is empty (0 bytes).")

    hashes = compute_file_hashes(target_path)
    entropy = compute_shannon_entropy(target_path)
    mime_type = file.content_type or mimetypes.guess_type(original_name)[0] or "application/octet-stream"

    dup = db.query(Evidence).filter(Evidence.sha256_hash == hashes["sha256"]).first()
    uid = _next_evidence_uid(db)
    now = datetime.now(timezone.utc)

    ev = Evidence(
        evidence_uid=uid,
        case_id=case.id,
        uploaded_by_id=current_user.id,
        custodian_id=current_user.id,
        original_filename=original_name,
        stored_filename=stored_name,
        file_path=str(target_path),
        mime_type=mime_type,
        file_extension=ext,
        file_size=int(hashes["size"]),
        sha256_hash=str(hashes["sha256"]),
        md5_hash=str(hashes["md5"]),
        entropy=entropy,
        integrity_status="verified",
        last_verified_at=now,
        is_duplicate_of_id=dup.id if dup else None,
        description=description.strip(),
        collection_source=collection_source.strip() or "Direct Submission",
        collection_method=collection_method.strip() or "Direct Digital Acquisition",
        collected_at=now,
    )
    db.add(ev)
    case.updated_at = now
    db.commit()
    db.refresh(ev)

    ip = get_client_ip(request)
    append_custody_event(
        db,
        ev,
        actor_id=current_user.id,
        action="uploaded",
        notes=f"Acquired '{original_name}' from '{ev.collection_source}'. SHA-256 baseline established."
        + (f" Duplicate hash matches {dup.evidence_uid}." if dup else ""),
        ip_address=ip,
    )
    log_activity(
        db,
        current_user.id,
        "evidence.uploaded",
        "evidence",
        f"Uploaded evidence {ev.evidence_uid} ({original_name}) to {case.case_number}.",
        entity_id=ev.evidence_uid,
        severity="warning" if dup else "info",
        ip_address=ip,
        metadata={"sha256": ev.sha256_hash, "size": ev.file_size, "duplicate_of": dup.evidence_uid if dup else None},
    )
    return _serialize_evidence(ev, db)


@router.get("/{evidence_id}")
def get_evidence_detail(
    evidence_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ev = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence item not found.")

    events = (
        db.query(ChainOfCustodyEvent)
        .filter(ChainOfCustodyEvent.evidence_id == ev.id)
        .order_by(ChainOfCustodyEvent.id.asc())
        .all()
    )
    analyses = (
        db.query(AnalysisResult)
        .filter(AnalysisResult.evidence_id == ev.id)
        .order_by(AnalysisResult.created_at.desc())
        .all()
    )
    chain_check = verify_custody_chain(events)
    dup_info = None
    if ev.is_duplicate_of_id:
        orig = db.query(Evidence).filter(Evidence.id == ev.is_duplicate_of_id).first()
        if orig:
            dup_info = {"id": orig.id, "evidence_uid": orig.evidence_uid, "original_filename": orig.original_filename}

    return {
        "evidence": _serialize_evidence(ev, db),
        "duplicate_of": dup_info,
        "chain_integrity": chain_check,
        "custody_events": [
            {
                "id": c.id,
                "action": c.action,
                "notes": c.notes,
                "evidence_hash_snapshot": c.evidence_hash_snapshot,
                "prev_event_hash": c.prev_event_hash,
                "event_hash": c.event_hash,
                "ip_address": c.ip_address,
                "created_at": c.created_at,
                "actor_name": c.actor.full_name if c.actor else "System",
                "actor_role": c.actor.role if c.actor else "system",
                "actor_avatar": c.actor.avatar_url if c.actor else None,
            }
            for c in events
        ],
        "analyses": [
            {
                "id": a.id,
                "analyzer_type": a.analyzer_type,
                "status": a.status,
                "risk_level": a.risk_level,
                "summary": a.summary,
                "findings": a.findings,
                "metadata_json": a.metadata_json,
                "execution_logs": a.execution_logs,
                "external_tool_used": a.external_tool_used,
                "tool_available": a.tool_available,
                "duration_ms": a.duration_ms,
                "analyzed_by_name": a.analyzed_by.full_name if a.analyzed_by else "System",
                "created_at": a.created_at,
            }
            for a in analyses
        ],
        "preview_supported": ev.file_extension in {".txt", ".log", ".csv", ".json", ".eml", ".png", ".jpg", ".jpeg"},
    }


@router.get("/{evidence_id}/preview")
def preview_evidence(
    evidence_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ev = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence item not found.")
    path = validate_safe_path(settings.evidence_dir, ev.file_path)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Stored evidence file is missing from vault.")

    if ev.file_extension in {".png", ".jpg", ".jpeg"}:
        return FileResponse(path, media_type=ev.mime_type or "image/png", headers={"X-Content-Type-Options": "nosniff"})

    if ev.file_extension in {".txt", ".log", ".csv", ".json", ".eml"}:
        content = path.read_text(encoding="utf-8", errors="replace")[:50000]
        return {"type": "text", "filename": ev.original_filename, "truncated": ev.file_size > 50000, "content": content}

    return {"type": "unsupported", "filename": ev.original_filename, "message": "Direct preview is not available for binary/archive formats. Use the Forensic Analysis Engine for safe inspection."}


@router.get("/{evidence_id}/download")
def download_evidence(
    evidence_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ev = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence item not found.")
    path = validate_safe_path(settings.evidence_dir, ev.file_path)
    if not path.exists():
        ev.integrity_status = "missing"
        db.commit()
        raise HTTPException(status_code=404, detail="Evidence file missing from storage.")

    ip = get_client_ip(request)
    append_custody_event(
        db,
        ev,
        actor_id=current_user.id,
        action="downloaded",
        notes=f"Authorized evidence download by {current_user.full_name} ({current_user.role}).",
        ip_address=ip,
    )
    log_activity(db, current_user.id, "evidence.downloaded", "evidence", f"Downloaded {ev.evidence_uid} ({ev.original_filename}).", entity_id=ev.evidence_uid, ip_address=ip)
    return FileResponse(
        path,
        filename=ev.original_filename,
        media_type="application/octet-stream",
        headers={"X-Content-Type-Options": "nosniff", "Content-Disposition": f'attachment; filename="{ev.original_filename}"'},
    )


@router.post("/{evidence_id}/verify")
def verify_evidence_integrity(
    evidence_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ev = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence item not found.")
    path = validate_safe_path(settings.evidence_dir, ev.file_path)
    now = datetime.now(timezone.utc)
    ip = get_client_ip(request)

    if not path.exists():
        ev.integrity_status = "missing"
        ev.last_verified_at = now
        db.commit()
        append_custody_event(db, ev, current_user.id, "integrity_failed", "File missing from evidence vault during verification.", hash_snapshot="MISSING", ip_address=ip)
        log_activity(db, current_user.id, "evidence.missing", "evidence", f"Integrity check failed: {ev.evidence_uid} file missing.", entity_id=ev.evidence_uid, severity="critical", ip_address=ip)
        return {
            "evidence_uid": ev.evidence_uid,
            "verified": False,
            "integrity_status": "missing",
            "expected_sha256": ev.sha256_hash,
            "actual_sha256": None,
            "expected_md5": ev.md5_hash,
            "actual_md5": None,
            "terminal_logs": [
                "[TRACE INTEGRITY VERIFIER]",
                f"> Target: {ev.evidence_uid} ({ev.original_filename})",
                "> [CRITICAL] Stored evidence file not found on disk!",
            ],
        }

    recomputed = compute_file_hashes(path)
    sha_match = recomputed["sha256"] == ev.sha256_hash
    md5_match = recomputed["md5"] == ev.md5_hash
    ok = sha_match and md5_match
    ev.integrity_status = "verified" if ok else "tampered"
    ev.last_verified_at = now
    db.commit()

    append_custody_event(
        db,
        ev,
        current_user.id,
        "verified" if ok else "integrity_failed",
        "SHA-256 and MD5 match baseline hash." if ok else f"HASH MISMATCH! Expected {ev.sha256_hash[:16]}..., observed {str(recomputed['sha256'])[:16]}...",
        hash_snapshot=str(recomputed["sha256"]),
        ip_address=ip,
    )
    log_activity(
        db,
        current_user.id,
        "evidence.verified" if ok else "evidence.tampered",
        "evidence",
        f"Integrity {'verified' if ok else 'FAILED'} for {ev.evidence_uid}.",
        entity_id=ev.evidence_uid,
        severity="info" if ok else "critical",
        ip_address=ip,
    )
    return {
        "evidence_uid": ev.evidence_uid,
        "verified": ok,
        "integrity_status": ev.integrity_status,
        "expected_sha256": ev.sha256_hash,
        "actual_sha256": recomputed["sha256"],
        "expected_md5": ev.md5_hash,
        "actual_md5": recomputed["md5"],
        "verified_at": now.isoformat(),
        "terminal_logs": [
            "[TRACE INTEGRITY VERIFIER]",
            f"> Target: {ev.evidence_uid} ({ev.original_filename})",
            f"> Baseline SHA-256: {ev.sha256_hash}",
            f"> Computed SHA-256: {recomputed['sha256']}",
            f"> Computed MD5:     {recomputed['md5']}",
            "> Result: EVIDENCE INTEGRITY VERIFIED." if ok else "> [CRITICAL] HASH MISMATCH — POSSIBLE TAMPERING DETECTED!",
        ],
    }


@router.post("/{evidence_id}/transfer")
def transfer_custody(
    evidence_id: int,
    payload: CustodyTransferRequest,
    request: Request,
    current_user: User = Depends(require_write_access),
    db: Session = Depends(get_db),
):
    ev = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence item not found.")
    new_custodian = db.query(User).filter(User.id == payload.new_custodian_id, User.is_active.is_(True)).first()
    if not new_custodian:
        raise HTTPException(status_code=404, detail="Target custodian investigator not found.")

    old_name = ev.custodian.full_name if ev.custodian else "Unassigned"
    ev.custodian_id = new_custodian.id
    db.commit()
    ip = get_client_ip(request)
    append_custody_event(
        db,
        ev,
        current_user.id,
        "transferred",
        f"Custody transferred from {old_name} to {new_custodian.full_name}. Justification: {payload.notes}",
        ip_address=ip,
    )
    log_activity(db, current_user.id, "custody.transferred", "evidence", f"Transferred {ev.evidence_uid} to {new_custodian.full_name}.", entity_id=ev.evidence_uid, ip_address=ip)
    return {"message": f"Custody transferred to {new_custodian.full_name}.", "custodian_id": new_custodian.id}


@router.delete("/{evidence_id}")
def delete_evidence(
    evidence_id: int,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
    db: Session = Depends(get_db),
):
    ev = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence item not found.")
    uid = ev.evidence_uid
    try:
        p = validate_safe_path(settings.evidence_dir, ev.file_path)
        p.unlink(missing_ok=True)
    except Exception:
        pass
    db.delete(ev)
    db.commit()
    log_activity(db, current_user.id, "evidence.deleted", "evidence", f"Deleted evidence record {uid}.", entity_id=uid, severity="critical", ip_address=get_client_ip(request))
    return {"message": f"Evidence {uid} removed."}
