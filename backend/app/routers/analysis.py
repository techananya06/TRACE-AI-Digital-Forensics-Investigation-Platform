"""Forensic analysis execution and network forensics aggregation router."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.forensics.engine import get_tool_availability, run_forensic_analysis
from app.models import AnalysisResult, CaseIOC, Evidence, IOC, User
from app.schemas import AnalysisResultOut, AnalysisRunRequest
from app.security import (
    append_custody_event,
    get_client_ip,
    get_current_user,
    log_activity,
    require_write_access,
    validate_safe_path,
)

router = APIRouter(prefix="/api/analysis", tags=["Forensic Analysis"])


def _serialize_analysis(a: AnalysisResult) -> AnalysisResultOut:
    out = AnalysisResultOut.model_validate(a)
    out.evidence_uid = a.evidence.evidence_uid if a.evidence else None
    out.evidence_filename = a.evidence.original_filename if a.evidence else None
    out.case_number = a.evidence.case.case_number if a.evidence and a.evidence.case else None
    return out


@router.get("/tools")
def list_forensic_tools(current_user: User = Depends(get_current_user)):
    return {"tools": get_tool_availability()}


@router.get("/results", response_model=list[AnalysisResultOut])
def list_analysis_results(
    evidence_id: Optional[int] = Query(default=None),
    case_id: Optional[int] = Query(default=None),
    analyzer_type: Optional[str] = Query(default=None),
    limit: int = Query(default=100, le=300),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(AnalysisResult)
    if evidence_id:
        q = q.filter(AnalysisResult.evidence_id == evidence_id)
    if case_id:
        q = q.filter(AnalysisResult.case_id == case_id)
    if analyzer_type and analyzer_type != "all":
        q = q.filter(AnalysisResult.analyzer_type == analyzer_type)
    results = q.order_by(AnalysisResult.created_at.desc()).limit(limit).all()
    return [_serialize_analysis(r) for r in results]


@router.post("/evidence/{evidence_id}/run", response_model=AnalysisResultOut)
def run_analysis_on_evidence(
    evidence_id: int,
    payload: AnalysisRunRequest,
    request: Request,
    current_user: User = Depends(require_write_access),
    db: Session = Depends(get_db),
):
    ev = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence item not found.")
    path = validate_safe_path(settings.evidence_dir, ev.file_path)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Evidence file missing from storage.")

    raw = run_forensic_analysis(path, ev.original_filename, payload.analyzer_type)
    extracted_iocs = raw.pop("extracted_iocs", [])

    analysis = AnalysisResult(
        evidence_id=ev.id,
        case_id=ev.case_id,
        analyzer_type=raw["analyzer_type"],
        status=raw["status"],
        risk_level=raw["risk_level"],
        summary=raw["summary"],
        findings=raw["findings"],
        metadata_json=raw["metadata_json"],
        execution_logs=raw["execution_logs"],
        external_tool_used=raw.get("external_tool_used"),
        tool_available=bool(raw.get("tool_available", True)),
        duration_ms=int(raw.get("duration_ms", 0)),
        analyzed_by_id=current_user.id,
    )
    db.add(analysis)
    db.commit()
    db.refresh(analysis)

    # Persist extracted IOCs safely & link to case
    now = datetime.now(timezone.utc)
    for item in extracted_iocs:
        existing = db.query(IOC).filter(IOC.value == item["value"], IOC.ioc_type == item["ioc_type"]).first()
        if not existing:
            existing = IOC(
                value=item["value"],
                ioc_type=item["ioc_type"],
                classification=item.get("classification", "unknown"),
                threat_level=item.get("threat_level", "low"),
                source=f"Auto-extracted ({raw['analyzer_type']})",
                description=f"Extracted from {ev.evidence_uid} ({ev.original_filename}).",
                tags=[raw["analyzer_type"]],
                first_seen=now,
                last_seen=now,
                created_by_id=current_user.id,
            )
            db.add(existing)
            db.commit()
            db.refresh(existing)
        else:
            existing.last_seen = now
            db.commit()

        link_exists = (
            db.query(CaseIOC)
            .filter(CaseIOC.case_id == ev.case_id, CaseIOC.ioc_id == existing.id, CaseIOC.evidence_id == ev.id)
            .first()
        )
        if not link_exists:
            db.add(CaseIOC(case_id=ev.case_id, ioc_id=existing.id, evidence_id=ev.id, context=item.get("context", "")))
            db.commit()

    ip = get_client_ip(request)
    append_custody_event(
        db,
        ev,
        current_user.id,
        "analyzed",
        f"Executed '{raw['analyzer_type']}' analyzer (risk={raw['risk_level']}, findings={len(raw['findings'])}). Read-only inspection.",
        ip_address=ip,
    )
    log_activity(
        db,
        current_user.id,
        "analysis.completed",
        "evidence",
        f"Completed {raw['analyzer_type']} analysis on {ev.evidence_uid} ({len(raw['findings'])} findings, risk={raw['risk_level']}).",
        entity_id=ev.evidence_uid,
        severity="critical" if raw["risk_level"] == "critical" else ("warning" if raw["risk_level"] == "high" else "info"),
        ip_address=ip,
    )
    return _serialize_analysis(analysis)


@router.get("/network/summary")
def get_network_forensics_summary(
    evidence_id: Optional[int] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(AnalysisResult).filter(AnalysisResult.analyzer_type == "network")
    if evidence_id:
        q = q.filter(AnalysisResult.evidence_id == evidence_id)
    net_results = q.order_by(AnalysisResult.created_at.desc()).all()

    captures = []
    for ev in db.query(Evidence).filter(Evidence.file_extension.in_([".pcap", ".pcapng"])).order_by(Evidence.created_at.desc()).all():
        captures.append({
            "id": ev.id,
            "evidence_uid": ev.evidence_uid,
            "filename": ev.original_filename,
            "case_number": ev.case.case_number if ev.case else "-",
            "file_size": ev.file_size,
            "sha256_hash": ev.sha256_hash,
            "analyzed": any(r.evidence_id == ev.id for r in net_results),
        })

    protocols: Counter[str] = Counter()
    talkers: Counter[str] = Counter()
    dns_map: dict[str, dict] = {}
    connections: list[dict] = []
    findings: list[dict] = []
    exec_logs: list[str] = []
    total_packets = 0
    total_bytes = 0

    for r in net_results:
        meta = r.metadata_json or {}
        total_packets += int(meta.get("packet_count", 0))
        total_bytes += int(meta.get("total_bytes", 0))
        for proto, cnt in (meta.get("protocols") or {}).items():
            protocols[proto] += int(cnt)
        for t in meta.get("top_talkers") or []:
            talkers[t["ip"]] += int(t["packets"])
        for dq in meta.get("dns_queries") or []:
            dom = dq["domain"]
            if dom in dns_map:
                dns_map[dom]["count"] += int(dq["count"])
            else:
                dns_map[dom] = {"domain": dom, "count": int(dq["count"]), "suspicious": bool(dq.get("suspicious"))}
        for conn in meta.get("connections") or []:
            connections.append({
                "evidence_uid": r.evidence.evidence_uid if r.evidence else str(r.evidence_id),
                **conn,
            })
        for fd in r.findings or []:
            findings.append({
                "evidence_uid": r.evidence.evidence_uid if r.evidence else str(r.evidence_id),
                **fd,
            })
        if not exec_logs and r.execution_logs:
            exec_logs = r.execution_logs

    return {
        "captures": captures,
        "selected_evidence_id": evidence_id,
        "total_captures_analyzed": len(net_results),
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "protocols": [{"name": k, "count": v} for k, v in protocols.most_common()],
        "top_talkers": [{"ip": ip, "packets": cnt} for ip, cnt in talkers.most_common(12)],
        "dns_queries": sorted(dns_map.values(), key=lambda x: (x["suspicious"], x["count"]), reverse=True)[:40],
        "connections": sorted(connections, key=lambda c: c.get("packets", 0), reverse=True)[:80],
        "findings": findings,
        "execution_logs": exec_logs,
    }
