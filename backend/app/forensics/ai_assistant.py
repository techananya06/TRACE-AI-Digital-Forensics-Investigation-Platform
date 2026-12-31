"""Optional local AI Investigation Assistant via Ollama with deterministic rule-based fallback.

All findings remain strictly grounded in actual database evidence. Hypotheses
are explicitly tagged as unverified. No external paid API is required.
"""

from __future__ import annotations

from typing import Any, Optional

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.models import AnalysisResult, Case, CaseIOC, Evidence


def check_ollama_status(ollama_url: Optional[str] = None) -> dict[str, Any]:
    url = (ollama_url or settings.ollama_url).rstrip("/")
    try:
        with httpx.Client(timeout=2.0) as client:
            resp = client.get(f"{url}/api/tags")
            if resp.status_code == 200:
                data = resp.json()
                models = [m.get("name", "") for m in data.get("models", [])]
                return {
                    "available": True,
                    "url": url,
                    "configured_model": settings.ollama_model,
                    "models": models,
                    "mode": "ollama",
                }
    except Exception:
        pass
    return {
        "available": False,
        "url": url,
        "configured_model": settings.ollama_model,
        "models": [],
        "mode": "deterministic_fallback",
        "note": "Ollama is not running locally. TRACE uses the deterministic evidence-grounded forensic assistant.",
    }


def _collect_case_context(db: Session, case: Case, evidence_id: Optional[int] = None) -> dict[str, Any]:
    ev_query = db.query(Evidence).filter(Evidence.case_id == case.id)
    if evidence_id:
        ev_query = ev_query.filter(Evidence.id == evidence_id)
    evidences = ev_query.order_by(Evidence.created_at.asc()).all()

    analyses = (
        db.query(AnalysisResult)
        .filter(AnalysisResult.case_id == case.id)
        .order_by(AnalysisResult.created_at.desc())
        .all()
    )
    if evidence_id:
        analyses = [a for a in analyses if a.evidence_id == evidence_id]

    case_iocs = (
        db.query(CaseIOC)
        .filter(CaseIOC.case_id == case.id)
        .all()
    )

    findings: list[dict[str, Any]] = []
    ev_map = {e.id: e for e in evidences}
    all_ev_map = {e.id: e for e in db.query(Evidence).filter(Evidence.case_id == case.id).all()}

    for a in analyses:
        ev = all_ev_map.get(a.evidence_id)
        for f in a.findings or []:
            findings.append({
                "evidence_uid": ev.evidence_uid if ev else f"EVD#{a.evidence_id}",
                "filename": ev.original_filename if ev else "unknown",
                "analyzer": a.analyzer_type,
                "severity": f.get("severity", "info"),
                "title": f.get("title", "Untitled finding"),
                "category": f.get("category", "General"),
                "description": f.get("description", ""),
                "detail": f.get("evidence_detail", ""),
            })

    return {
        "case": case,
        "evidences": evidences,
        "analyses": analyses,
        "findings": findings,
        "iocs": [ci.ioc for ci in case_iocs if ci.ioc],
        "tampered": [e for e in evidences if e.integrity_status == "tampered"],
        "ev_map": ev_map,
    }


def _try_ollama_generate(prompt: str, ollama_url: str, model: str) -> Optional[str]:
    try:
        with httpx.Client(timeout=25.0) as client:
            resp = client.post(
                f"{ollama_url.rstrip('/')}/api/generate",
                json={
                    "model": model,
                    "prompt": prompt,
                    "stream": False,
                    "options": {"temperature": 0.2},
                },
            )
            if resp.status_code == 200:
                return resp.json().get("response", "").strip() or None
    except Exception:
        return None
    return None


def _build_deterministic_response(ctx: dict[str, Any], task: str, user_prompt: str) -> dict[str, Any]:
    case: Case = ctx["case"]
    evidences: list[Evidence] = ctx["evidences"]
    findings: list[dict[str, Any]] = ctx["findings"]
    iocs = ctx["iocs"]
    tampered: list[Evidence] = ctx["tampered"]

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    sorted_findings = sorted(findings, key=lambda f: sev_rank.get(f["severity"], 0), reverse=True)
    critical_or_high = [f for f in sorted_findings if f["severity"] in {"critical", "high"}]

    citations = [
        {
            "evidence_uid": e.evidence_uid,
            "filename": e.original_filename,
            "sha256_prefix": e.sha256_hash[:16],
            "integrity_status": e.integrity_status,
        }
        for e in evidences[:12]
    ]

    # Map real findings to attack pattern hypotheses (always labelled unverified hypothesis)
    hypotheses: list[str] = []
    combined_titles = " ".join(f["title"].lower() for f in findings)
    if "brute-force" in combined_titles or "failed authentication" in combined_titles:
        hypotheses.append("[UNVERIFIED HYPOTHESIS] Credential Access / Brute Force (T1110) — correlate failed authentication source IPs with successful logins and firewall logs.")
    if "powershell" in combined_titles or "suspicious command" in combined_titles:
        hypotheses.append("[UNVERIFIED HYPOTHESIS] Command & Scripting Interpreter Execution (T1059) — verify parent process tree and command-line history on affected endpoint.")
    if "port scan" in combined_titles:
        hypotheses.append("[UNVERIFIED HYPOTHESIS] Network Service Discovery (T1046) — assess whether scanning host is an authorized vulnerability scanner.")
    if "dns query" in combined_titles or "high-risk port" in combined_titles:
        hypotheses.append("[UNVERIFIED HYPOTHESIS] Potential Command & Control Channel (T1071) — inspect egress proxy logs and verify domain registration age.")
    if "mismatch" in combined_titles or "double extension" in combined_titles:
        hypotheses.append("[UNVERIFIED HYPOTHESIS] Masquerading (T1036) — treat artifact strictly as hostile and inspect in an isolated sandbox.")
    if "email" in combined_titles or "phishing" in combined_titles:
        hypotheses.append("[UNVERIFIED HYPOTHESIS] Phishing / Sender Spoofing (T1566) — check mail gateway quarantine and identify all recipients.")
    if "ransomware" in combined_titles or "shadow" in combined_titles:
        hypotheses.append("[UNVERIFIED HYPOTHESIS] Data Encrypted for Impact / Inhibition of Recovery (T1486 / T1490) — confirm offline backups and isolate affected subnet.")
    if "macro" in combined_titles or "javascript" in combined_titles or "launch" in combined_titles:
        hypotheses.append("[UNVERIFIED HYPOTHESIS] Active Document Payload (T1204) — avoid opening document outside a detonated analysis VM.")

    if task == "next_steps":
        steps = [
            f"1. Integrity check: Verify all {len(evidences)} evidence item(s) remain hash-matched before exporting findings."
            + (f" PRIORITY: Investigate tampered artifact(s): {', '.join(e.evidence_uid for e in tampered)}." if tampered else ""),
        ]
        if critical_or_high:
            steps.append(f"2. Triage {len(critical_or_high)} critical/high finding(s) starting with '{critical_or_high[0]['title']}' in {critical_or_high[0]['evidence_uid']} ({critical_or_high[0]['filename']}).")
        else:
            steps.append("2. Expand collection scope (endpoint memory dump, firewall logs, EDR process telemetry) as no critical static indicators were triggered.")
        if iocs:
            susp_iocs = [i for i in iocs if i.classification in {"malicious", "suspicious"}]
            steps.append(f"3. Pivot across SIEM/EDR for {len(susp_iocs)} suspicious/malicious IOC(s) (out of {len(iocs)} total linked indicators) to identify lateral scope.")
        steps.append("4. Document analyst conclusions in Case Notes and confirm whether additional chain-of-custody transfers are needed.")
        steps.append("5. Generate a PDF/CSV forensic report snapshot once findings are reviewed by Lead Investigator.")
        answer = "Recommended Investigation Next Steps\n\n" + "\n".join(steps)
        if hypotheses:
            answer += "\n\nHypothesis Notes:\n" + "\n".join(f"- {h}" for h in hypotheses)

    elif task == "explain":
        if not sorted_findings:
            answer = (
                f"No forensic findings have been generated yet for case {case.case_number}. "
                "Upload evidence and execute the relevant analyzer (File, Image, Document, Log, or Network) to produce explainable indicators."
            )
        else:
            lines = [f"Plain-Language Explanation of Technical Findings ({case.case_number})", ""]
            for f in sorted_findings[:8]:
                lines.append(f"• [{f['severity'].upper()}] {f['title']} — source: {f['evidence_uid']} ({f['filename']})")
                lines.append(f"  Why it matters: {f['description']}")
                if f["detail"]:
                    lines.append(f"  Observed artifact: {f['detail']}")
            answer = "\n".join(lines)

    elif task == "correlate":
        # Check cross-case IOC matches
        lines = [f"Evidence & Indicator Correlation ({case.case_number})", ""]
        lines.append(f"Analyzed {len(evidences)} evidence item(s), {len(findings)} finding(s), and {len(iocs)} linked IOC(s).")
        if tampered:
            lines.append(f"Integrity warning: {len(tampered)} item(s) flagged TAMPERED — treat derived findings cautiously.")
        if critical_or_high:
            by_cat: dict[str, list[str]] = {}
            for f in critical_or_high:
                by_cat.setdefault(f["category"], []).append(f"{f['evidence_uid']}:{f['title']}")
            lines.append("\nHigh-Signal Clusters:")
            for cat, items in by_cat.items():
                lines.append(f"- {cat}: {'; '.join(items[:4])}")
        if iocs:
            lines.append("\nTop Linked Indicators:")
            for i in iocs[:10]:
                lines.append(f"- [{i.ioc_type.upper()}] {i.value} ({i.classification}, {i.threat_level})")
        if hypotheses:
            lines.append("\nPotential Attack Patterns:")
            lines.extend(f"- {h}" for h in hypotheses)
        answer = "\n".join(lines)

    elif task == "draft_report":
        ev_lines = "\n".join(f"  - {e.evidence_uid}: {e.original_filename} (SHA-256: {e.sha256_hash[:24]}..., integrity={e.integrity_status})" for e in evidences[:12]) or "  - No evidence items attached."
        find_lines = "\n".join(f"  - [{f['severity'].upper()}] {f['title']} ({f['evidence_uid']})" for f in sorted_findings[:10]) or "  - No technical findings recorded yet."
        answer = (
            f"PRELIMINARY INVESTIGATION REPORT DRAFT — {case.case_number}\n"
            f"Title: {case.title}\n"
            f"Category: {case.category} | Priority: {case.priority.upper()} | Status: {case.status.replace('_', ' ').upper()}\n\n"
            f"1. Investigation Overview\n"
            f"{case.description or 'No description provided.'}\n"
            f"Objective: {case.objective or 'Preserve, examine, and document relevant digital evidence.'}\n\n"
            f"2. Evidence Summary ({len(evidences)} item(s))\n{ev_lines}\n\n"
            f"3. Key Technical Findings ({len(findings)} total, {len(critical_or_high)} critical/high)\n{find_lines}\n\n"
            f"4. Indicators & Integrity Note\n"
            f"Total linked IOCs: {len(iocs)}. Tampered artifacts: {len(tampered)}.\n\n"
            f"5. Preliminary Hypotheses & Limitations\n"
            + ("\n".join(f"- {h}" for h in hypotheses) if hypotheses else "- No automated attack-pattern hypotheses triggered from current artifacts.")
            + "\n\n[NOTICE] This draft was generated by TRACE's deterministic rule-based assistant and must be reviewed and verified by a qualified investigator before distribution."
        )

    else:
        # summarize or free-form ask
        ev_summary = f"{len(evidences)} evidence item(s) ({len(evidences) - len(tampered)} intact/pending, {len(tampered)} tampered)"
        answer_lines = [
            f"Case Assessment: {case.case_number} — {case.title}",
            f"Status: {case.status.replace('_', ' ').upper()} | Category: {case.category} | Priority: {case.priority.upper()}",
            "",
            f"Evidence & Analysis Coverage: {ev_summary}; {len(ctx['analyses'])} analysis run(s); {len(findings)} finding(s) ({len(critical_or_high)} critical/high); {len(iocs)} linked IOC(s).",
        ]
        if user_prompt:
            answer_lines.append(f"\nQuery addressed: \"{user_prompt}\"")
            q_lower = user_prompt.lower()
            matched_ev = [e for e in evidences if e.original_filename.lower() in q_lower or e.evidence_uid.lower() in q_lower]
            matched_findings = [f for f in sorted_findings if any(tok in (f["title"] + " " + f["description"] + " " + f["detail"]).lower() for tok in q_lower.split() if len(tok) > 3)]
            if matched_ev:
                answer_lines.append("Matching evidence artifacts:")
                for e in matched_ev[:5]:
                    answer_lines.append(f"- {e.evidence_uid} ({e.original_filename}): SHA-256={e.sha256_hash[:24]}..., integrity={e.integrity_status}, entropy={e.entropy}")
            if matched_findings:
                answer_lines.append("Relevant findings from database:")
                for f in matched_findings[:6]:
                    answer_lines.append(f"- [{f['severity'].upper()}] {f['title']} ({f['evidence_uid']}): {f['description']}")
        if sorted_findings:
            answer_lines.append("\nTop Recorded Findings:")
            for f in sorted_findings[:5]:
                answer_lines.append(f"- [{f['severity'].upper()}] {f['title']} — {f['evidence_uid']} ({f['filename']})")
        else:
            answer_lines.append("\nNo analysis findings are stored yet for this case. Run the Forensic Analysis Engine on attached evidence first.")
        if hypotheses:
            answer_lines.append("\nPotential Attack Patterns (Unverified):")
            for h in hypotheses[:5]:
                answer_lines.append(f"- {h}")
        answer = "\n".join(answer_lines)

    return {
        "mode": "deterministic_fallback",
        "model": "TRACE Rule-Based Evidence Engine v1",
        "grounded": True,
        "disclaimer": "Deterministic analysis generated strictly from stored TRACE database records. Unverified hypotheses are explicitly marked.",
        "answer": answer,
        "citations": citations,
        "hypotheses_count": len(hypotheses),
    }


def run_ai_assistant(
    db: Session,
    case: Case,
    task: str = "ask",
    user_prompt: str = "",
    evidence_id: Optional[int] = None,
) -> dict[str, Any]:
    ctx = _collect_case_context(db, case, evidence_id=evidence_id)
    ollama = check_ollama_status()

    if ollama["available"]:
        selected_model = (
            settings.ollama_model
            if settings.ollama_model in ollama["models"]
            else (ollama["models"][0] if ollama["models"] else settings.ollama_model)
        )
        evidence_lines = [
            f"- {e.evidence_uid}: {e.original_filename}, SHA-256={e.sha256_hash[:24]}..., integrity={e.integrity_status}"
            for e in ctx["evidences"][:20]
        ]
        finding_lines = [
            f"- [{f['severity'].upper()}] {f['title']} ({f['evidence_uid']}): {f['description']}"
            for f in ctx["findings"][:20]
        ]
        ioc_lines = [f"- [{i.ioc_type}] {i.value} ({i.classification})" for i in ctx["iocs"][:25]]
        system_prompt = (
            "You are TRACE AI Forensic Assistant. ONLY cite facts present in the evidence context below. "
            "Never fabricate hashes, events, or timestamps. Clearly prefix inferences as [UNVERIFIED HYPOTHESIS].\n\n"
            f"CASE: {case.case_number} | {case.title} | Category: {case.category} | Status: {case.status}\n"
            f"OBJECTIVE: {case.objective}\n"
            f"EVIDENCE:\n" + ("\n".join(evidence_lines) or "None") + "\n\n"
            f"FINDINGS:\n" + ("\n".join(finding_lines) or "None") + "\n\n"
            f"IOCs:\n" + ("\n".join(ioc_lines) or "None") + "\n\n"
            f"TASK: {task}\n"
            f"INVESTIGATOR QUESTION: {user_prompt or 'Provide an evidence-grounded forensic assessment.'}\n"
        )
        llm_reply = _try_ollama_generate(system_prompt, ollama["url"], selected_model)
        if llm_reply:
            return {
                "mode": "ollama",
                "model": selected_model,
                "grounded": True,
                "disclaimer": f"Generated locally via Ollama ({selected_model}). Verify all conclusions and hypotheses against source evidence.",
                "answer": llm_reply,
                "citations": [
                    {
                        "evidence_uid": e.evidence_uid,
                        "filename": e.original_filename,
                        "sha256_prefix": e.sha256_hash[:16],
                        "integrity_status": e.integrity_status,
                    }
                    for e in ctx["evidences"][:12]
                ],
                "hypotheses_count": llm_reply.lower().count("hypothesis"),
            }

    return _build_deterministic_response(ctx, task, user_prompt)
