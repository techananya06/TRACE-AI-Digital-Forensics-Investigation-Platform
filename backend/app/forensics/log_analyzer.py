"""System, authentication, web, and JSON log forensic analyzer."""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from pathlib import Path
from typing import Any

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
TS_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)
FAILED_AUTH_RE = re.compile(r"(?:failed password|authentication failure|invalid user|login failed|status[\"']?\s*[:=]\s*[\"']?(?:401|403|failed|denied)|access denied|brute[- ]?force)", re.I)
PRIV_ESC_RE = re.compile(r"(?:\bsudo\b|su\s+-\s+root|useradd|usermod|visudo|privilege|administrator|AddMemberToRole|Set-LocalUser|net localgroup administrators)", re.I)
SUSP_CMD_RE = re.compile(r"(?:powershell|cmd\.exe|wget\s+|curl\s+|chmod\s+777|rm\s+-rf|nc\s+-e|base64\s+-d|vssadmin|mimikatz|crontab\s+-e)", re.I)
EXFIL_RE = re.compile(r"(?:exfil|large transfer|outbound spike|s3:getobject|downloadbulk|exportall|archive created|scp\s+)", re.I)


def analyze_log(file_path: str | Path, original_filename: str) -> dict[str, Any]:
    start = time.monotonic()
    path = Path(file_path)
    ext = path.suffix.lower() or Path(original_filename).suffix.lower()
    logs: list[str] = [
        "[TRACE FORENSIC ENGINE :: LOG ANALYZER]",
        f"> Target log artifact: {original_filename}",
        "> Parsing structured and unstructured event entries...",
    ]
    findings: list[dict[str, Any]] = []

    raw_text = path.read_text(encoding="utf-8", errors="ignore")[:2 * 1024 * 1024]
    lines: list[str] = []

    # Handle JSON arrays / JSONL cleanly
    if ext == ".json":
        try:
            parsed = json.loads(raw_text)
            if isinstance(parsed, list):
                lines = [json.dumps(item) for item in parsed[:5000]]
            elif isinstance(parsed, dict):
                events_list = parsed.get("events") or parsed.get("records") or parsed.get("logs")
                if isinstance(events_list, list):
                    lines = [json.dumps(item) for item in events_list[:5000]]
                else:
                    lines = [json.dumps(parsed)]
        except Exception:
            lines = [ln for ln in raw_text.splitlines() if ln.strip()][:5000]
    else:
        lines = [ln for ln in raw_text.splitlines() if ln.strip()][:5000]

    ip_counter: Counter[str] = Counter()
    failed_auth_ips: Counter[str] = Counter()
    failed_auth_count = 0
    priv_esc_lines: list[str] = []
    susp_cmd_lines: list[str] = []
    exfil_lines: list[str] = []
    timeline: list[dict[str, str]] = []

    for idx, line in enumerate(lines, start=1):
        ips = IPV4_RE.findall(line)
        for ip in ips:
            ip_counter[ip] += 1
        ts_match = TS_RE.search(line)
        ts = ts_match.group(1) if ts_match else f"line:{idx}"

        event_tag = None
        if FAILED_AUTH_RE.search(line):
            failed_auth_count += 1
            for ip in ips:
                failed_auth_ips[ip] += 1
            event_tag = "failed_auth"
        if PRIV_ESC_RE.search(line):
            priv_esc_lines.append(line[:220])
            event_tag = event_tag or "privilege_activity"
        if SUSP_CMD_RE.search(line):
            susp_cmd_lines.append(line[:220])
            event_tag = event_tag or "suspicious_command"
        if EXFIL_RE.search(line):
            exfil_lines.append(line[:220])
            event_tag = event_tag or "data_access"

        if event_tag and len(timeline) < 60:
            timeline.append({
                "timestamp": ts,
                "category": event_tag,
                "source_ip": ips[0] if ips else "-",
                "message": line[:200],
            })

    if failed_auth_count >= 5:
        top_attacker, top_hits = failed_auth_ips.most_common(1)[0] if failed_auth_ips else ("multiple", failed_auth_count)
        sev = "critical" if failed_auth_count >= 15 else "high"
        findings.append({
            "title": "Repeated Failed Authentication Pattern (Brute-Force Indicator)",
            "severity": sev,
            "category": "Credential Access",
            "description": f"Detected {failed_auth_count} failed authentication event(s). Top source IP '{top_attacker}' accounted for {top_hits} failure(s).",
            "evidence_detail": f"failed_events={failed_auth_count}, top_ip={top_attacker} ({top_hits}x)",
        })
        logs.append(f"> [ALERT] {failed_auth_count} failed authentication events (top IP: {top_attacker})")
    elif failed_auth_count > 0:
        findings.append({
            "title": "Authentication Failures Observed",
            "severity": "low",
            "category": "Authentication",
            "description": f"Observed {failed_auth_count} isolated failed login or authorization event(s).",
            "evidence_detail": f"count={failed_auth_count}",
        })

    if priv_esc_lines:
        findings.append({
            "title": "Privileged / Administrative Activity Recorded",
            "severity": "medium" if len(priv_esc_lines) < 5 else "high",
            "category": "Privilege Escalation",
            "description": f"Identified {len(priv_esc_lines)} administrative, sudo, or role-modification log entry(ies). Verify against approved change tickets.",
            "evidence_detail": priv_esc_lines[0][:160],
        })
        logs.append(f"> [WARN] {len(priv_esc_lines)} privileged activity entries flagged.")

    if susp_cmd_lines:
        findings.append({
            "title": "Suspicious Command or Living-Off-The-Land Utility",
            "severity": "high",
            "category": "Execution",
            "description": f"Detected {len(susp_cmd_lines)} log entry(ies) referencing high-risk execution utilities or obfuscated commands.",
            "evidence_detail": susp_cmd_lines[0][:160],
        })
        logs.append(f"> [ALERT] {len(susp_cmd_lines)} suspicious command execution entries.")

    if exfil_lines:
        findings.append({
            "title": "Bulk Data Access / Potential Exfiltration Event",
            "severity": "high",
            "category": "Exfiltration",
            "description": f"Detected {len(exfil_lines)} event(s) matching bulk export, archive, or large outbound transfer patterns.",
            "evidence_detail": exfil_lines[0][:160],
        })

    top_ips = [{"ip": ip, "count": cnt, "failed_auth": failed_auth_ips.get(ip, 0)} for ip, cnt in ip_counter.most_common(15)]

    sev_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    highest = "info"
    for f in findings:
        if sev_rank.get(f["severity"], 0) > sev_rank.get(highest, 0):
            highest = f["severity"]

    elapsed_ms = int((time.monotonic() - start) * 1000)
    logs.append(f"> Parsed {len(lines)} log entries; extracted {len(ip_counter)} unique IP(s).")
    logs.append(f"> Built timeline with {len(timeline)} notable event(s) in {elapsed_ms} ms.")

    return {
        "analyzer_type": "log",
        "status": "completed",
        "risk_level": highest,
        "summary": f"Analyzed {len(lines)} log entries across {len(ip_counter)} unique IP address(es). Failed auth events: {failed_auth_count}. Flagged {len(findings)} security pattern(s).",
        "findings": findings,
        "metadata_json": {
            "total_lines": len(lines),
            "unique_ips_count": len(ip_counter),
            "failed_auth_count": failed_auth_count,
            "privileged_events_count": len(priv_esc_lines),
            "suspicious_commands_count": len(susp_cmd_lines),
            "top_ips": top_ips,
            "timeline": timeline,
        },
        "execution_logs": logs,
        "external_tool_used": "TRACE Log Parser Engine",
        "tool_available": True,
        "duration_ms": elapsed_ms,
        "ioc_text": raw_text[:250000],
    }
