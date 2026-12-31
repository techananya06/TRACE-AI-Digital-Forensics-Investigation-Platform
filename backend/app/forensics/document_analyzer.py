"""Document forensics analyzer for PDF (PyMuPDF) and DOCX (python-docx)."""

from __future__ import annotations

import time
import zipfile
from pathlib import Path
from typing import Any

from app.forensics.hashing import compute_file_hashes


def analyze_document(file_path: str | Path, original_filename: str) -> dict[str, Any]:
    start = time.monotonic()
    path = Path(file_path)
    ext = path.suffix.lower() or Path(original_filename).suffix.lower()
    logs: list[str] = [
        "[TRACE FORENSIC ENGINE :: DOCUMENT ANALYZER]",
        f"> Target document: {original_filename}",
    ]
    findings: list[dict[str, Any]] = []
    metadata: dict[str, Any] = {}
    extracted_text = ""
    tool_used = "TRACE Document Parser"

    hashes = compute_file_hashes(path)
    metadata["sha256"] = hashes["sha256"]
    metadata["file_size"] = hashes["size"]

    if ext == ".pdf":
        try:
            import fitz  # PyMuPDF

            tool_used = "PyMuPDF (fitz)"
            logs.append("> Opening PDF with PyMuPDF (safe read-only, no JS execution)...")
            doc = fitz.open(str(path))
            metadata["page_count"] = doc.page_count
            metadata["is_encrypted"] = doc.is_encrypted
            raw_meta = doc.metadata or {}
            metadata["document_metadata"] = {k: str(v)[:300] for k, v in raw_meta.items() if v}
            metadata["author"] = raw_meta.get("author") or "Unspecified"
            metadata["creator"] = raw_meta.get("creator") or "Unspecified"
            metadata["producer"] = raw_meta.get("producer") or "Unspecified"
            metadata["creation_date"] = raw_meta.get("creationDate") or ""
            metadata["mod_date"] = raw_meta.get("modDate") or ""

            # Check raw bytes safely for PDF action indicators (/JavaScript, /OpenAction, /Launch, /EmbeddedFile)
            raw_bytes = path.read_bytes()[:4 * 1024 * 1024]
            pdf_markers = {
                b"/JavaScript": ("Embedded JavaScript Action", "high", "PDF declares a /JavaScript action object. Malicious PDFs frequently abuse JS for exploitation or redirection."),
                b"/JS": ("Abbreviated JS Object (/JS)", "medium", "PDF contains /JS dictionary reference."),
                b"/OpenAction": ("Automatic OpenAction Trigger", "medium", "PDF executes an action automatically upon opening."),
                b"/Launch": ("External Application /Launch Action", "critical", "PDF attempts to invoke an external system command or file."),
                b"/EmbeddedFile": ("Embedded File Payload", "medium", "PDF carries one or more embedded files inside its stream."),
                b"/URI": ("External URI Hyperlink", "info", "PDF contains external URI link annotations."),
            }
            for marker, (title, sev, desc) in pdf_markers.items():
                if marker in raw_bytes:
                    findings.append({
                        "title": title,
                        "severity": sev,
                        "category": "PDF Active Content",
                        "description": desc,
                        "evidence_detail": f"Marker {marker.decode('ascii')} detected in PDF object structure",
                    })
                    if sev in {"high", "critical"}:
                        logs.append(f"> [ALERT] {title} ({marker.decode('ascii')})")

            links: list[str] = []
            text_chunks: list[str] = []
            for page_idx in range(min(doc.page_count, 20)):
                page = doc[page_idx]
                text_chunks.append(page.get_text("text"))
                for lnk in page.get_links():
                    if lnk.get("uri"):
                        links.append(lnk["uri"])
            extracted_text = "\n".join(text_chunks)[:200000]
            if links:
                metadata["extracted_links"] = list(dict.fromkeys(links))[:40]
            if metadata["creation_date"] and metadata["mod_date"] and metadata["creation_date"] != metadata["mod_date"]:
                findings.append({
                    "title": "PDF Creation vs Modification Date Differ",
                    "severity": "low",
                    "category": "Timeline Anomaly",
                    "description": "The PDF document was modified after initial creation.",
                    "evidence_detail": f"Created: {metadata['creation_date']} | Modified: {metadata['mod_date']}",
                })
            doc.close()
            logs.append(f"> Parsed {metadata['page_count']} page(s), {len(metadata.get('extracted_links', []))} link(s), author='{metadata['author']}'.")
        except Exception as exc:
            logs.append(f"> [ERROR] PDF analysis error: {exc}")
            return {
                "analyzer_type": "document",
                "status": "failed",
                "risk_level": "info",
                "summary": f"Failed to parse PDF document: {exc}",
                "findings": [],
                "metadata_json": metadata,
                "execution_logs": logs,
                "external_tool_used": tool_used,
                "tool_available": True,
                "duration_ms": int((time.monotonic() - start) * 1000),
                "ioc_text": "",
            }

    elif ext == ".docx":
        try:
            from docx import Document

            tool_used = "python-docx"
            logs.append("> Inspecting DOCX OpenXML package & core properties...")
            doc = Document(str(path))
            cp = doc.core_properties
            metadata["author"] = cp.author or "Unspecified"
            metadata["last_modified_by"] = cp.last_modified_by or "Unspecified"
            metadata["title"] = cp.title or ""
            metadata["subject"] = cp.subject or ""
            metadata["created"] = str(cp.created) if cp.created else ""
            metadata["modified"] = str(cp.modified) if cp.modified else ""
            metadata["revision"] = cp.revision
            metadata["paragraph_count"] = len(doc.paragraphs)
            extracted_text = "\n".join(p.text for p in doc.paragraphs)[:200000]

            with zipfile.ZipFile(path, "r") as zf:
                names = zf.namelist()
                metadata["package_entries"] = len(names)
                if any("vbaProject.bin" in n for n in names):
                    findings.append({
                        "title": "Embedded VBA Macro Binary Detected",
                        "severity": "critical",
                        "category": "Macro / Active Content",
                        "description": "Office archive contains vbaProject.bin indicating embedded macros.",
                        "evidence_detail": "vbaProject.bin",
                    })
                if any("external" in n.lower() or n.endswith(".rels") for n in names):
                    for rel in [n for n in names if n.endswith(".rels")][:10]:
                        rel_text = zf.read(rel).decode("utf-8", errors="ignore")
                        if "TargetMode=\"External\"" in rel_text:
                            findings.append({
                                "title": "External Template or Resource Reference",
                                "severity": "high",
                                "category": "Remote Injection",
                                "description": f"Relationship file '{rel}' references an external remote resource (potential remote template injection).",
                                "evidence_detail": rel,
                            })
                            break
            logs.append(f"> Parsed DOCX: {metadata['paragraph_count']} paragraphs, author='{metadata['author']}'.")
        except Exception as exc:
            logs.append(f"> [ERROR] DOCX analysis error: {exc}")
            return {
                "analyzer_type": "document",
                "status": "failed",
                "risk_level": "info",
                "summary": f"Failed to parse DOCX document: {exc}",
                "findings": [],
                "metadata_json": metadata,
                "execution_logs": logs,
                "external_tool_used": tool_used,
                "tool_available": True,
                "duration_ms": int((time.monotonic() - start) * 1000),
                "ioc_text": "",
            }
    else:
        # Plain text / EML / CSV / JSON document metadata inspection
        logs.append("> Reading text/email/structured document safely...")
        extracted_text = path.read_text(encoding="utf-8", errors="ignore")[:200000]
        lines = extracted_text.splitlines()
        metadata["line_count"] = len(lines)
        metadata["char_count"] = len(extracted_text)
        if ext == ".eml":
            headers: dict[str, str] = {}
            for line in lines[:60]:
                if not line.strip():
                    break
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip()] = v.strip()[:250]
            metadata["email_headers"] = headers
            from_hdr = headers.get("From", "")
            reply_to = headers.get("Reply-To", "")
            if from_hdr and reply_to and reply_to.lower() not in from_hdr.lower():
                findings.append({
                    "title": "Email From / Reply-To Address Mismatch",
                    "severity": "high",
                    "category": "Email Spoofing",
                    "description": "The Reply-To header points to a different address than the From header, a common phishing/BEC indicator.",
                    "evidence_detail": f"From: {from_hdr} | Reply-To: {reply_to}",
                })
            auth_res = headers.get("Authentication-Results", "").lower()
            if "spf=fail" in auth_res or "dkim=fail" in auth_res or "dmarc=fail" in auth_res:
                findings.append({
                    "title": "Email Authentication Failure (SPF/DKIM/DMARC)",
                    "severity": "high",
                    "category": "Email Spoofing",
                    "description": "Message headers indicate failed sender authentication checks.",
                    "evidence_detail": headers.get("Authentication-Results", "")[:220],
                })
            logs.append(f"> Parsed EML headers: {len(headers)} header fields.")

    sev_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    highest = "info"
    for f in findings:
        if sev_rank.get(f["severity"], 0) > sev_rank.get(highest, 0):
            highest = f["severity"]

    elapsed_ms = int((time.monotonic() - start) * 1000)
    logs.append(f"> Document analysis finished in {elapsed_ms} ms with {len(findings)} finding(s).")

    return {
        "analyzer_type": "document",
        "status": "completed",
        "risk_level": highest,
        "summary": f"Document '{original_filename}' analyzed via {tool_used}. Author: {metadata.get('author', 'N/A')}. Flagged {len(findings)} metadata/content indicator(s).",
        "findings": findings,
        "metadata_json": metadata,
        "execution_logs": logs,
        "external_tool_used": tool_used,
        "tool_available": True,
        "duration_ms": elapsed_ms,
        "ioc_text": extracted_text + "\n" + " ".join(metadata.get("extracted_links", [])),
    }
