"""File signature, metadata, entropy, and static indicator forensic analyzer."""

from __future__ import annotations

import re
import time
import zipfile
from pathlib import Path
from typing import Any

from app.forensics.hashing import compute_file_hashes, compute_shannon_entropy, human_readable_size

MAGIC_SIGNATURES: list[tuple[bytes, str, str]] = [
    (b"\x89PNG\r\n\x1a\n", "PNG Image", ".png"),
    (b"\xff\xd8\xff", "JPEG Image", ".jpg"),
    (b"%PDF-", "PDF Document", ".pdf"),
    (b"PK\x03\x04", "ZIP / Office Open XML Archive", ".zip"),
    (b"MZ", "Windows PE Executable (MZ)", ".exe"),
    (b"\x7fELF", "Linux ELF Executable", ".elf"),
    (b"\xd4\xc3\xb2\xa1", "PCAP Capture (Little-Endian)", ".pcap"),
    (b"\xa1\xb2\xc3\xd4", "PCAP Capture (Big-Endian)", ".pcap"),
    (b"\x0a\x0d\x0d\x0a", "PCAPNG Capture", ".pcapng"),
    (b"ElfFile\x00", "Windows EVTX Event Log", ".evtx"),
    (b"SQLite format 3\x00", "SQLite 3 Database", ".db"),
    (b"\x1f\x8b\x08", "GZIP Compressed Archive", ".gz"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip Archive", ".7z"),
    (b"Rar!\x1a\x07", "RAR Archive", ".rar"),
    (b"GIF87a", "GIF Image (87a)", ".gif"),
    (b"GIF89a", "GIF Image (89a)", ".gif"),
    (b"#!/", "Shell / Script File", ".sh"),
]

SUSPICIOUS_PATTERNS: list[tuple[str, re.Pattern[str], str, str]] = [
    ("Encoded PowerShell Execution", re.compile(r"powershell(?:\.exe)?\s+.*(?:-enc|-encodedcommand|-w\s+hidden|bypass|iex|downloadstring)", re.I), "high", "Potential obfuscated or fileless PowerShell execution pattern detected."),
    ("Command Shell Invocation", re.compile(r"cmd(?:\.exe)?\s+/c\b", re.I), "medium", "Direct Windows command shell execution string found."),
    ("Registry Persistence Reference", re.compile(r"(?:CurrentVersion\\Run|RunOnce|Winlogon|ScheduledTasks)", re.I), "high", "Reference to common Windows persistence mechanism detected."),
    ("Credential Dumping Indicator", re.compile(r"(?:mimikatz|lsass\.exe|sekurlsa|sam\.save|ntds\.dit)", re.I), "critical", "String strongly associated with credential dumping or LSASS access."),
    ("Suspicious Network Utility", re.compile(r"\b(?:nc\s+-e|ncat|curl\s+-s|wget\s+http|certutil\s+-urlcache|bitsadmin)\b", re.I), "high", "Living-off-the-land or remote payload download utility referenced."),
    ("Ransomware Note / Extension Indicator", re.compile(r"(?:your files have been encrypted|bitcoin|ransom|\.locked\b|shadowcopy|vssadmin\s+delete\s+shadows)", re.I), "critical", "Potential ransomware behavior or shadow copy deletion reference."),
    ("Base64 Payload Block", re.compile(r"(?:[A-Za-z0-9+/]{64,}={0,2})"), "low", "Long Base64-like encoded string detected (verify whether benign or obfuscated)."),
    ("Private Key Material Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "high", "Embedded private cryptographic key header detected."),
    ("Phishing Urgency Pattern", re.compile(r"(?:verify your account immediately|account will be suspended|urgent wire transfer|reset your password within)", re.I), "medium", "Social-engineering / phishing urgency language detected."),
]

DANGEROUS_DOUBLE_EXT_RE = re.compile(
    r"\.(pdf|docx?|xlsx?|txt|jpg|png|csv)\.(exe|scr|bat|cmd|ps1|vbs|js|hta|pif|jar)$", re.I
)

ASCII_STRINGS_RE = re.compile(rb"[\x20-\x7e]{6,180}")


def detect_magic(file_path: Path) -> tuple[str, str]:
    with open(file_path, "rb") as f:
        header = f.read(64)
    for sig, desc, ext in MAGIC_SIGNATURES:
        if header.startswith(sig):
            return desc, ext
    try:
        import magic  # type: ignore
        m_desc = magic.from_file(str(file_path))
        return m_desc, ""
    except Exception:
        pass
    if all(b in (9, 10, 13) or 32 <= b <= 126 for b in header if b != 0):
        return "Plain Text / Structured Text Data", ".txt"
    return "Unknown / Binary Data", ""


def extract_ascii_strings(file_path: Path, max_bytes: int = 2 * 1024 * 1024, limit: int = 120) -> list[str]:
    with open(file_path, "rb") as f:
        data = f.read(max_bytes)
    seen: set[str] = set()
    results: list[str] = []
    for m in ASCII_STRINGS_RE.finditer(data):
        s = m.group(0).decode("ascii", errors="ignore").strip()
        if len(s) >= 6 and s not in seen:
            seen.add(s)
            results.append(s)
            if len(results) >= limit:
                break
    return results


def analyze_file(file_path: str | Path, original_filename: str) -> dict[str, Any]:
    start = time.monotonic()
    path = Path(file_path)
    logs: list[str] = [
        "[TRACE FORENSIC ENGINE :: FILE ANALYZER]",
        f"> Target artifact: {original_filename}",
        "> Reading file header signatures (magic bytes)...",
    ]
    findings: list[dict[str, Any]] = []

    hashes = compute_file_hashes(path)
    entropy = compute_shannon_entropy(path)
    magic_desc, magic_ext = detect_magic(path)
    actual_ext = Path(original_filename).suffix.lower()

    logs.append(f"> File size: {human_readable_size(int(hashes['size']))} ({hashes['size']} bytes)")
    logs.append(f"> SHA-256: {hashes['sha256']}")
    logs.append(f"> MD5: {hashes['md5']}")
    logs.append(f"> Detected signature: {magic_desc}")
    logs.append(f"> Shannon entropy (sampled): {entropy:.4f} / 8.0000")

    # Extension mismatch check
    compat_map = {
        ".zip": {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".odt"},
        ".jpg": {".jpg", ".jpeg"},
        ".pcap": {".pcap", ".cap"},
        ".txt": {".txt", ".log", ".csv", ".json", ".eml", ".ps1", ".sh", ".xml", ".md"},
        ".sh": {".sh", ".txt", ".log"},
    }
    if magic_ext and actual_ext:
        allowed = compat_map.get(magic_ext, {magic_ext})
        if actual_ext not in allowed:
            findings.append({
                "title": "File Signature / Extension Mismatch",
                "severity": "high",
                "category": "Masquerading",
                "description": f"File extension is '{actual_ext}', but binary header matches '{magic_desc}' ({magic_ext}). Attackers sometimes rename executables or scripts to appear benign.",
                "evidence_detail": f"Expected {sorted(allowed)}, observed {actual_ext}",
            })
            logs.append(f"> [WARN] Extension mismatch: {actual_ext} vs signature {magic_ext}")

    if DANGEROUS_DOUBLE_EXT_RE.search(original_filename):
        findings.append({
            "title": "Suspicious Double Extension Detected",
            "severity": "critical",
            "category": "Masquerading",
            "description": f"Filename '{original_filename}' uses a double extension pattern commonly used to lure users into opening executable payloads.",
            "evidence_detail": original_filename,
        })
        logs.append("> [ALERT] Double extension pattern detected.")

    if entropy >= 7.5 and actual_ext not in {".zip", ".jpg", ".jpeg", ".png", ".gz", ".7z", ".rar", ".pdf", ".docx"}:
        findings.append({
            "title": "High Entropy Content (Possible Packing/Encryption)",
            "severity": "medium",
            "category": "Obfuscation",
            "description": f"Measured Shannon entropy is {entropy:.4f} bits/byte. High entropy in non-compressed file formats can indicate encryption, packing, or embedded ciphertext.",
            "evidence_detail": f"Entropy = {entropy:.4f}",
        })
        logs.append(f"> [WARN] Elevated entropy ({entropy:.4f}) for extension {actual_ext}")

    # Safe ZIP inspection (never extracts to disk)
    zip_entries: list[str] = []
    if actual_ext == ".zip" or magic_desc.startswith("ZIP"):
        try:
            with zipfile.ZipFile(path, "r") as zf:
                infos = zf.infolist()
                zip_entries = [i.filename for i in infos[:50]]
                suspicious_entries = [i.filename for i in infos if ".." in i.filename or i.filename.startswith("/")]
                if suspicious_entries:
                    findings.append({
                        "title": "Archive Path Traversal Entry (Zip Slip Indicator)",
                        "severity": "critical",
                        "category": "Exploitation",
                        "description": "Archive contains entries with absolute or parent-directory traversal paths. Safe inspection blocked extraction.",
                        "evidence_detail": ", ".join(suspicious_entries[:5]),
                    })
                exec_inside = [i.filename for i in infos if Path(i.filename).suffix.lower() in {".exe", ".ps1", ".bat", ".vbs", ".hta", ".dll", ".scr"}]
                if exec_inside:
                    findings.append({
                        "title": "Executable or Script Inside Archive",
                        "severity": "high",
                        "category": "Suspicious Content",
                        "description": f"Found {len(exec_inside)} executable/script member(s) inside archive without extracting.",
                        "evidence_detail": ", ".join(exec_inside[:6]),
                    })
                logs.append(f"> Archive members inspected safely: {len(infos)} entries")
        except Exception as exc:
            logs.append(f"> Archive inspection warning: {exc}")

    # Strings extraction & static pattern scanning
    logs.append("> Extracting embedded printable ASCII strings (static, non-executing)...")
    strings = extract_ascii_strings(path)
    joined_text = "\n".join(strings)

    if len(joined_text) < 200000 and actual_ext in {".txt", ".log", ".csv", ".json", ".eml", ".sh", ".ps1"}:
        try:
            full_text = path.read_text(encoding="utf-8", errors="ignore")[:250000]
            scan_text = full_text
        except Exception:
            scan_text = joined_text
    else:
        scan_text = joined_text

    for label, pattern, sev, desc in SUSPICIOUS_PATTERNS:
        match = pattern.search(scan_text)
        if match:
            snippet = match.group(0)[:140]
            findings.append({
                "title": label,
                "severity": sev,
                "category": "Static Indicator",
                "description": desc,
                "evidence_detail": snippet,
            })
            logs.append(f"> [FINDING:{sev.upper()}] {label}")

    # Risk scoring
    sev_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    highest = "info"
    for f in findings:
        if sev_rank.get(f["severity"], 0) > sev_rank.get(highest, 0):
            highest = f["severity"]

    elapsed_ms = int((time.monotonic() - start) * 1000)
    logs.append(f"> Extracted {len(strings)} printable strings; flagged {len(findings)} indicator(s).")
    logs.append(f"> File analysis completed in {elapsed_ms} ms (read-only mode).")

    summary = (
        f"Static file inspection identified '{magic_desc}' ({human_readable_size(int(hashes['size']))}, "
        f"entropy {entropy:.2f}). "
        + (f"Flagged {len(findings)} indicator(s); highest severity: {highest.upper()}." if findings else "No suspicious static indicators were triggered.")
    )

    return {
        "analyzer_type": "file",
        "status": "completed",
        "risk_level": highest,
        "summary": summary,
        "findings": findings,
        "metadata_json": {
            "detected_signature": magic_desc,
            "file_extension": actual_ext,
            "file_size": hashes["size"],
            "file_size_human": human_readable_size(int(hashes["size"])),
            "sha256": hashes["sha256"],
            "md5": hashes["md5"],
            "shannon_entropy": entropy,
            "extracted_strings_count": len(strings),
            "extracted_strings_sample": strings[:60],
            "archive_entries": zip_entries,
        },
        "execution_logs": logs,
        "external_tool_used": "TRACE Static Signature Engine + python-magic (optional)",
        "tool_available": True,
        "duration_ms": elapsed_ms,
        "ioc_text": scan_text,
    }
