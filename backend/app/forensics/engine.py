"""Central forensic analyzer orchestrator & system tool availability probe."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from app.forensics.document_analyzer import analyze_document
from app.forensics.file_analyzer import analyze_file
from app.forensics.image_analyzer import analyze_image
from app.forensics.ioc_extractor import extract_iocs_from_text
from app.forensics.log_analyzer import analyze_log
from app.forensics.memory_disk_analyzer import analyze_memory_disk
from app.forensics.network_analyzer import analyze_network


def get_tool_availability() -> list[dict[str, Any]]:
    def _has_py(mod: str) -> bool:
        try:
            __import__(mod)
            return True
        except Exception:
            return False

    return [
        {"name": "SHA-256 / MD5 Streaming Hasher", "category": "Integrity", "available": True, "type": "built-in", "note": "Python hashlib (1 MiB chunk streaming)"},
        {"name": "Shannon Entropy & Signature Engine", "category": "File Forensics", "available": True, "type": "built-in", "note": "Magic bytes, double-extension & static strings"},
        {"name": "python-magic", "category": "File Forensics", "available": _has_py("magic"), "type": "library", "note": "libmagic MIME identification"},
        {"name": "Pillow / EXIF Parser", "category": "Image Forensics", "available": _has_py("PIL"), "type": "library", "note": "Dimensions, EXIF tags, timestamp checks"},
        {"name": "ExifTool", "category": "Image Forensics", "available": bool(shutil.which("exiftool")), "type": "optional-binary", "note": "Install 'libimage-exiftool-perl' for extended metadata"},
        {"name": "PyMuPDF (fitz)", "category": "Document Forensics", "available": _has_py("fitz"), "type": "library", "note": "PDF metadata, JS/Launch checks, text & links"},
        {"name": "python-docx", "category": "Document Forensics", "available": _has_py("docx"), "type": "library", "note": "DOCX OpenXML properties & macro inspection"},
        {"name": "TRACE Log Parser", "category": "Log Forensics", "available": True, "type": "built-in", "note": "Auth brute-force, privilege & timeline extraction"},
        {"name": "Scapy", "category": "Network Forensics", "available": _has_py("scapy"), "type": "library", "note": "PCAP/PCAPNG packet, DNS, port-scan & flow analysis"},
        {"name": "PyShark / tshark", "category": "Network Forensics", "available": bool(shutil.which("tshark")), "type": "optional-binary", "note": "Optional Wireshark dissector backend"},
        {"name": "Volatility 3", "category": "Memory Forensics", "available": bool(shutil.which("vol") or shutil.which("volatility3")), "type": "optional-binary", "note": "Install 'volatility3' for RAM image process/socket parsing"},
        {"name": "The Sleuth Kit (mmls/fls)", "category": "Disk Forensics", "available": bool(shutil.which("fls") and shutil.which("mmls")), "type": "optional-binary", "note": "Install 'sleuthkit' for partition/filesystem analysis"},
        {"name": "ReportLab PDF Engine", "category": "Reporting", "available": _has_py("reportlab"), "type": "library", "note": "Generates structured forensic PDF reports"},
    ]


def choose_analyzer(filename: str, requested: str = "auto") -> str:
    if requested != "auto":
        return requested
    ext = Path(filename).suffix.lower()
    if ext in {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tiff"}:
        return "image"
    if ext in {".pdf", ".docx", ".eml"}:
        return "document"
    if ext in {".log", ".evtx", ".json"}:
        return "log"
    if ext in {".pcap", ".pcapng", ".cap"}:
        return "network"
    if ext in {".raw", ".mem", ".dmp", ".vmem", ".e01", ".dd", ".img"}:
        return "memory_disk"
    return "file"


def run_forensic_analysis(file_path: str | Path, original_filename: str, analyzer_type: str = "auto") -> dict[str, Any]:
    chosen = choose_analyzer(original_filename, analyzer_type)
    if chosen == "image":
        result = analyze_image(file_path, original_filename)
    elif chosen == "document":
        result = analyze_document(file_path, original_filename)
    elif chosen == "log":
        result = analyze_log(file_path, original_filename)
    elif chosen == "network":
        result = analyze_network(file_path, original_filename)
    elif chosen == "memory_disk":
        result = analyze_memory_disk(file_path, original_filename)
    else:
        result = analyze_file(file_path, original_filename)

    ioc_text = result.pop("ioc_text", "")
    result["extracted_iocs"] = extract_iocs_from_text(ioc_text) if ioc_text else []
    if result["extracted_iocs"]:
        result["execution_logs"].append(f"> Extracted {len(result['extracted_iocs'])} candidate IOC(s) from artifact.")
    return result
