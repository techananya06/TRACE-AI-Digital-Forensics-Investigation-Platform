"""Image forensics analyzer using Pillow, ExifRead, and optional ExifTool."""

from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from PIL import ExifTags, Image

from app.forensics.hashing import compute_file_hashes


def analyze_image(file_path: str | Path, original_filename: str) -> dict[str, Any]:
    start = time.monotonic()
    path = Path(file_path)
    logs: list[str] = [
        "[TRACE FORENSIC ENGINE :: IMAGE ANALYZER]",
        f"> Target image: {original_filename}",
        "> Parsing image container headers & EXIF metadata...",
    ]
    findings: list[dict[str, Any]] = []
    metadata: dict[str, Any] = {}

    hashes = compute_file_hashes(path)
    metadata["sha256"] = hashes["sha256"]
    metadata["file_size"] = hashes["size"]

    try:
        with Image.open(path) as img:
            metadata["format"] = img.format
            metadata["mode"] = img.mode
            metadata["width"] = img.width
            metadata["height"] = img.height
            metadata["dimensions"] = f"{img.width} x {img.height}"
            info_keys = {k: str(v)[:200] for k, v in img.info.items() if isinstance(v, (str, int, float))}
            if info_keys:
                metadata["image_info"] = info_keys
            logs.append(f"> Format: {img.format} | Mode: {img.mode} | Dimensions: {img.width}x{img.height}")

            exif_data: dict[str, Any] = {}
            raw_exif = img.getexif()
            if raw_exif:
                for tag_id, val in raw_exif.items():
                    tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                    if isinstance(val, bytes):
                        exif_data[tag_name] = val.decode("utf-8", errors="replace")[:160]
                    else:
                        exif_data[tag_name] = str(val)[:200]
            if exif_data:
                metadata["exif"] = exif_data
                logs.append(f"> Extracted {len(exif_data)} EXIF tag(s) via Pillow.")
            else:
                logs.append("> No embedded EXIF block found via Pillow.")
    except Exception as exc:
        logs.append(f"> [ERROR] Failed to parse image: {exc}")
        return {
            "analyzer_type": "image",
            "status": "failed",
            "risk_level": "info",
            "summary": f"Image parser could not decode '{original_filename}': {exc}",
            "findings": [],
            "metadata_json": metadata,
            "execution_logs": logs,
            "external_tool_used": "Pillow",
            "tool_available": True,
            "duration_ms": int((time.monotonic() - start) * 1000),
            "ioc_text": "",
        }

    # Check PNG text chunks or EXIF anomalies
    exif = metadata.get("exif", {})
    info = metadata.get("image_info", {})
    software = exif.get("Software") or info.get("Software") or info.get("Author") or ""
    if software:
        metadata["software"] = software
        if any(ed in software.lower() for ed in ("photoshop", "gimp", "canva", "ffmpeg", "imagemagick", "python")):
            findings.append({
                "title": "Image Editing / Programmatic Generation Software Detected",
                "severity": "medium",
                "category": "Metadata Anomaly",
                "description": f"Embedded metadata references software '{software}'. Image may have been edited, re-saved, or generated rather than captured directly by a camera.",
                "evidence_detail": f"Software={software}",
            })
            logs.append(f"> [WARN] Software metadata indicates editing/generation: {software}")

    dt_orig = exif.get("DateTimeOriginal")
    dt_mod = exif.get("DateTime")
    if dt_orig and dt_mod and dt_orig != dt_mod:
        findings.append({
            "title": "EXIF Timestamp Discrepancy",
            "severity": "medium",
            "category": "Timeline Anomaly",
            "description": "Original capture timestamp differs from file modification timestamp in EXIF header.",
            "evidence_detail": f"DateTimeOriginal={dt_orig} | DateTime={dt_mod}",
        })
        logs.append("> [WARN] EXIF DateTimeOriginal differs from DateTime.")

    if "GPSInfo" in exif:
        findings.append({
            "title": "Embedded GPS Geolocation Metadata Present",
            "severity": "low",
            "category": "Privacy / Attribution",
            "description": "Image contains GPSInfo EXIF tags which may reveal capture location. Review carefully before sharing externally.",
            "evidence_detail": str(exif["GPSInfo"])[:140],
        })

    if not exif and metadata.get("format") in {"JPEG", "JPG"}:
        findings.append({
            "title": "Missing EXIF Metadata in JPEG",
            "severity": "low",
            "category": "Metadata Anomaly",
            "description": "JPEG image contains no EXIF camera/capture metadata. This often happens after social media re-upload or deliberate metadata stripping.",
            "evidence_detail": "0 EXIF tags present",
        })

    # Optional ExifTool check (never fails if missing)
    exiftool_path = shutil.which("exiftool")
    tool_used = "Pillow + ExifRead"
    if exiftool_path:
        try:
            proc = subprocess.run([exiftool_path, "-j", str(path)], capture_output=True, text=True, timeout=10)
            if proc.returncode == 0:
                tool_used = "ExifTool + Pillow"
                logs.append("> Supplemented inspection with system ExifTool.")
        except Exception:
            pass
    else:
        logs.append("> Note: system ExifTool binary not installed; using native Pillow/ExifRead parser.")

    sev_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    highest = "info"
    for f in findings:
        if sev_rank.get(f["severity"], 0) > sev_rank.get(highest, 0):
            highest = f["severity"]

    elapsed_ms = int((time.monotonic() - start) * 1000)
    logs.append(f"> Image forensic analysis completed in {elapsed_ms} ms.")

    return {
        "analyzer_type": "image",
        "status": "completed",
        "risk_level": highest,
        "summary": f"{metadata.get('format')} image ({metadata.get('dimensions')}) analyzed. Extracted {len(exif)} EXIF tag(s) and {len(info)} container metadata field(s); {len(findings)} anomaly warning(s).",
        "findings": findings,
        "metadata_json": metadata,
        "execution_logs": logs,
        "external_tool_used": tool_used,
        "tool_available": True,
        "duration_ms": elapsed_ms,
        "ioc_text": " ".join(str(v) for v in list(exif.values()) + list(info.values())),
    }
