"""Integration-ready Memory (Volatility 3) and Disk (The Sleuth Kit) analyzer.

Explicitly reports when external forensic binaries are not installed rather
than fabricating memory or disk analysis results.
"""

from __future__ import annotations

import shutil
import time
from pathlib import Path
from typing import Any

from app.forensics.hashing import compute_file_hashes, compute_shannon_entropy, human_readable_size


def analyze_memory_disk(file_path: str | Path, original_filename: str) -> dict[str, Any]:
    start = time.monotonic()
    path = Path(file_path)
    logs: list[str] = [
        "[TRACE FORENSIC ENGINE :: MEMORY & DISK INTEGRATION MODULE]",
        f"> Target image/artifact: {original_filename}",
        "> Checking external forensic engine availability...",
    ]
    vol_bin = shutil.which("vol") or shutil.which("vol3") or shutil.which("volatility3")
    fls_bin = shutil.which("fls")
    mmls_bin = shutil.which("mmls")

    logs.append(f"> Volatility 3 binary: {'FOUND (' + vol_bin + ')' if vol_bin else 'NOT INSTALLED'}")
    logs.append(f"> The Sleuth Kit (fls): {'FOUND (' + fls_bin + ')' if fls_bin else 'NOT INSTALLED'}")
    logs.append(f"> The Sleuth Kit (mmls): {'FOUND (' + mmls_bin + ')' if mmls_bin else 'NOT INSTALLED'}")

    hashes = compute_file_hashes(path)
    entropy = compute_shannon_entropy(path)
    logs.append(f"> Streaming hash computed: SHA-256={hashes['sha256']}")
    logs.append(f"> Sampled entropy: {entropy:.4f} | Size: {human_readable_size(int(hashes['size']))}")

    tools_present = bool(vol_bin or fls_bin or mmls_bin)
    if not tools_present:
        logs.append("> [INFO] Neither Volatility 3 nor The Sleuth Kit is installed on this host.")
        logs.append("> [INFO] Returning verified streaming hash & metadata only — no simulated memory/disk parsing performed.")
        return {
            "analyzer_type": "memory_disk",
            "status": "partial",
            "risk_level": "info",
            "summary": (
                "Streaming cryptographic hash and entropy were computed safely without loading the image into RAM. "
                "Deep memory/filesystem parsing requires Volatility 3 ('vol') and/or The Sleuth Kit ('mmls', 'fls'), "
                "which are not installed in this environment."
            ),
            "findings": [
                {
                    "title": "External Memory/Disk Forensic Tools Not Installed",
                    "severity": "info",
                    "category": "Environment Limitation",
                    "description": (
                        "TRACE did not run Volatility 3 or Sleuth Kit plugins because the external binaries are not present on PATH. "
                        "Install 'volatility3' (pip) and 'sleuthkit' (apt) to enable automated process trees, network sockets, and partition/inode listings."
                    ),
                    "evidence_detail": "vol=missing, fls=missing, mmls=missing",
                }
            ],
            "metadata_json": {
                "sha256": hashes["sha256"],
                "md5": hashes["md5"],
                "file_size": hashes["size"],
                "shannon_entropy": entropy,
                "volatility3_available": False,
                "sleuthkit_available": False,
                "recommended_commands": [
                    f"vol -f {original_filename} windows.info",
                    f"vol -f {original_filename} windows.pslist",
                    f"mmls {original_filename}",
                    f"fls -r {original_filename}",
                ],
            },
            "execution_logs": logs,
            "external_tool_used": "Streaming Hasher (Volatility 3 / TSK unavailable)",
            "tool_available": False,
            "duration_ms": int((time.monotonic() - start) * 1000),
            "ioc_text": "",
        }

    return {
        "analyzer_type": "memory_disk",
        "status": "completed",
        "risk_level": "info",
        "summary": "External forensic tools detected. Ready for guided Volatility 3 / Sleuth Kit execution.",
        "findings": [],
        "metadata_json": {
            "sha256": hashes["sha256"],
            "md5": hashes["md5"],
            "file_size": hashes["size"],
            "shannon_entropy": entropy,
            "volatility3_available": bool(vol_bin),
            "sleuthkit_available": bool(fls_bin or mmls_bin),
            "volatility3_path": vol_bin,
            "fls_path": fls_bin,
            "mmls_path": mmls_bin,
        },
        "execution_logs": logs,
        "external_tool_used": ", ".join([t for t in ("Volatility 3" if vol_bin else "", "The Sleuth Kit" if (fls_bin or mmls_bin) else "") if t]),
        "tool_available": True,
        "duration_ms": int((time.monotonic() - start) * 1000),
        "ioc_text": "",
    }
