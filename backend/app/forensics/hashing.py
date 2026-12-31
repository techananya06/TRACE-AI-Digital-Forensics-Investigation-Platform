"""Streaming cryptographic hashing and Shannon entropy utilities.

Processes files in 1 MiB chunks so large disk images and captures can be
hashed without loading the entire file into memory.
"""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from pathlib import Path

CHUNK_SIZE = 1024 * 1024  # 1 MiB
ENTROPY_SAMPLE_LIMIT = 10 * 1024 * 1024  # First 10 MiB for fast entropy estimation on huge images


def compute_file_hashes(file_path: str | Path) -> dict[str, str | int]:
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    total_bytes = 0
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            sha256.update(chunk)
            md5.update(chunk)
            total_bytes += len(chunk)
    return {
        "sha256": sha256.hexdigest(),
        "md5": md5.hexdigest(),
        "size": total_bytes,
    }


def compute_shannon_entropy(file_path: str | Path, max_bytes: int = ENTROPY_SAMPLE_LIMIT) -> float:
    counts: Counter[int] = Counter()
    total = 0
    with open(file_path, "rb") as f:
        while total < max_bytes:
            to_read = min(CHUNK_SIZE, max_bytes - total)
            chunk = f.read(to_read)
            if not chunk:
                break
            counts.update(chunk)
            total += len(chunk)
    if total == 0:
        return 0.0
    entropy = 0.0
    for c in counts.values():
        p = c / total
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def human_readable_size(num_bytes: int) -> str:
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0:
            return f"{size:.2f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024.0
    return f"{size:.2f} PB"
