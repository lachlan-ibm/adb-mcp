"""Small helpers used across modules."""

from __future__ import annotations

import hashlib
import math
import re
import time
from collections import Counter
from pathlib import Path


def human(n: float | int | None) -> str:
    """Format a byte count, e.g. 1536 -> '1.5 KiB'."""
    if n is None:
        return "?"
    value = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(value) < 1024 or unit == "TiB":
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TiB"


def sha256_file(path: Path, *, limit: int | None = None, chunk: int = 4 << 20) -> str:
    """SHA-256 of a file (or of its first `limit` bytes)."""
    digest = hashlib.sha256()
    remaining = limit
    with open(path, "rb") as fh:
        while True:
            want = chunk if remaining is None else min(chunk, remaining)
            if want <= 0:
                break
            block = fh.read(want)
            if not block:
                break
            digest.update(block)
            if remaining is not None:
                remaining -= len(block)
    return digest.hexdigest()


def safe_name(value: str, fallback: str = "item") -> str:
    """Make a string safe to use as a single path component."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._")
    return cleaned or fallback


def stamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S")


def truncate(text: str, limit: int) -> str:
    """Keep the head and tail of long text so both the start and the end stay visible."""
    if limit <= 0 or len(text) <= limit:
        return text
    head = text[: limit * 2 // 3]
    tail = text[-(limit // 3) :]
    return f"{head}\n... [{len(text) - len(head) - len(tail)} characters omitted] ...\n{tail}"


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (8.0 = random/encrypted/compressed)."""
    if not data:
        return 0.0
    total = len(data)
    return -sum(c / total * math.log2(c / total) for c in Counter(data).values())
