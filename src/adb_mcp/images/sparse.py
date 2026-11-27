"""Android sparse images (simg) -> raw images, like `simg2img`. Multiple chunk files merge into one."""

from __future__ import annotations

import struct
from collections.abc import Callable
from pathlib import Path

SPARSE_MAGIC = 0xED26FF3A
CHUNK_RAW, CHUNK_FILL, CHUNK_DONT_CARE, CHUNK_CRC32 = 0xCAC1, 0xCAC2, 0xCAC3, 0xCAC4
_FILE_HEADER = struct.Struct("<IHHHHIIII")
_CHUNK_HEADER = struct.Struct("<HHII")


def read_header(fh) -> dict | None:
    raw = fh.read(_FILE_HEADER.size)
    if len(raw) < _FILE_HEADER.size:
        return None
    magic, major, minor, file_hdr, chunk_hdr, blk_sz, total_blks, total_chunks, _ = _FILE_HEADER.unpack(raw)
    if magic != SPARSE_MAGIC:
        return None
    return {
        "version": f"{major}.{minor}",
        "file_header_size": file_hdr,
        "chunk_header_size": chunk_hdr,
        "block_size": blk_sz,
        "total_blocks": total_blks,
        "total_chunks": total_chunks,
        "raw_size": blk_sz * total_blks,
    }


def is_sparse(path: Path) -> bool:
    with open(path, "rb") as fh:
        return read_header(fh) is not None


def to_raw(sources: list[Path], dest: Path, progress: Callable[[float], None] | None = None) -> dict:
    total_in = sum(p.stat().st_size for p in sources)
    done = 0
    raw_size = 0
    dest.parent.mkdir(parents=True, exist_ok=True)
    with open(dest, "wb") as out:
        for src in sources:
            with open(src, "rb") as fh:
                h = read_header(fh)
                if h is None:
                    raise ValueError(f"{src.name} is not a sparse image")
                raw_size = max(raw_size, h["raw_size"])
                fh.seek(h["file_header_size"])
                position = 0
                for _ in range(h["total_chunks"]):
                    header = fh.read(h["chunk_header_size"])
                    ctype, _, chunk_blocks, total = _CHUNK_HEADER.unpack_from(header)
                    length = chunk_blocks * h["block_size"]
                    payload = total - h["chunk_header_size"]
                    if ctype == CHUNK_RAW:
                        out.seek(position)
                        remaining = length
                        while remaining:
                            block = fh.read(min(remaining, 8 << 20))
                            if not block:
                                raise ValueError(f"{src.name}: truncated RAW chunk")
                            out.write(block)
                            remaining -= len(block)
                    elif ctype == CHUNK_FILL:
                        pattern = fh.read(4)
                        out.seek(position)
                        if pattern != b"\0\0\0\0":
                            unit = pattern * (1 << 18)
                            remaining = length
                            while remaining:
                                piece = unit[: min(remaining, len(unit))]
                                out.write(piece)
                                remaining -= len(piece)
                    elif ctype in (CHUNK_DONT_CARE, CHUNK_CRC32):
                        fh.seek(payload, 1)
                    else:
                        raise ValueError(f"{src.name}: unknown sparse chunk type {ctype:#x}")
                    if ctype != CHUNK_CRC32:
                        position += length
                    if progress and total_in:
                        progress((done + fh.tell()) / total_in)
            done += src.stat().st_size
        out.truncate(raw_size)
    return {"output": str(dest), "raw_size": raw_size, "inputs": [p.name for p in sources]}
