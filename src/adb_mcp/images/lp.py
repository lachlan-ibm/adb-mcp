"""Dynamic-partition "super" images (liblp metadata): list and extract logical partitions (lpunpack)."""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Callable
from pathlib import Path

RESERVED = 4096
GEOMETRY_SIZE = 4096
GEOMETRY_MAGIC = 0x616C4467
HEADER_MAGIC = 0x414C5030
SECTOR = 512
ATTRS = {1: "readonly", 2: "slot_suffixed", 4: "updated", 8: "disabled"}


def _name(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("utf-8", "replace")


def is_super(fh) -> bool:
    fh.seek(RESERVED)
    raw = fh.read(4)
    return len(raw) == 4 and struct.unpack("<I", raw)[0] == GEOMETRY_MAGIC


def read_metadata(fh, slot: int = 0) -> dict:
    fh.seek(RESERVED)
    geometry = fh.read(GEOMETRY_SIZE)
    magic, _struct_size = struct.unpack_from("<II", geometry)
    if magic != GEOMETRY_MAGIC:
        raise ValueError("not a super image (no liblp geometry)")
    max_size, slot_count, logical_block = struct.unpack_from("<III", geometry, 40)
    base = RESERVED + 2 * GEOMETRY_SIZE + slot * max_size
    fh.seek(base)
    head = fh.read(256)
    hmagic, major, minor, header_size = struct.unpack_from("<IHHI", head)
    if hmagic != HEADER_MAGIC:
        raise ValueError(f"no metadata header in slot {slot}")
    header_checksum = head[12:44]
    tables_size = struct.unpack_from("<I", head, 44)[0]
    tables_checksum = head[48:80]
    descriptors = [struct.unpack_from("<III", head, 80 + 12 * k) for k in range(4)]
    header = bytearray(head[:header_size])
    header[12:44] = b"\0" * 32
    fh.seek(base + header_size)
    tables = fh.read(tables_size)

    def table(index: int, fmt: str) -> list[tuple]:
        offset, count, size = descriptors[index]
        return [struct.unpack_from(fmt, tables, offset + k * size) for k in range(count)]

    extents = [
        {"sectors": n, "type": "linear" if t == 0 else "zero", "target_sector": d, "device_index": s}
        for n, t, d, s in table(1, "<QIQI")
    ]
    groups = [{"name": _name(n), "max_size": m} for n, _f, m in table(2, "<36sIQ")]
    devices = [{"name": _name(n), "size": size, "first_logical_sector": first} for first, _a, _ao, size, n, _f in table(3, "<QIIQ36sI")]
    partitions = []
    for name, attrs, first, count, group in table(0, "<36sIIII"):
        own = extents[first : first + count]
        partitions.append(
            {
                "name": _name(name),
                "size": sum(e["sectors"] for e in own) * SECTOR,
                "group": groups[group]["name"] if group < len(groups) else group,
                "attributes": [label for bit, label in ATTRS.items() if attrs & bit],
                "extents": own,
            }
        )
    return {
        "metadata_version": f"{major}.{minor}",
        "slot_count": slot_count,
        "logical_block_size": logical_block,
        "checksums_ok": hashlib.sha256(bytes(header)).digest() == header_checksum
        and hashlib.sha256(tables).digest() == tables_checksum,
        "block_devices": devices,
        "groups": groups,
        "partitions": partitions,
    }


def extract(
    path: Path,
    out_dir: Path,
    names: list[str] | None = None,
    progress: Callable[[float], None] | None = None,
) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    written, skipped = [], []
    with open(path, "rb") as fh:
        meta = read_metadata(fh)
        chosen = [p for p in meta["partitions"] if names is None or p["name"] in names]
        total = sum(p["size"] for p in chosen) or 1
        done = 0
        for part in chosen:
            if not part["extents"]:
                skipped.append({"name": part["name"], "reason": "empty (no extents)"})
                continue
            if any(e["device_index"] != 0 for e in part["extents"]):
                skipped.append({"name": part["name"], "reason": "spans another block device (retrofit layout)"})
                continue
            dest = out_dir / f"{part['name']}.img"
            with open(dest, "wb") as out:
                for ext in part["extents"]:
                    length = ext["sectors"] * SECTOR
                    if ext["type"] == "zero":
                        out.seek(length, 1)
                        done += length
                        continue
                    fh.seek(ext["target_sector"] * SECTOR)
                    remaining = length
                    while remaining:
                        block = fh.read(min(remaining, 8 << 20))
                        if not block:
                            raise ValueError(f"{part['name']}: extent runs past the end of the image")
                        out.write(block)
                        remaining -= len(block)
                        done += len(block)
                        if progress:
                            progress(done / total)
                out.truncate(part["size"])
            written.append({"name": part["name"], "file": str(dest), "size": part["size"]})
    if names:
        missing = sorted(set(names) - {p["name"] for p in meta["partitions"]})
        if missing:
            skipped += [{"name": n, "reason": "not in super metadata"} for n in missing]
    return {"extracted": written, "skipped": skipped, "checksums_ok": meta["checksums_ok"]}
