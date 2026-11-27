"""Flattened device trees (DTB) and DTBO tables: enough parsing to identify the board."""

from __future__ import annotations

import struct

FDT_MAGIC = 0xD00DFEED
DTBO_MAGIC = 0xD7B7AB1E


def root_props(blob: bytes, offset: int = 0) -> dict:
    """Return model/compatible of the root node and the blob's total size."""
    magic, total, off_struct, off_strings = struct.unpack_from(">4I", blob, offset)
    if magic != FDT_MAGIC:
        raise ValueError("not a flattened device tree")
    strings = offset + off_strings
    base = offset + off_struct  # tokens are 4-byte aligned relative to the struct block, not the file

    def align(pos: int) -> int:
        return base + ((pos - base + 3) & ~3)

    i = base
    depth = 0
    props: dict = {"size": total}
    while i + 4 <= len(blob):
        token = struct.unpack_from(">I", blob, i)[0]
        i += 4
        if token == 1:  # BEGIN_NODE
            i = align(blob.index(b"\0", i) + 1)
            depth += 1
        elif token == 2:  # END_NODE
            depth -= 1
            if depth == 0:
                break
        elif token == 3:  # PROP
            length, name_off = struct.unpack_from(">II", blob, i)
            i += 8
            value = blob[i : i + length]
            i = align(i + length)
            if depth == 1:
                name = blob[strings + name_off : blob.index(b"\0", strings + name_off)].decode(errors="replace")
                if name in ("model", "compatible"):
                    parts = [p.decode(errors="replace") for p in value.split(b"\0") if p]
                    props[name] = parts[0] if name == "model" and parts else parts
        elif token == 9:  # END
            break
    return props


def scan_dtbs(blob: bytes, limit: int = 16) -> list[dict]:
    """Find concatenated DTBs (as in a dtb.img or appended to a kernel)."""
    found, i = [], 0
    needle = struct.pack(">I", FDT_MAGIC)
    while len(found) < limit:
        i = blob.find(needle, i)
        if i < 0:
            break
        try:
            props = root_props(blob, i)
            found.append({"offset": i, **props})
            i += max(props["size"], 4)
        except (ValueError, struct.error, IndexError):
            i += 4
    return found


def dtbo_entries(blob: bytes) -> list[dict]:
    magic, _total, _hdr, entry_size, count, entries_off = struct.unpack_from(">6I", blob, 0)
    if magic != DTBO_MAGIC:
        raise ValueError("not a DTBO image")
    out = []
    for k in range(count):
        size, offset, ident, rev = struct.unpack_from(">4I", blob, entries_off + k * entry_size)
        entry = {"index": k, "offset": offset, "size": size, "id": ident, "rev": rev}
        try:
            entry.update({key: v for key, v in root_props(blob, offset).items() if key != "size"})
        except (ValueError, struct.error, IndexError):
            pass
        out.append(entry)
    return out
