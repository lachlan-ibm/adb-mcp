"""A/B OTA payload.bin (update_engine): parse the manifest and extract full-OTA partitions.

This is the no-root route to firmware: download the official full OTA for the device, then pull
boot/init_boot/vbmeta/system... out of it. The protobuf manifest (update_metadata.proto) is decoded
with a minimal reader; each extracted partition is checked against the SHA-256 in the manifest.
"""

from __future__ import annotations

import bz2
import hashlib
import lzma
import struct
import zipfile
from collections.abc import Callable
from pathlib import Path

from . import compression

MAGIC = b"CrAU"
OPS = {
    0: "REPLACE",
    1: "REPLACE_BZ",
    2: "MOVE",
    3: "BSDIFF",
    4: "SOURCE_COPY",
    5: "SOURCE_BSDIFF",
    6: "ZERO",
    7: "DISCARD",
    8: "REPLACE_XZ",
    9: "PUFFDIFF",
    10: "BROTLI_BSDIFF",
    11: "ZUCCHINI",
    12: "LZ4DIFF_BSDIFF",
    13: "LZ4DIFF_PUFFDIFF",
    14: "ZSTD",
}


def _varint(buf: bytes, i: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        b = buf[i]
        i += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, i
        shift += 7


def _fields(buf: bytes):
    i, n = 0, len(buf)
    while i < n:
        key, i = _varint(buf, i)
        field, wire = key >> 3, key & 7
        if wire == 0:
            value, i = _varint(buf, i)
        elif wire == 1:
            value, i = buf[i : i + 8], i + 8
        elif wire == 2:
            length, i = _varint(buf, i)
            value, i = buf[i : i + length], i + length
        elif wire == 5:
            value, i = buf[i : i + 4], i + 4
        else:
            raise ValueError(f"unsupported protobuf wire type {wire}")
        yield field, value


def _extent(buf: bytes) -> tuple[int, int]:
    start = num = 0
    for field, value in _fields(buf):
        if field == 1:
            start = value
        elif field == 2:
            num = value
    return start, num


def _operation(buf: bytes) -> dict:
    op = {"type": 0, "data_offset": 0, "data_length": 0, "dst_extents": []}
    for field, value in _fields(buf):
        if field == 1:
            op["type"] = value
        elif field == 2:
            op["data_offset"] = value
        elif field == 3:
            op["data_length"] = value
        elif field == 6:
            op["dst_extents"].append(_extent(value))
    return op


def _partition(buf: bytes) -> dict:
    part: dict = {"name": "", "size": 0, "sha256": None, "operations": []}
    for field, value in _fields(buf):
        if field == 1:
            part["name"] = bytes(value).decode(errors="replace")
        elif field == 7:
            for f2, v2 in _fields(value):
                if f2 == 1:
                    part["size"] = v2
                elif f2 == 2:
                    part["sha256"] = bytes(v2).hex()
        elif field == 8:
            part["operations"].append(_operation(value))
    return part


class Payload:
    """Random-access view of payload.bin, either standalone or stored inside an OTA zip."""

    def __init__(self, path: Path):
        self.path = path
        self.base = 0
        with open(path, "rb") as fh:
            standalone = fh.read(4) == MAGIC
        if not standalone and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as zf:
                try:
                    info = zf.getinfo("payload.bin")
                except KeyError as exc:
                    raise ValueError("zip has no payload.bin (not an A/B OTA)") from exc
                if info.compress_type != zipfile.ZIP_STORED:
                    raise ValueError("payload.bin is compressed inside the zip; extract it first")
            with open(path, "rb") as fh:
                fh.seek(info.header_offset)
                local = fh.read(30)
                name_len, extra_len = struct.unpack_from("<HH", local, 26)
                self.base = info.header_offset + 30 + name_len + extra_len
        with open(path, "rb") as fh:
            fh.seek(self.base)
            head = fh.read(24)
            if head[:4] != MAGIC:
                raise ValueError("not an update_engine payload (no CrAU magic)")
            self.version, manifest_size = struct.unpack_from(">QQ", head, 4)
            sig_size = struct.unpack_from(">I", head, 20)[0] if self.version >= 2 else 0
            header_len = 24 if self.version >= 2 else 20
            fh.seek(self.base + header_len)
            raw = fh.read(manifest_size)
        self.data_offset = self.base + header_len + manifest_size + sig_size
        self.block_size = 4096
        self.minor_version = 0
        self.security_patch_level = None
        self.partitions: list[dict] = []
        for field, value in _fields(raw):
            if field == 3:
                self.block_size = value
            elif field == 12:
                self.minor_version = value
            elif field == 13:
                self.partitions.append(_partition(value))
            elif field == 18:
                self.security_patch_level = bytes(value).decode(errors="replace")

    @property
    def is_full(self) -> bool:
        return self.minor_version == 0

    def summary(self) -> dict:
        return {
            "payload_version": self.version,
            "minor_version": self.minor_version,
            "type": "full OTA" if self.is_full else "incremental OTA (needs the previous build to apply)",
            "block_size": self.block_size,
            "security_patch_level": self.security_patch_level,
            "partitions": [
                {
                    "name": p["name"],
                    "size": p["size"],
                    "operations": sorted({OPS.get(o["type"], str(o["type"])) for o in p["operations"]}),
                }
                for p in self.partitions
            ],
        }

    def _decode(self, op: dict, blob: bytes) -> bytes:
        kind = op["type"]
        if kind == 0:
            return blob
        if kind == 1:
            return bz2.decompress(blob)
        if kind == 8:
            return lzma.decompress(blob)
        if kind == 14:
            return compression.decompress(blob, "zstd")
        raise ValueError(
            f"operation {OPS.get(kind, kind)} needs the source partition: this is an incremental OTA. "
            "Use the full OTA package for this build."
        )

    def extract(self, out_dir: Path, names: list[str] | None = None, progress: Callable[[float], None] | None = None) -> dict:
        out_dir.mkdir(parents=True, exist_ok=True)
        chosen = [p for p in self.partitions if names is None or p["name"] in names]
        missing = sorted(set(names or []) - {p["name"] for p in self.partitions})
        total = sum(p["size"] for p in chosen) or 1
        done = 0
        results = []
        bs = self.block_size
        with open(self.path, "rb") as fh:
            for part in chosen:
                dest = out_dir / f"{part['name']}.img"
                with open(dest, "wb") as out:
                    for op in part["operations"]:
                        if op["type"] in (6, 7):  # ZERO / DISCARD
                            for start, num in op["dst_extents"]:
                                out.seek(start * bs)
                                out.write(bytes(num * bs))
                            continue
                        fh.seek(self.data_offset + op["data_offset"])
                        data = self._decode(op, fh.read(op["data_length"]))
                        pos = 0
                        for start, num in op["dst_extents"]:
                            out.seek(start * bs)
                            out.write(data[pos : pos + num * bs])
                            pos += num * bs
                        done += len(data)
                        if progress:
                            progress(min(1.0, done / total))
                    out.truncate(part["size"])
                digest = hashlib.sha256()
                with open(dest, "rb") as check:
                    for block in iter(lambda: check.read(8 << 20), b""):
                        digest.update(block)
                results.append(
                    {
                        "name": part["name"],
                        "file": str(dest),
                        "size": part["size"],
                        "sha256_verified": digest.hexdigest() == part["sha256"] if part["sha256"] else None,
                    }
                )
        return {"extracted": results, "missing": missing}
