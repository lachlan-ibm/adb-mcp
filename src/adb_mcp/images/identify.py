"""Identify a firmware image or blob by its structure and summarise what is inside."""

from __future__ import annotations

import re
import struct
import time
import zipfile
from pathlib import Path

from ..util import entropy, human, sha256_file
from . import avb, bootimg, compression, cpio, fdt, lp, payload, sparse

ELF_MACHINES = {3: "x86", 40: "ARM", 62: "x86-64", 164: "Qualcomm Hexagon (QDSP6)", 183: "AArch64", 243: "RISC-V"}
LP_GEOMETRY_OFFSET = 4096


def _u32(buf: bytes, off: int, fmt: str = "<I") -> int:
    return struct.unpack_from(fmt, buf, off)[0] if len(buf) >= off + 4 else -1


def _strings(buf: bytes, limit: int = 12) -> list[str]:
    return [m.decode(errors="replace") for m in re.findall(rb"[\x20-\x7e]{8,}", buf)[:limit]]


def classify(head: bytes) -> str:
    """Cheap type detection from the first 64 KiB."""
    if head[:8] == bootimg.BOOT_MAGIC:
        return "boot"
    if head[:8] == bootimg.VENDOR_MAGIC:
        return "vendor_boot"
    if head[:4] == avb.VBMETA_MAGIC:
        return "vbmeta"
    if _u32(head, 0) == sparse.SPARSE_MAGIC:
        return "sparse"
    if _u32(head, LP_GEOMETRY_OFFSET) == lp.GEOMETRY_MAGIC:
        return "super"
    if head[:4] == payload.MAGIC:
        return "payload"
    if head[:4] == b"PK\x03\x04":
        return "zip"
    if head[1080:1082] == b"\x53\xef":
        return "ext4"
    if _u32(head, 1024) == 0xE0F5E1E2:
        return "erofs"
    if _u32(head, 1024) == 0xF2F52010:
        return "f2fs"
    if head[:4] == b"hsqs":
        return "squashfs"
    if _u32(head, 0, ">I") == fdt.DTBO_MAGIC:
        return "dtbo"
    if _u32(head, 0, ">I") == fdt.FDT_MAGIC:
        return "dtb"
    if head[:4] == b"\x7fELF":
        return "elf"
    if _u32(head, 0) == bootimg.MTK_MAGIC:
        return "mtk"
    if head[257:262] == b"ustar":
        return "tar"
    fmt = compression.detect(head)
    if fmt == "none":
        return "cpio"
    if fmt != "unknown":
        return "compressed"
    return "unknown"


def _boot_details(data: bytes) -> dict:
    h = bootimg.parse_boot_header(data)
    layout, end = bootimg.boot_layout(h)
    details: dict = {
        "header_version": h["header_version"],
        "os_version": h["os_version"],
        "os_patch_level": h["os_patch_level"],
        "cmdline": h["cmdline"],
        "page_size": h["page_size"],
        "components": {name: size for name, _off, size in layout if size},
        "image_size": end,
    }
    for name, off, size in layout:
        blob = data[off : off + size]
        if name == "kernel" and size:
            details["kernel"] = bootimg.kernel_info(blob)
        elif name == "ramdisk":
            if not size:
                details["ramdisk"] = "none (on Android 13+ GKI devices the generic ramdisk lives in init_boot)"
            else:
                inner, mtk = bootimg._strip_mtk(blob)
                fmt = compression.detect(inner)
                rd = {"compression": fmt, **({"mtk_header": True} if mtk else {})}
                try:
                    rd["entries"] = len(cpio.parse(compression.decompress(inner, fmt)))
                except Exception as exc:  # noqa: BLE001
                    rd["note"] = f"not decodable: {exc}"
                details["ramdisk"] = rd
        elif name == "dtb" and size:
            details["dtb"] = fdt.scan_dtbs(blob)
    return details


def _vendor_details(data: bytes) -> dict:
    h = bootimg.parse_vendor_header(data)
    sections = bootimg.vendor_layout(h)
    details = {k: h[k] for k in ("header_version", "page_size", "cmdline", "vendor_ramdisk_size", "dtb_size")}
    if h["header_version"] >= 4:
        details["ramdisk_table"] = [
            {k: e[k] for k in ("name", "type_name", "size")}
            for e in bootimg.parse_vendor_table(data, h, sections["vendor_ramdisk_table"][0])
        ]
    if h["dtb_size"]:
        off, size = sections["dtb"]
        details["dtb"] = fdt.scan_dtbs(data[off : off + size])
    return details


def _ext4(head: bytes) -> dict:
    sb = head[1024:2048]
    blocks_lo, log_bs = struct.unpack_from("<I", sb, 4)[0], struct.unpack_from("<I", sb, 24)[0]
    block_size = 1024 << log_bs
    return {
        "block_size": block_size,
        "filesystem_size": blocks_lo * block_size,
        "volume_name": sb[120:136].split(b"\0", 1)[0].decode(errors="replace"),
        "last_mounted": sb[136:200].split(b"\0", 1)[0].decode(errors="replace"),
        "extract_with": "debugfs -R 'rdump / OUT' IMG (e2fsprogs), 7z x IMG, or mount -o loop,ro",
    }


def _erofs(head: bytes) -> dict:
    sb = head[1024:1152]
    bits = sb[12]
    blocks = struct.unpack_from("<I", sb, 36)[0]
    built = struct.unpack_from("<Q", sb, 24)[0]
    return {
        "block_size": 1 << bits,
        "filesystem_size": blocks << bits,
        "volume_name": sb[64:80].split(b"\0", 1)[0].decode(errors="replace"),
        "build_time": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(built)) if built else None,
        "extract_with": "fsck.erofs --extract=OUT IMG (erofs-utils >= 1.6), or 7z x IMG",
    }


def _elf(head: bytes) -> dict:
    cls = {1: "32-bit", 2: "64-bit"}.get(head[4], "?")
    endian = "<" if head[5] == 1 else ">"
    etype, machine = struct.unpack_from(endian + "HH", head, 16)
    return {
        "class": cls,
        "machine": ELF_MACHINES.get(machine, str(machine)),
        "elf_type": {1: "relocatable", 2: "executable", 3: "shared object", 4: "core"}.get(etype, str(etype)),
        "hint": "Qualcomm firmware (modem/adsp/tz/xbl) is usually ELF with a hash segment; inspect with readelf -l",
    }


def _zip(path: Path) -> dict:
    with zipfile.ZipFile(path) as zf:
        names = zf.namelist()
        details: dict = {"entries": len(names), "first_entries": names[:40]}
        if "payload.bin" in names:
            details["kind"] = "A/B OTA package"
            details["payload"] = payload.Payload(path).summary()
            if "META-INF/com/android/metadata" in names:
                meta = zf.read("META-INF/com/android/metadata").decode(errors="replace")
                details["ota_metadata"] = dict(line.split("=", 1) for line in meta.splitlines() if "=" in line)
        else:
            images = [n for n in names if n.endswith(".img")]
            nested = [n for n in names if n.endswith(".zip")]
            if images or nested:
                details["kind"] = "factory/firmware archive"
                details["images"] = images[:60]
                details["nested_zips"] = nested
            if any(n.startswith("META-INF/com/google/android/update") for n in names):
                details["kind"] = "recovery-flashable zip (updater-script)"
    return details


def info(path: Path, *, verify_hashes: bool = False, hash_file: bool | None = None) -> dict:
    size = path.stat().st_size
    out: dict = {"path": str(path), "size": size, "size_human": human(size)}
    if hash_file if hash_file is not None else size <= 1 << 30:
        out["sha256"] = sha256_file(path)
    with open(path, "rb") as fh:
        head = fh.read(1 << 16)
    kind = classify(head)
    out["type"] = kind
    out["entropy_bits_per_byte"] = round(entropy(head), 2)
    try:
        if kind == "boot":
            out["type"] = "android boot image"
            out.update(_boot_details(path.read_bytes()))
        elif kind == "vendor_boot":
            out["type"] = "android vendor_boot image"
            out.update(_vendor_details(path.read_bytes()))
        elif kind == "sparse":
            with open(path, "rb") as fh:
                out["sparse"] = sparse.read_header(fh)
            out["hint"] = "convert with image_unpack (sparse -> raw, then super/ext4 handling)"
        elif kind == "super":
            with open(path, "rb") as fh:
                meta = lp.read_metadata(fh)
            meta["partitions"] = [{k: p[k] for k in ("name", "size", "group", "attributes")} for p in meta["partitions"]]
            out["super"] = meta
        elif kind == "payload":
            out["payload"] = payload.Payload(path).summary()
        elif kind == "zip":
            out.update(_zip(path))
        elif kind == "ext4":
            out["ext4"] = _ext4(head)
        elif kind == "erofs":
            out["erofs"] = _erofs(head)
        elif kind == "dtbo":
            out["dtbo_entries"] = fdt.dtbo_entries(path.read_bytes())
        elif kind == "dtb":
            out["dtbs"] = fdt.scan_dtbs(path.read_bytes())
        elif kind == "elf":
            out["elf"] = _elf(head)
        elif kind == "mtk":
            out["mtk_header_name"] = head[8:40].split(b"\0", 1)[0].decode(errors="replace")
        elif kind in ("cpio", "compressed") and size <= 256 << 20:
            fmt = compression.detect(head)
            out["compression"] = fmt
            try:
                inner = compression.decompress(path.read_bytes(), fmt)
                if compression.detect(inner) == "none":
                    out["cpio_entries"] = len(cpio.parse(inner))
                else:
                    out["inner_type"] = classify(inner[: 1 << 16])
            except Exception as exc:  # noqa: BLE001
                out["note"] = f"could not decompress: {exc}"
        elif kind == "unknown":
            stripped = head.strip(b"\0")
            if not stripped:
                out["type"] = "empty (first 64 KiB are zero)"
            elif not head.strip(b"\xff"):
                out["type"] = "erased flash (first 64 KiB are 0xFF)"
            else:
                printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in head) / max(1, len(head))
                if printable > 0.95:
                    out["type"] = "text"
                    out["preview"] = head[:1500].decode(errors="replace")
                else:
                    out["strings_sample"] = _strings(head)
                    if out["entropy_bits_per_byte"] > 7.9:
                        out["hint"] = "near-random data: compressed or encrypted"
    except Exception as exc:  # noqa: BLE001 - keep whatever was identified
        out["parse_error"] = f"{type(exc).__name__}: {exc}"
    try:
        vbmeta = avb.read(path)
    except Exception as exc:  # noqa: BLE001
        vbmeta = None
        out["avb_error"] = str(exc)
    if vbmeta:
        out["avb"] = vbmeta
        if verify_hashes:
            out["avb_verification"] = avb.verify_hashes(path, vbmeta)
    return out
