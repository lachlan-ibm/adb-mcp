"""Android boot.img / init_boot.img (header v0-v4) and vendor_boot.img (v3-v4): parse, unpack, repack.

Layouts follow AOSP system/tools/mkbootimg (bootimg.h, mkbootimg.py, unpack_bootimg.py).
`unpack()` writes components plus an editable header.json; `repack()` rebuilds an image from that
directory. An unmodified unpack/repack round trip reproduces the original image bytes.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
from pathlib import Path

from . import compression, cpio

BOOT_MAGIC = b"ANDROID!"
VENDOR_MAGIC = b"VNDRBOOT"
MTK_MAGIC = 0x58881688
HEADER_FILE = "header.json"
V3_PAGE = 4096
RAMDISK_TYPES = {0: "none", 1: "platform", 2: "recovery", 3: "dlkm"}


def _pages(size: int, page: int) -> int:
    return (size + page - 1) // page


def _padded(size: int, page: int) -> int:
    return _pages(size, page) * page


def _pad(blob: bytes, page: int) -> bytes:
    return blob + b"\0" * (_padded(len(blob), page) - len(blob))


def _cstr(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("utf-8", "replace")


def _sha(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def decode_os_version(raw: int) -> tuple[str, str]:
    version, patch = raw >> 11, raw & 0x7FF
    a, b, c = (version >> 14) & 0x7F, (version >> 7) & 0x7F, version & 0x7F
    return f"{a}.{b}.{c}", f"{(patch >> 4) + 2000:04d}-{patch & 0xF:02d}"


def encode_os_version(version: str, patch: str) -> int:
    a, b, c = ([int(x) for x in version.split(".") if x != ""] + [0, 0, 0])[:3]
    year, month = (int(x) for x in patch.split("-")[:2])
    ver = ((a & 0x7F) << 14) | ((b & 0x7F) << 7) | (c & 0x7F)
    return (ver << 11) | (((year - 2000) & 0x7F) << 4) | (month & 0xF)


# ---------------------------------------------------------------------------------------- parsing


def parse_boot_header(buf: bytes) -> dict:
    if buf[:8] != BOOT_MAGIC:
        raise ValueError("not an Android boot image (no ANDROID! magic)")
    raw_version = struct.unpack_from("<I", buf, 40)[0]
    version = raw_version if raw_version <= 4 else 0
    h: dict = {"kind": "boot", "header_version": version, "header_version_field": raw_version}
    if raw_version > 4:
        h["note"] = f"nonstandard header_version field {raw_version:#x}; parsed as v0"
    if version >= 3:
        kernel_size, ramdisk_size, os_raw, header_size = struct.unpack_from("<4I", buf, 8)
        h.update(
            page_size=V3_PAGE,
            kernel_size=kernel_size,
            ramdisk_size=ramdisk_size,
            header_size=header_size,
            cmdline=_cstr(buf[44 : 44 + 1536]),
            signature_size=struct.unpack_from("<I", buf, 1580)[0] if version >= 4 else 0,
        )
    else:
        (
            kernel_size,
            kernel_addr,
            ramdisk_size,
            ramdisk_addr,
            second_size,
            second_addr,
            tags_addr,
            page_size,
            _hv,
            os_raw,
        ) = struct.unpack_from("<10I", buf, 8)
        if page_size not in (2048, 4096, 8192, 16384, 32768, 65536, 131072):
            raise ValueError(f"implausible boot image page size {page_size}")
        h.update(
            page_size=page_size,
            kernel_size=kernel_size,
            kernel_addr=kernel_addr,
            ramdisk_size=ramdisk_size,
            ramdisk_addr=ramdisk_addr,
            second_size=second_size,
            second_addr=second_addr,
            tags_addr=tags_addr,
            name=_cstr(buf[48:64]),
            cmdline=_cstr(buf[64:576]) + _cstr(buf[608:1632]),
            id=buf[576:608].hex(),
        )
        if version >= 1:
            rd_size, rd_offset, header_size = struct.unpack_from("<IQI", buf, 1632)
            h.update(recovery_dtbo_size=rd_size, recovery_dtbo_offset=rd_offset, header_size=header_size)
        if version >= 2:
            dtb_size, dtb_addr = struct.unpack_from("<IQ", buf, 1648)
            h.update(dtb_size=dtb_size, dtb_addr=dtb_addr)
    h["os_version_raw"] = os_raw
    h["os_version"], h["os_patch_level"] = decode_os_version(os_raw)
    return h


def boot_layout(h: dict) -> tuple[list[tuple[str, int, int]], int]:
    """Component (name, offset, size) list and the total image size."""
    page = h["page_size"]
    if h["header_version"] >= 3:
        offset = V3_PAGE
        comps = [("kernel", h["kernel_size"]), ("ramdisk", h["ramdisk_size"])]
        if h["header_version"] >= 4:
            comps.append(("boot_signature", h["signature_size"]))
    else:
        offset = page
        comps = [("kernel", h["kernel_size"]), ("ramdisk", h["ramdisk_size"]), ("second", h["second_size"])]
        if h["header_version"] >= 1:
            comps.append(("recovery_dtbo", h["recovery_dtbo_size"]))
        if h["header_version"] >= 2:
            comps.append(("dtb", h["dtb_size"]))
    layout = []
    for name, size in comps:
        layout.append((name, offset, size))
        offset += _padded(size, page)
    return layout, offset


def parse_vendor_header(buf: bytes) -> dict:
    if buf[:8] != VENDOR_MAGIC:
        raise ValueError("not a vendor_boot image (no VNDRBOOT magic)")
    version, page, kernel_addr, ramdisk_addr, vr_size = struct.unpack_from("<5I", buf, 8)
    header_size, dtb_size = struct.unpack_from("<2I", buf, 2096)
    h: dict = {
        "kind": "vendor_boot",
        "header_version": version,
        "page_size": page,
        "kernel_addr": kernel_addr,
        "ramdisk_addr": ramdisk_addr,
        "vendor_ramdisk_size": vr_size,
        "cmdline": _cstr(buf[28 : 28 + 2048]),
        "tags_addr": struct.unpack_from("<I", buf, 2076)[0],
        "name": _cstr(buf[2080:2096]),
        "header_size": header_size,
        "dtb_size": dtb_size,
        "dtb_addr": struct.unpack_from("<Q", buf, 2104)[0],
    }
    if version >= 4:
        table_size, entry_num, entry_size, bootconfig_size = struct.unpack_from("<4I", buf, 2112)
        h.update(
            vendor_ramdisk_table_size=table_size,
            vendor_ramdisk_table_entry_num=entry_num,
            vendor_ramdisk_table_entry_size=entry_size,
            bootconfig_size=bootconfig_size,
        )
    return h


def vendor_layout(h: dict) -> dict[str, tuple[int, int]]:
    page = h["page_size"]
    offset = page * _pages(h["header_size"], page)
    out = {}
    sections = [("vendor_ramdisk", h["vendor_ramdisk_size"]), ("dtb", h["dtb_size"])]
    if h["header_version"] >= 4:
        sections += [("vendor_ramdisk_table", h["vendor_ramdisk_table_size"]), ("bootconfig", h["bootconfig_size"])]
    for name, size in sections:
        out[name] = (offset, size)
        offset += _padded(size, page)
    out["_end"] = (offset, 0)
    return out


def parse_vendor_table(buf: bytes, h: dict, table_offset: int) -> list[dict]:
    entries = []
    size = h["vendor_ramdisk_table_entry_size"]
    for k in range(h["vendor_ramdisk_table_entry_num"]):
        raw = buf[table_offset + k * size : table_offset + (k + 1) * size]
        rd_size, rd_offset, rd_type = struct.unpack_from("<3I", raw, 0)
        entries.append(
            {
                "size": rd_size,
                "offset": rd_offset,
                "type": rd_type,
                "type_name": RAMDISK_TYPES.get(rd_type, str(rd_type)),
                "name": _cstr(raw[12:44]),
                "board_id": list(struct.unpack_from("<16I", raw, 44)),
            }
        )
    return entries


# ---------------------------------------------------------------------------------------- inspection


def kernel_info(blob: bytes) -> dict:
    info: dict = {}
    fmt = compression.detect(blob)
    raw = blob
    try:
        if fmt == "gzip":
            raw, trailing = compression.gunzip_members(blob)
            if trailing:
                info["appended_data_bytes"] = trailing
                if b"\xd0\x0d\xfe\xed" in blob[-trailing:][:8]:
                    info["appended_dtb"] = True
        elif fmt not in ("none", "unknown"):
            raw = compression.decompress(blob, fmt)
    except Exception as exc:  # noqa: BLE001 - informational only
        info["note"] = f"could not decompress kernel: {exc}"
    info["compression"] = "none" if fmt == "unknown" else fmt
    if raw[0x38:0x3C] == b"ARM\x64":
        info["arch"] = "arm64 (Image)"
    elif len(raw) > 0x28 and struct.unpack_from("<I", raw, 0x24)[0] == 0x016F2818:
        info["arch"] = "arm (zImage, self-decompressing)"
    elif raw[:4] == b"\x7fELF":
        info["arch"] = "ELF"
    m = re.search(rb"Linux version (\S+) \(([^)]{0,200})\)", raw)
    if m:
        end = raw.find(b"\n", m.start())
        info["linux_version"] = m.group(1).decode(errors="replace")
        info["banner"] = raw[m.start() : end if 0 < end - m.start() < 400 else m.start() + 400].decode(errors="replace").strip()
    return info


def _strip_mtk(blob: bytes) -> tuple[bytes, bytes | None]:
    if len(blob) >= 512 and struct.unpack_from("<I", blob, 0)[0] == MTK_MAGIC:
        size = struct.unpack_from("<I", blob, 4)[0]
        return blob[512 : 512 + size], blob[:512]
    return blob, None


def _notable(manifest: list[dict]) -> list[str]:
    names = [r["path"] for r in manifest if r.get("type") in ("file", "symlink")]
    pattern = re.compile(r"(^|/)(init(\.[\w.-]+)?\.rc|init|fstab\.[\w.-]+|ueventd[\w.-]*\.rc|default\.prop|prop\.default|.*sepolicy.*|.*\.ko)$")
    picked = [n for n in names if pattern.search(n)]
    return picked[:40]


def _unpack_ramdisk(blob: bytes, out_dir: Path, stem: str) -> dict:
    """Write `<stem>.img` (stored bytes) and, when decodable, `<stem>/` + `<stem>_manifest.json`."""
    (out_dir / f"{stem}.img").write_bytes(blob)
    info: dict = {"file": f"{stem}.img", "size": len(blob), "sha256": _sha(blob)}
    payload, mtk = _strip_mtk(blob)
    if mtk:
        info["mtk_header"] = _cstr(mtk[8:40])
    fmt = compression.detect(payload)
    info["compression"] = fmt
    if fmt == "unknown":
        info["note"] = "unrecognised ramdisk format; left as-is in the .img file"
        return info
    try:
        raw = compression.decompress(payload, fmt)
        entries = cpio.parse(raw)
    except Exception as exc:  # noqa: BLE001
        info["note"] = f"could not decode ramdisk: {exc}"
        return info
    manifest = cpio.extract(entries, out_dir / stem)
    (out_dir / f"{stem}_manifest.json").write_text(
        json.dumps({"compression": fmt, "mtk_header": mtk.hex() if mtk else None, "entries": manifest}, indent=1)
    )
    info.update(
        dir=f"{stem}/",
        uncompressed_size=len(raw),
        entries=len(manifest),
        notable_files=_notable(manifest),
        not_materialized=[r["path"] for r in manifest if not r.get("materialized") and not r.get("skipped")][:20],
    )
    return info


# ---------------------------------------------------------------------------------------- unpack


def unpack(path: Path, out_dir: Path) -> dict:
    data = path.read_bytes()
    if data[:8] == VENDOR_MAGIC:
        return _unpack_vendor(path, data, out_dir)
    h = parse_boot_header(data)
    layout, end = boot_layout(h)
    out_dir.mkdir(parents=True, exist_ok=True)
    components: dict = {}
    for name, offset, size in layout:
        if size == 0:
            continue
        blob = data[offset : offset + size]
        if len(blob) < size:
            raise ValueError(f"image is truncated: {name} needs {size} bytes at offset {offset}")
        if name == "ramdisk":
            components[name] = _unpack_ramdisk(blob, out_dir, "ramdisk")
            continue
        (out_dir / name).write_bytes(blob)
        components[name] = {"file": name, "size": size, "sha256": _sha(blob)}
        if name == "kernel":
            components[name].update(kernel_info(blob))
    meta = {
        "kind": "boot",
        "header": h,
        "components": components,
        "source": {"path": str(path), "file_size": len(data), "image_size": end, "trailing_bytes": max(0, len(data) - end)},
    }
    (out_dir / HEADER_FILE).write_text(json.dumps(meta, indent=2))
    return meta


def _unpack_vendor(path: Path, data: bytes, out_dir: Path) -> dict:
    h = parse_vendor_header(data)
    sections = vendor_layout(h)
    out_dir.mkdir(parents=True, exist_ok=True)
    vr_off, vr_size = sections["vendor_ramdisk"]
    vendor_ramdisk = data[vr_off : vr_off + vr_size]
    fragments = []
    if h["header_version"] >= 4 and h.get("vendor_ramdisk_table_entry_num"):
        table = parse_vendor_table(data, h, sections["vendor_ramdisk_table"][0])
        for k, entry in enumerate(table):
            stem = f"vendor_ramdisk_{k:02d}"
            blob = vendor_ramdisk[entry["offset"] : entry["offset"] + entry["size"]]
            fragments.append({**entry, "stem": stem, **_unpack_ramdisk(blob, out_dir, stem)})
    else:
        fragments.append({"stem": "vendor_ramdisk", **_unpack_ramdisk(vendor_ramdisk, out_dir, "vendor_ramdisk")})
    components: dict = {}
    for name in ("dtb", "bootconfig"):
        if name in sections and sections[name][1]:
            off, size = sections[name]
            blob = data[off : off + size]
            (out_dir / name).write_bytes(blob)
            components[name] = {"file": name, "size": size, "sha256": _sha(blob)}
    meta = {
        "kind": "vendor_boot",
        "header": h,
        "fragments": fragments,
        "components": components,
        "source": {
            "path": str(path),
            "file_size": len(data),
            "image_size": sections["_end"][0],
            "trailing_bytes": max(0, len(data) - sections["_end"][0]),
        },
    }
    (out_dir / HEADER_FILE).write_text(json.dumps(meta, indent=2))
    return meta


# ---------------------------------------------------------------------------------------- repack


def _build_ramdisk(src: Path, stem: str, original: dict, override: str | None) -> tuple[bytes, dict]:
    img, folder, manifest_file = src / f"{stem}.img", src / stem, src / f"{stem}_manifest.json"
    if folder.is_dir() and manifest_file.exists():
        manifest = json.loads(manifest_file.read_text())
        entries, changes = cpio.collect(folder, manifest["entries"])
        fmt = override or manifest["compression"]
        if not any(changes.values()) and fmt == manifest["compression"] and img.exists():
            blob = img.read_bytes()
            replaced = _sha(blob) != original.get("sha256")
            return blob, {"source": f"{stem}.img" + (" (replaced by user)" if replaced else " (unchanged)")}
        payload = compression.compress(cpio.build(entries), fmt)
        if manifest.get("mtk_header"):
            header = bytearray.fromhex(manifest["mtk_header"])
            struct.pack_into("<I", header, 4, len(payload))
            payload = bytes(header) + payload
        summary = {k: v[:30] for k, v in changes.items() if v}
        return payload, {"source": f"{stem}/ (rebuilt)", "compression": fmt, "changes": summary}
    if img.exists():
        return img.read_bytes(), {"source": f"{stem}.img"}
    return b"", {"source": "none"}


def _read(src: Path, name: str) -> bytes:
    path = src / name
    return path.read_bytes() if path.exists() else b""


def _apply_overrides(h: dict, cmdline: str | None, os_version: str | None, os_patch_level: str | None) -> None:
    if cmdline is not None:
        h["cmdline"] = cmdline
    if os_version is not None:
        h["os_version"] = os_version
    if os_patch_level is not None:
        h["os_patch_level"] = os_patch_level


def _os_raw(h: dict) -> int:
    decoded = decode_os_version(h["os_version_raw"])
    if (h["os_version"], h["os_patch_level"]) == decoded:
        return h["os_version_raw"]
    return encode_os_version(h["os_version"], h["os_patch_level"])


def repack(
    src: Path,
    out_path: Path,
    *,
    ramdisk_compression: str | None = None,
    cmdline: str | None = None,
    os_version: str | None = None,
    os_patch_level: str | None = None,
) -> dict:
    meta = json.loads((src / HEADER_FILE).read_text())
    h = dict(meta["header"])
    _apply_overrides(h, cmdline, os_version, os_patch_level)
    if meta["kind"] == "vendor_boot":
        image, report = _repack_vendor(src, meta, h, ramdisk_compression)
    else:
        image, report = _repack_boot(src, meta, h, ramdisk_compression)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(image)
    source = meta.get("source", {})
    result = {
        "output": str(out_path),
        "size": len(image),
        "sha256": _sha(image),
        "header_version": h["header_version"],
        "ramdisk": report,
        "warnings": [],
    }
    if source.get("image_size") and len(image) == source["image_size"] and source.get("path"):
        try:
            original = Path(source["path"]).read_bytes()[: source["image_size"]]
            result["identical_to_source"] = original == image
        except OSError:
            pass
    if source.get("trailing_bytes") and len(image) > source.get("file_size", 0):
        result["warnings"].append(
            f"New image ({len(image)} bytes) is larger than the source file ({source['file_size']} bytes); if the "
            "source was a full partition dump it will not fit. Use a stronger ramdisk compression or trim files."
        )
    result["warnings"].append(
        "The image is not AVB-signed. It boots only with an unlocked bootloader (expect the orange-state warning), "
        "or after re-signing with your own key via avbtool add_hash_footer. Test it first with fastboot_boot."
    )
    return result


def _repack_boot(src: Path, meta: dict, h: dict, override: str | None) -> tuple[bytes, dict]:
    version = h["header_version"]
    page = h["page_size"]
    kernel = _read(src, "kernel")
    ramdisk, report = _build_ramdisk(src, "ramdisk", meta["components"].get("ramdisk", {}), override)
    cmd = h["cmdline"].encode()
    os_raw = _os_raw(h)
    if version >= 3:
        if len(cmd) > 1535:
            raise ValueError("cmdline is too long for a v3/v4 header (max 1535 bytes)")
        signature = _read(src, "boot_signature") if version >= 4 else b""
        header = bytearray(V3_PAGE)
        struct.pack_into("<8s4I", header, 0, BOOT_MAGIC, len(kernel), len(ramdisk), os_raw, 1584 if version >= 4 else 1580)
        struct.pack_into("<I", header, 40, h.get("header_version_field", version))
        header[44 : 44 + len(cmd)] = cmd
        if version >= 4:
            struct.pack_into("<I", header, 1580, len(signature))
        image = bytes(header) + _pad(kernel, V3_PAGE) + _pad(ramdisk, V3_PAGE) + (_pad(signature, V3_PAGE) if version >= 4 else b"")
        return image, report
    if len(cmd) > 511 + 1023:
        raise ValueError("cmdline is too long (max 1534 bytes for v0-v2 headers)")
    second = _read(src, "second")
    recovery_dtbo = _read(src, "recovery_dtbo") if version >= 1 else b""
    dtb = _read(src, "dtb") if version >= 2 else b""
    blobs = [kernel, ramdisk, second] + ([recovery_dtbo] if version >= 1 else []) + ([dtb] if version >= 2 else [])
    header = bytearray(page)
    struct.pack_into(
        "<8s10I",
        header,
        0,
        BOOT_MAGIC,
        len(kernel),
        h["kernel_addr"],
        len(ramdisk),
        h["ramdisk_addr"],
        len(second),
        h["second_addr"],
        h["tags_addr"],
        page,
        h.get("header_version_field", version),
        os_raw,
    )
    name = h.get("name", "").encode()[:15]
    header[48 : 48 + len(name)] = name
    header[64 : 64 + min(len(cmd), 511)] = cmd[:511]
    sha = hashlib.sha1()
    for blob in blobs:
        sha.update(blob)
        sha.update(struct.pack("<I", len(blob)))
    header[576:608] = sha.digest().ljust(32, b"\0")
    header[608 : 608 + len(cmd[511:])] = cmd[511:]
    if version >= 1:
        rd_offset = page * (1 + _pages(len(kernel), page) + _pages(len(ramdisk), page) + _pages(len(second), page)) if recovery_dtbo else 0
        struct.pack_into("<IQI", header, 1632, len(recovery_dtbo), rd_offset, 1648 if version == 1 else 1660)
    if version >= 2:
        struct.pack_into("<IQ", header, 1648, len(dtb), h.get("dtb_addr", 0))
    return bytes(header) + b"".join(_pad(b, page) for b in blobs), report


def _repack_vendor(src: Path, meta: dict, h: dict, override: str | None) -> tuple[bytes, dict]:
    version, page = h["header_version"], h["page_size"]
    reports, blobs = {}, []
    for frag in meta["fragments"]:
        blob, rep = _build_ramdisk(src, frag["stem"], frag, override)
        blobs.append(blob)
        reports[frag["stem"]] = rep
    vendor_ramdisk = b"".join(blobs)
    dtb = _read(src, "dtb")
    cmd = h["cmdline"].encode()
    if len(cmd) > 2047:
        raise ValueError("vendor cmdline is too long (max 2047 bytes)")
    header = bytearray(page * _pages(h["header_size"], page))
    struct.pack_into("<8s5I", header, 0, VENDOR_MAGIC, version, page, h["kernel_addr"], h["ramdisk_addr"], len(vendor_ramdisk))
    header[28 : 28 + len(cmd)] = cmd
    struct.pack_into("<I", header, 2076, h["tags_addr"])
    name = h.get("name", "").encode()[:15]
    header[2080 : 2080 + len(name)] = name
    struct.pack_into("<2IQ", header, 2096, h["header_size"], len(dtb), h["dtb_addr"])
    image = bytes(header) + _pad(vendor_ramdisk, page) + _pad(dtb, page)
    if version >= 4:
        entry_size = h["vendor_ramdisk_table_entry_size"] or 108
        table = bytearray()
        offset = 0
        for frag, blob in zip(meta["fragments"], blobs, strict=True):
            entry = struct.pack(
                "<3I32s16I",
                len(blob),
                offset,
                frag.get("type", 1),
                frag.get("name", "").encode()[:31],
                *(frag.get("board_id") or [0] * 16),
            )
            table += entry.ljust(entry_size, b"\0")
            offset += len(blob)
        bootconfig = _read(src, "bootconfig")
        struct.pack_into("<4I", header, 2112, len(table), len(blobs), entry_size, len(bootconfig))
        image = bytes(header) + _pad(vendor_ramdisk, page) + _pad(dtb, page) + _pad(bytes(table), page) + _pad(bootconfig, page)
    return image, reports
