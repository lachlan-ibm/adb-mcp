"""Independent builders for test firmware images.

Written in the sequential style of AOSP mkbootimg.py / avbtool / liblp / update_engine rather than reusing the
package's own writers, so a misunderstanding of a format shows up as a test failure instead of agreeing with itself.
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import lzma
import struct
import zipfile

PAGE = 4096


def pad(blob: bytes, page: int = PAGE) -> bytes:
    return blob + b"\0" * (-len(blob) % page)


def os_version(major: int, minor: int, patch: int, year: int, month: int) -> int:
    return ((major << 14 | minor << 7 | patch) << 11) | ((year - 2000) << 4 | month)


# ----------------------------------------------------------------------------------- cpio / ramdisk


def cpio_entry(name: str, mode: int, data: bytes = b"", ino: int = 1, rdev: tuple[int, int] = (0, 0)) -> bytes:
    n = name.encode() + b"\0"
    head = "070701" + "".join(
        f"{v:08x}" for v in (ino, mode, 0, 0, 1, 0, len(data), 0, 0, rdev[0], rdev[1], len(n), 0)
    )
    out = head.encode() + n
    out += b"\0" * (-len(out) % 4)
    out += data
    out += b"\0" * (-len(out) % 4)
    return out


def cpio_archive(entries: list[tuple]) -> bytes:
    body = b"".join(cpio_entry(*e, ino=i + 1) if len(e) < 4 else cpio_entry(e[0], e[1], e[2], i + 1, e[3]) for i, e in enumerate(entries))
    return body + cpio_entry("TRAILER!!!", 0, ino=0)


SAMPLE_RAMDISK = [
    ("first_stage_ramdisk", 0o040755),
    ("first_stage_ramdisk/fstab.fake", 0o100640, b"/dev/block/by-name/metadata /metadata ext4 noatime wait,formattable,first_stage_mount\n"),
    ("init", 0o100750, b"\x7fELF fake init " * 64),
    ("system", 0o040755),
    ("system/bin", 0o040755),
    ("system/bin/sh", 0o120777, b"toybox"),
    ("system/etc", 0o040755),
    ("system/etc/init.rc", 0o100644, b"on early-init\n    start ueventd\n" * 20),
    ("dev", 0o040755),
    ("dev/console", 0o020600, b"", (5, 1)),
]


# ----------------------------------------------------------------------------------- boot images


def mkbootimg(
    version: int,
    *,
    kernel: bytes = b"",
    ramdisk: bytes = b"",
    second: bytes = b"",
    recovery_dtbo: bytes = b"",
    dtb: bytes = b"",
    cmdline: str = "",
    pagesize: int = 2048,
    board: str = "",
    signature: bytes = b"",
    osv: int = os_version(14, 0, 0, 2024, 6),
) -> bytes:
    out = io.BytesIO()
    if version >= 3:
        out.write(b"ANDROID!")
        out.write(struct.pack("<I", len(kernel)))
        out.write(struct.pack("<I", len(ramdisk)))
        out.write(struct.pack("<I", osv))
        out.write(struct.pack("<I", 1584 if version >= 4 else 1580))
        out.write(struct.pack("<4I", 0, 0, 0, 0))
        out.write(struct.pack("<I", version))
        out.write(cmdline.encode().ljust(1536, b"\0"))
        if version >= 4:
            out.write(struct.pack("<I", len(signature)))
        page = PAGE
        blobs = [kernel, ramdisk] + ([signature] if version >= 4 else [])
    else:
        base = 0x10000000
        out.write(b"ANDROID!")
        out.write(struct.pack("<10I", len(kernel), base + 0x8000, len(ramdisk), base + 0x01000000, len(second), base + 0x00F00000, base + 0x100, pagesize, version, osv))
        out.write(board.encode().ljust(16, b"\0"))
        out.write(cmdline.encode()[:511].ljust(512, b"\0"))
        sha = hashlib.sha1()
        parts = [kernel, ramdisk, second] + ([recovery_dtbo] if version > 0 else []) + ([dtb] if version > 1 else [])
        for blob in parts:
            if blob:
                sha.update(blob)
            sha.update(struct.pack("I", len(blob)))
        out.write(sha.digest().ljust(32, b"\0"))
        out.write(cmdline.encode()[511:].ljust(1024, b"\0"))
        if version > 0:
            pages = lambda b: (len(b) + pagesize - 1) // pagesize  # noqa: E731
            offset = pagesize * (1 + pages(kernel) + pages(ramdisk) + pages(second)) if recovery_dtbo else 0
            out.write(struct.pack("<I", len(recovery_dtbo)))
            out.write(struct.pack("<Q", offset))
            out.write(struct.pack("<I", 1648 if version == 1 else 1660))
        if version > 1:
            out.write(struct.pack("<I", len(dtb)))
            out.write(struct.pack("<Q", base + 0x01F00000))
        page = pagesize
        blobs = parts
    image = pad(out.getvalue(), page)
    for blob in blobs:
        image += pad(blob, page)
    return image


def mkvendorboot(fragments: list[tuple[str, int, bytes]], *, dtb: bytes = b"", cmdline: str = "", bootconfig: bytes = b"", version: int = 4, pagesize: int = 4096) -> bytes:
    vendor_ramdisk = b"".join(f[2] for f in fragments)
    out = io.BytesIO()
    out.write(b"VNDRBOOT")
    out.write(struct.pack("<5I", version, pagesize, 0x10008000, 0x11000000, len(vendor_ramdisk)))
    out.write(cmdline.encode().ljust(2048, b"\0"))
    out.write(struct.pack("<I", 0x10000100))
    out.write(b"fakeboard".ljust(16, b"\0"))
    out.write(struct.pack("<I", 2128 if version >= 4 else 2112))
    out.write(struct.pack("<I", len(dtb)))
    out.write(struct.pack("<Q", 0x11F00000))
    table = b""
    if version >= 4:
        offset = 0
        for name, kind, data in fragments:
            table += struct.pack("<3I", len(data), offset, kind) + name.encode().ljust(32, b"\0") + struct.pack("<16I", *([0] * 16))
            offset += len(data)
        out.write(struct.pack("<4I", len(table), len(fragments), 108, len(bootconfig)))
    image = pad(out.getvalue(), pagesize) + pad(vendor_ramdisk, pagesize) + pad(dtb, pagesize)
    if version >= 4:
        image += pad(table, pagesize) + pad(bootconfig, pagesize)
    return image


def fake_kernel(version: str = "6.1.75-android14-11-g1234abcd") -> bytes:
    arm64 = bytearray(0x40)
    arm64[0x38:0x3C] = b"ARM\x64"
    banner = f"Linux version {version} (build-user@build-host) (Android clang version 17.0.2) #1 SMP PREEMPT\n".encode()
    return gzip.compress(bytes(arm64) + b"\0" * 1000 + banner + b"\0" * 5000, mtime=0)


# ----------------------------------------------------------------------------------- device tree


def mkdtb(model: str, compatible: list[str]) -> bytes:
    strings = b"model\0compatible\0"

    def prop(name_off: int, value: bytes) -> bytes:
        return struct.pack(">III", 3, len(value), name_off) + value + b"\0" * (-len(value) % 4)

    structure = struct.pack(">I", 1) + b"\0\0\0\0"
    structure += prop(0, model.encode() + b"\0")
    structure += prop(6, b"".join(c.encode() + b"\0" for c in compatible))
    structure += struct.pack(">II", 2, 9)
    rsvmap = b"\0" * 16
    off_rsv = 40
    off_struct = off_rsv + len(rsvmap)
    off_strings = off_struct + len(structure)
    total = off_strings + len(strings)
    header = struct.pack(">10I", 0xD00DFEED, total, off_struct, off_strings, off_rsv, 17, 16, 0, len(strings), len(structure))
    return header + rsvmap + structure + strings


def mkdtbo(dtbs: list[bytes]) -> bytes:
    header_size, entry_size = 32, 32
    offset = header_size + entry_size * len(dtbs)
    entries, payload = b"", b""
    for i, blob in enumerate(dtbs):
        entries += struct.pack(">8I", len(blob), offset + len(payload), i, 0, 0, 0, 0, 0)
        payload += blob
    total = offset + len(payload)
    return struct.pack(">8I", 0xD7B7AB1E, total, header_size, entry_size, len(dtbs), header_size, 4096, 0) + entries + payload


# ----------------------------------------------------------------------------------- AVB


def _pad8(body: bytes) -> bytes:
    return body + b"\0" * (-len(body) % 8)


def avb_hash_descriptor(partition: str, image: bytes, salt: bytes = bytes(range(32))) -> bytes:
    digest = hashlib.sha256(salt + image).digest()
    body = struct.pack(">Q32sIIII", len(image), b"sha256", len(partition), len(salt), len(digest), 0) + b"\0" * 60
    body = _pad8(body + partition.encode() + salt + digest)
    return struct.pack(">QQ", 2, len(body)) + body


def avb_chain_descriptor(partition: str, location: int, key: bytes) -> bytes:
    body = _pad8(struct.pack(">IIII", location, len(partition), len(key), 0) + b"\0" * 60 + partition.encode() + key)
    return struct.pack(">QQ", 4, len(body)) + body


def avb_property_descriptor(key: str, value: str) -> bytes:
    body = _pad8(struct.pack(">QQ", len(key), len(value)) + key.encode() + b"\0" + value.encode() + b"\0")
    return struct.pack(">QQ", 0, len(body)) + body


def avb_cmdline_descriptor(cmdline: str) -> bytes:
    body = _pad8(struct.pack(">II", 0, len(cmdline)) + cmdline.encode())
    return struct.pack(">QQ", 3, len(body)) + body


def mkvbmeta(descriptors: list[bytes], *, flags: int = 0, rollback: int = 0, key: bytes = b"\x00\x00\x08\x00" + b"K" * 260) -> bytes:
    key_block = key + b"\0" * (-len(key) % 8)
    desc = b"".join(descriptors)
    aux = key_block + desc
    aux += b"\0" * (-len(aux) % 64)
    header = struct.pack(
        ">4sIIQQI" + "Q" * 10 + "QII48s",
        b"AVB0", 1, 0,
        0, len(aux),
        0,
        0, 0, 0, 0,
        0, len(key),
        0, 0,
        len(key_block), len(desc),
        rollback, flags, 0,
        b"avbtool 1.3.0",
    )
    return header.ljust(256, b"\0") + aux


def add_hash_footer(image: bytes, partition: str, partition_size: int) -> bytes:
    vbmeta = mkvbmeta([avb_hash_descriptor(partition, image)])
    vbmeta_offset = len(pad(image))
    out = pad(image) + vbmeta
    out = out.ljust(partition_size - 64, b"\0")
    footer = struct.pack(">4sIIQQQ", b"AVBf", 1, 0, len(image), vbmeta_offset, len(vbmeta)).ljust(64, b"\0")
    return out + footer


# ----------------------------------------------------------------------------------- sparse


def mksparse(raw: bytes, block: int = 4096) -> bytes:
    assert len(raw) % block == 0
    blocks = [raw[i : i + block] for i in range(0, len(raw), block)]
    chunks, i = [], 0
    while i < len(blocks):
        b = blocks[i]
        if b == bytes(block):
            kind = "skip"
        elif b == b[:4] * (block // 4):
            kind = ("fill", b[:4])
        else:
            kind = "raw"
        j = i + 1
        while j < len(blocks):
            nb = blocks[j]
            k2 = "skip" if nb == bytes(block) else (("fill", nb[:4]) if nb == nb[:4] * (block // 4) else "raw")
            if k2 != kind:
                break
            j += 1
        count = j - i
        if kind == "raw":
            data = b"".join(blocks[i:j])
            chunks.append(struct.pack("<HHII", 0xCAC1, 0, count, 12 + len(data)) + data)
        elif kind == "skip":
            chunks.append(struct.pack("<HHII", 0xCAC3, 0, count, 12))
        else:
            chunks.append(struct.pack("<HHII", 0xCAC2, 0, count, 16) + kind[1])
        i = j
    header = struct.pack("<IHHHHIIII", 0xED26FF3A, 1, 0, 28, 12, block, len(blocks), len(chunks), 0)
    return header + b"".join(chunks)


# ----------------------------------------------------------------------------------- super (liblp)


def mksuper(partitions: list[tuple[str, bytes, int]], size: int = 8 << 20) -> bytes:
    """partitions: (name, data, number_of_extents). Data is split across that many linear extents."""
    sector = 512
    data_start = 1 << 20
    image = bytearray(size)
    extents, parts = [], []
    cursor = data_start
    for name, data, n_ext in partitions:
        first = len(extents)
        if not data:
            parts.append((name, 1, first, 0, 1))
            continue
        chunk = -(-len(data) // n_ext)
        chunk = -(-chunk // 4096) * 4096
        pieces = [data[k : k + chunk] for k in range(0, len(data), chunk)]
        for piece in pieces:
            padded = piece + b"\0" * (-len(piece) % 4096)
            image[cursor : cursor + len(padded)] = padded
            extents.append(struct.pack("<QIQI", len(padded) // sector, 0, cursor // sector, 0))
            cursor += len(padded) + 4096  # leave gaps so extents are non-contiguous
        parts.append((name, 1, first, len(pieces), 1))
    part_table = b"".join(struct.pack("<36sIIII", n.encode(), a, f, c, g) for n, a, f, c, g in parts)
    ext_table = b"".join(extents)
    group_table = struct.pack("<36sIQ", b"default", 0, 0) + struct.pack("<36sIQ", b"main_a", 0, size)
    dev_table = struct.pack("<QIIQ36sI", data_start // sector, 4096, 0, size, b"super", 0)
    tables = part_table + ext_table + group_table + dev_table
    offsets = [0, len(part_table), len(part_table) + len(ext_table), len(part_table) + len(ext_table) + len(group_table)]
    descs = [(offsets[0], len(parts), 52), (offsets[1], len(extents), 24), (offsets[2], 2, 48), (offsets[3], 1, 64)]
    header = bytearray(struct.pack("<IHHI", 0x414C5030, 10, 0, 128) + b"\0" * 32 + struct.pack("<I", len(tables)) + hashlib.sha256(tables).digest())
    for d in descs:
        header += struct.pack("<III", *d)
    header[12:44] = hashlib.sha256(bytes(header)).digest()
    geometry = bytearray(struct.pack("<II", 0x616C4467, 52) + b"\0" * 32 + struct.pack("<III", 65536, 2, 4096))
    geometry[8:40] = hashlib.sha256(bytes(geometry)).digest()
    geometry = bytes(geometry).ljust(4096, b"\0")
    image[4096 : 4096 + 4096] = geometry
    image[8192 : 8192 + 4096] = geometry
    image[12288 : 12288 + len(header) + len(tables)] = bytes(header) + tables
    return bytes(image)


# ----------------------------------------------------------------------------------- OTA payload


def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        out.append(b | (0x80 if value else 0))
        if not value:
            return bytes(out)


def _field(number: int, value) -> bytes:
    if isinstance(value, int):
        return _varint(number << 3) + _varint(value)
    data = value.encode() if isinstance(value, str) else value
    return _varint(number << 3 | 2) + _varint(len(data)) + data


def mkpayload(partitions: dict[str, bytes], block: int = 4096) -> bytes:
    blobs = bytearray()
    manifest = _field(3, block) + _field(12, 0)
    kinds = [0, 8, 1]  # REPLACE, REPLACE_XZ, REPLACE_BZ
    for name, image in partitions.items():
        assert len(image) % block == 0
        ops = b""
        for k, start in enumerate(range(0, len(image), 2 * block)):
            chunk = image[start : start + 2 * block]
            extent = _field(6, _field(1, start // block) + _field(2, len(chunk) // block))
            if chunk == bytes(len(chunk)):
                ops += _field(8, _field(1, 6) + extent)
                continue
            kind = kinds[k % 3]
            data = {0: chunk, 8: lzma.compress(chunk), 1: bz2.compress(chunk)}[kind]
            op = _field(1, kind) + _field(2, len(blobs)) + _field(3, len(data)) + extent + _field(8, hashlib.sha256(data).digest())
            blobs += data
            ops += _field(8, op)
        info = _field(1, len(image)) + _field(2, hashlib.sha256(image).digest())
        manifest += _field(13, _field(1, name) + _field(7, info) + ops)
    manifest += _field(18, "2024-06-05")
    return b"CrAU" + struct.pack(">QQI", 2, len(manifest), 0) + manifest + bytes(blobs)


def mkota_zip(partitions: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("META-INF/com/android/metadata", "ota-type=AB\npre-device=fake\npost-build=fake/fake:14/UP1A/1:user/release-keys\n", compress_type=zipfile.ZIP_DEFLATED)
        zf.writestr("payload_properties.txt", "FILE_HASH=x\n", compress_type=zipfile.ZIP_DEFLATED)
        zf.writestr("payload.bin", mkpayload(partitions), compress_type=zipfile.ZIP_STORED)
    return buf.getvalue()
