"""Android Verified Boot 2.0: parse vbmeta structs and footers, verify hash descriptors, patch flags.

Structures follow external/avb/libavb (avb_vbmeta_image.h, avb_footer.h, avb_*_descriptor.h); all
integers are big-endian.
"""

from __future__ import annotations

import hashlib
import shutil
import struct
from pathlib import Path

VBMETA_MAGIC = b"AVB0"
FOOTER_MAGIC = b"AVBf"
FOOTER_SIZE = 64
HEADER_SIZE = 256
FLAG_HASHTREE_DISABLED = 1
FLAG_VERIFICATION_DISABLED = 2
ALGORITHMS = {
    0: "NONE",
    1: "SHA256_RSA2048",
    2: "SHA256_RSA4096",
    3: "SHA256_RSA8192",
    4: "SHA512_RSA2048",
    5: "SHA512_RSA4096",
    6: "SHA512_RSA8192",
}
_HEADER = struct.Struct(">4sIIQQI11QII48s")


def _cstr(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("utf-8", "replace")


def parse_footer(tail: bytes) -> dict | None:
    """Parse the 64-byte AVB footer found at the very end of a partition image."""
    if len(tail) < FOOTER_SIZE or tail[-FOOTER_SIZE:][:4] != FOOTER_MAGIC:
        return None
    _, major, minor, original_size, vbmeta_offset, vbmeta_size = struct.unpack_from(">4sIIQQQ", tail[-FOOTER_SIZE:])
    return {
        "version": f"{major}.{minor}",
        "original_image_size": original_size,
        "vbmeta_offset": vbmeta_offset,
        "vbmeta_size": vbmeta_size,
    }


def _descriptors(blob: bytes) -> list[dict]:
    out: list[dict] = []
    i = 0
    while i + 16 <= len(blob):
        tag, length = struct.unpack_from(">QQ", blob, i)
        body = blob[i + 16 : i + 16 + length]
        i += 16 + length
        try:
            if tag == 0:
                klen, vlen = struct.unpack_from(">QQ", body)
                out.append(
                    {
                        "type": "property",
                        "key": body[16 : 16 + klen].decode(errors="replace"),
                        "value": body[17 + klen : 17 + klen + vlen].decode(errors="replace"),
                    }
                )
            elif tag == 1:
                (dmv, image_size, tree_off, tree_size, data_bs, hash_bs, fec_roots, fec_off, fec_size, alg, nlen, slen, dlen, flags) = struct.unpack_from(
                    ">IQQQIIIQQ32sIIII", body
                )
                p = 164
                out.append(
                    {
                        "type": "hashtree",
                        "partition": body[p : p + nlen].decode(errors="replace"),
                        "image_size": image_size,
                        "tree_offset": tree_off,
                        "tree_size": tree_size,
                        "data_block_size": data_bs,
                        "hash_block_size": hash_bs,
                        "fec_num_roots": fec_roots,
                        "fec_offset": fec_off,
                        "fec_size": fec_size,
                        "hash_algorithm": _cstr(alg),
                        "salt": body[p + nlen : p + nlen + slen].hex(),
                        "root_digest": body[p + nlen + slen : p + nlen + slen + dlen].hex(),
                        "dm_verity_version": dmv,
                        "flags": flags,
                    }
                )
            elif tag == 2:
                image_size, alg, nlen, slen, dlen, flags = struct.unpack_from(">Q32sIIII", body)
                p = 116
                out.append(
                    {
                        "type": "hash",
                        "partition": body[p : p + nlen].decode(errors="replace"),
                        "image_size": image_size,
                        "hash_algorithm": _cstr(alg),
                        "salt": body[p + nlen : p + nlen + slen].hex(),
                        "digest": body[p + nlen + slen : p + nlen + slen + dlen].hex(),
                        "flags": flags,
                    }
                )
            elif tag == 3:
                flags, clen = struct.unpack_from(">II", body)
                out.append({"type": "kernel_cmdline", "cmdline": body[8 : 8 + clen].decode(errors="replace"), "flags": flags})
            elif tag == 4:
                rollback_loc, nlen, klen = struct.unpack_from(">III", body)
                p = 76
                key = body[p + nlen : p + nlen + klen]
                out.append(
                    {
                        "type": "chain_partition",
                        "partition": body[p : p + nlen].decode(errors="replace"),
                        "rollback_index_location": rollback_loc,
                        "public_key_sha1": hashlib.sha1(key).hexdigest(),
                    }
                )
            else:
                out.append({"type": f"unknown({tag})", "size": length})
        except struct.error:
            out.append({"type": f"truncated({tag})"})
    return out


def parse_vbmeta(buf: bytes) -> dict:
    if buf[:4] != VBMETA_MAGIC:
        raise ValueError("not a vbmeta struct (no AVB0 magic)")
    (
        _,
        major,
        minor,
        auth_size,
        aux_size,
        algorithm,
        _hash_off,
        _hash_size,
        _sig_off,
        sig_size,
        key_off,
        key_size,
        _keymd_off,
        _keymd_size,
        desc_off,
        desc_size,
        rollback_index,
        flags,
        rollback_location,
        release,
    ) = _HEADER.unpack_from(buf)
    aux = HEADER_SIZE + auth_size
    key = buf[aux + key_off : aux + key_off + key_size]
    flag_names = [n for bit, n in ((FLAG_HASHTREE_DISABLED, "HASHTREE_DISABLED"), (FLAG_VERIFICATION_DISABLED, "VERIFICATION_DISABLED")) if flags & bit]
    return {
        "libavb_version_required": f"{major}.{minor}",
        "algorithm": ALGORITHMS.get(algorithm, str(algorithm)),
        "signed": algorithm != 0 and sig_size > 0,
        "public_key_sha1": hashlib.sha1(key).hexdigest() if key else None,
        "rollback_index": rollback_index,
        "rollback_index_location": rollback_location,
        "flags": flags,
        "flag_names": flag_names,
        "release_string": _cstr(release),
        "size": HEADER_SIZE + auth_size + aux_size,
        "descriptors": _descriptors(buf[aux + desc_off : aux + desc_off + desc_size]),
    }


def locate(path: Path) -> tuple[int, dict | None] | None:
    """Offset of the vbmeta struct in a file (standalone vbmeta or via footer), plus the footer if any."""
    with open(path, "rb") as fh:
        if fh.read(4) == VBMETA_MAGIC:
            return 0, None
        size = path.stat().st_size
        if size < FOOTER_SIZE:
            return None
        fh.seek(size - FOOTER_SIZE)
        footer = parse_footer(fh.read(FOOTER_SIZE))
        if footer is None:
            return None
        fh.seek(footer["vbmeta_offset"])
        if fh.read(4) != VBMETA_MAGIC:
            return None
        return footer["vbmeta_offset"], footer


def read(path: Path) -> dict | None:
    found = locate(path)
    if found is None:
        return None
    offset, footer = found
    with open(path, "rb") as fh:
        fh.seek(offset)
        head = fh.read(HEADER_SIZE)
        auth, aux = struct.unpack_from(">QQ", head, 12)
        fh.seek(offset)
        info = parse_vbmeta(fh.read(HEADER_SIZE + auth + aux))
    info["location"] = "standalone vbmeta image" if footer is None else "embedded (AVB footer)"
    if footer:
        info["footer"] = footer
    return info


def _candidates(directory: Path, partition: str, slot_hint: str) -> list[Path]:
    names = [f"{partition}{slot_hint}.img", f"{partition}.img", f"{partition}_a.img", f"{partition}_b.img"]
    seen, out = set(), []
    for name in names:
        path = directory / name
        if name not in seen and path.is_file():
            seen.add(name)
            out.append(path)
    return out


def verify_hashes(vbmeta_path: Path, info: dict) -> list[dict]:
    """Check each hash descriptor against `<partition>[_slot].img` files beside the vbmeta image."""
    stem = vbmeta_path.stem
    slot = stem[-2:] if stem.endswith(("_a", "_b")) else ""
    results = []
    for desc in info.get("descriptors", []):
        if desc["type"] != "hash":
            continue
        candidates = _candidates(vbmeta_path.parent, desc["partition"], slot)
        if not candidates:
            results.append({"partition": desc["partition"], "status": "no image found"})
            continue
        image = candidates[0]
        algo = hashlib.new(desc["hash_algorithm"] or "sha256")
        algo.update(bytes.fromhex(desc["salt"]))
        remaining = desc["image_size"]
        with open(image, "rb") as fh:
            while remaining > 0:
                block = fh.read(min(remaining, 4 << 20))
                if not block:
                    break
                algo.update(block)
                remaining -= len(block)
        ok = remaining == 0 and algo.hexdigest() == desc["digest"]
        results.append({"partition": desc["partition"], "image": image.name, "status": "match" if ok else "MISMATCH"})
    return results


def patch_flags(src: Path, dst: Path, *, disable_verity: bool, disable_verification: bool) -> dict:
    """Copy a top-level vbmeta image with verity/verification-disable flags set (= fastboot --disable-*)."""
    with open(src, "rb") as fh:
        if fh.read(4) != VBMETA_MAGIC:
            raise ValueError(
                "Not a standalone vbmeta image. Flags are only honoured on the top-level vbmeta partition "
                "(vbmeta.img / vbmeta_a.img), not on images that carry an AVB footer."
            )
        fh.seek(120)
        before = struct.unpack(">I", fh.read(4))[0]
    after = before | (FLAG_HASHTREE_DISABLED if disable_verity else 0) | (FLAG_VERIFICATION_DISABLED if disable_verification else 0)
    if src.resolve() != dst.resolve():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    with open(dst, "r+b") as fh:
        fh.seek(120)
        fh.write(struct.pack(">I", after))
    return {"output": str(dst), "flags_before": before, "flags_after": after}
