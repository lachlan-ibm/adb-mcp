"""Unpack any supported firmware container into a directory."""

from __future__ import annotations

import bz2
import gzip
import json
import lzma
import os
import re
import shutil
import tarfile
import zipfile
from collections.abc import Callable
from pathlib import Path

from ..errors import AdbError
from . import bootimg, compression, cpio, fdt, identify, lp, payload, sparse


def _sparse_family(path: Path) -> list[Path]:
    """super.img_sparsechunk.0, .1, ... are one image split into several sparse files."""
    m = re.match(r"^(.*?)(\d+)$", path.name)
    if not m:
        return [path]
    siblings = [p for p in path.parent.glob(m.group(1) + "*") if re.fullmatch(re.escape(m.group(1)) + r"\d+", p.name)]
    return sorted(siblings, key=lambda p: int(p.name[len(m.group(1)) :])) or [path]


def _safe_member(name: str) -> str | None:
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        return None
    return "/".join(parts)


def _extract_zip(path: Path, out_dir: Path, wanted: list[str] | None) -> list[dict]:
    extracted = []
    with zipfile.ZipFile(path) as zf:
        members = [m for m in zf.infolist() if not m.is_dir()]
        if wanted:
            members = [m for m in members if Path(m.filename).stem in wanted or m.filename in wanted]
        need = sum(m.file_size for m in members)
        free = shutil.disk_usage(out_dir).free
        if need > free:
            raise AdbError(f"Not enough disk space: archive expands to {need} bytes, {free} free")
        for member in members:
            rel = _safe_member(member.filename)
            if rel is None:
                continue
            dest = out_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as src, open(dest, "wb") as dst:
                shutil.copyfileobj(src, dst, 8 << 20)
            extracted.append({"file": str(dest), "size": member.file_size})
    return extracted


def safe_extract_tar(tar_path: Path, dest: Path) -> dict:
    """Extract a tar without letting members escape `dest`.

    Absolute symlinks (common on Android, e.g. into /apex) can't be recreated safely, so they are
    listed in _absolute_symlinks.txt instead. Devices and setuid bits are dropped; files stay readable.
    """
    dest.mkdir(parents=True, exist_ok=True)
    stats = {"members": 0, "extracted": 0, "skipped": 0}
    links: list[str] = []
    modern = hasattr(tarfile, "data_filter")

    def keep(member: tarfile.TarInfo) -> tarfile.TarInfo | None:
        if member.issym() and member.linkname.startswith("/"):
            links.append(f"{member.name} -> {member.linkname}")
            return None
        if modern:
            try:
                return tarfile.data_filter(member, str(dest))
            except tarfile.FilterError:
                return None
        parts = member.name.replace("\\", "/").split("/")
        if member.name.startswith("/") or ".." in parts or member.isdev() or member.islnk():
            return None
        if member.issym() and ".." in member.linkname.split("/"):
            return None
        member.mode = 0o755 if member.isdir() else (member.mode & 0o755) | 0o600
        member.uid, member.gid, member.uname, member.gname = getattr(os, "getuid", int)(), getattr(os, "getgid", int)(), "", ""
        return member

    with tarfile.open(tar_path, ignore_zeros=True) as tf:
        for member in tf:
            stats["members"] += 1
            kept = keep(member)
            if kept is None:
                stats["skipped"] += 1
                continue
            try:
                if modern:
                    tf.extract(kept, dest, filter="fully_trusted")
                else:
                    tf.extract(kept, dest)
                stats["extracted"] += 1
            except (OSError, tarfile.TarError):
                stats["skipped"] += 1
    if links:
        (dest / "_absolute_symlinks.txt").write_text("\n".join(links) + "\n")
        stats["absolute_symlinks"] = len(links)
        stats["absolute_symlinks_list"] = str(dest / "_absolute_symlinks.txt")
    return stats


def _decompress_file(path: Path, fmt: str, target: Path) -> None:
    size = path.stat().st_size
    if fmt in ("xz", "lzma", "bzip2") or (fmt == "gzip" and size > 512 << 20):
        opener = {
            "gzip": gzip.open,
            "xz": lzma.open,
            "lzma": lambda p: lzma.open(p, format=lzma.FORMAT_ALONE),
            "bzip2": bz2.open,
        }[fmt]
        with opener(path) as src, open(target, "wb") as dst:
            shutil.copyfileobj(src, dst, 8 << 20)
        return
    if size > 512 << 20:
        tool = {"lz4-legacy": "lz4 -d", "lz4-frame": "lz4 -d", "zstd": "zstd -d"}.get(fmt, fmt)
        raise AdbError(f"{path.name} is {size >> 20} MiB of {fmt}; decompress it with `{tool}` first (pure-Python {fmt} is too slow at this size).")
    target.write_bytes(compression.decompress(path.read_bytes(), fmt))


def _boot_summary(meta: dict, out_dir: Path) -> dict:
    h = meta["header"]
    summary: dict = {
        "kind": meta["kind"],
        "output_dir": str(out_dir),
        "header_version": h["header_version"],
        "cmdline": h["cmdline"],
    }
    if meta["kind"] == "boot":
        summary["os_version"] = h["os_version"]
        summary["os_patch_level"] = h["os_patch_level"]
        summary["components"] = meta["components"]
    else:
        summary["fragments"] = meta["fragments"]
        summary["components"] = meta["components"]
    summary["next"] = (
        f"Edit files under {out_dir}/<ramdisk dir>/ (or replace kernel / *.img files, or edit cmdline in "
        f"header.json), then call bootimg_repack(unpacked_dir='{out_dir}')."
    )
    return summary


def unpack(path: Path, out_dir: Path, partitions: list[str] | None = None, progress: Callable[[float], None] | None = None) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    with open(path, "rb") as fh:
        head = fh.read(1 << 16)
    kind = identify.classify(head)

    if kind in ("boot", "vendor_boot"):
        return _boot_summary(bootimg.unpack(path, out_dir), out_dir)

    if kind == "sparse":
        family = _sparse_family(path)
        raw = out_dir / (re.sub(r"(\.img)?(_sparsechunk)?\.?\d*$", "", path.name) + ".raw.img")
        result: dict = {"kind": "sparse", "converted": sparse.to_raw(family, raw, progress)}
        with open(raw, "rb") as fh:
            is_super = lp.is_super(fh)
            fh.seek(0)
            raw_head = fh.read(1 << 16)
        if is_super:
            result["super"] = lp.extract(raw, out_dir / "logical", partitions)
        else:
            result["raw_type"] = identify.classify(raw_head)
        return result

    if kind == "super":
        return {"kind": "super", **lp.extract(path, out_dir, partitions, progress)}

    has_payload = False
    if kind == "zip":
        with zipfile.ZipFile(path) as zf:
            has_payload = "payload.bin" in zf.namelist()
    if kind == "payload" or has_payload:
        p = payload.Payload(path)
        if not p.is_full and partitions is None:
            raise AdbError("This is an incremental OTA; its operations need the source build. Use the full OTA package.")
        return {"kind": "ota payload", **p.extract(out_dir, partitions, progress)}

    if kind == "zip":
        files = _extract_zip(path, out_dir, partitions)
        nested = []
        for item in list(files):
            nested_path = Path(item["file"])
            if nested_path.suffix == ".zip" and zipfile.is_zipfile(nested_path):
                inner = out_dir / nested_path.stem
                inner.mkdir(exist_ok=True)
                nested += _extract_zip(nested_path, inner, partitions)
        all_files = files + nested
        images = [f["file"] for f in all_files if f["file"].endswith(".img")]
        return {"kind": "zip", "output_dir": str(out_dir), "files": len(all_files), "images": images[:80]}

    if kind == "dtbo":
        blob = path.read_bytes()
        entries = fdt.dtbo_entries(blob)
        for e in entries:
            (out_dir / f"dtbo_{e['index']:02d}.dtb").write_bytes(blob[e["offset"] : e["offset"] + e["size"]])
        return {"kind": "dtbo", "output_dir": str(out_dir), "entries": entries}

    if kind == "tar":
        stats = safe_extract_tar(path, out_dir)
        images = sorted(str(p) for p in out_dir.rglob("*") if p.is_file() and p.suffix in (".img", ".lz4", ".bin", ".mbn", ".elf"))
        return {"kind": "tar", "output_dir": str(out_dir), **stats, "images": images[:80]}

    if kind in ("cpio", "compressed"):
        fmt = compression.detect(head)
        if fmt == "none":
            target = path
        else:
            suffixes = (".gz", ".lz4", ".xz", ".lzma", ".bz2", ".zst", ".zstd")
            target = out_dir / (path.stem if path.suffix.lower() in suffixes else path.name + ".decompressed")
            _decompress_file(path, fmt, target)
        with open(target, "rb") as fh:
            inner_head = fh.read(1 << 16)
        if compression.detect(inner_head) == "none" and target.stat().st_size <= 1 << 30:
            manifest = cpio.extract(cpio.parse(target.read_bytes()), out_dir / "root")
            (out_dir / "root_manifest.json").write_text(json.dumps({"compression": fmt, "entries": manifest}, indent=1))
            return {"kind": "cpio", "compression": fmt, "output_dir": str(out_dir / "root"), "entries": len(manifest)}
        return {
            "kind": f"{fmt} stream",
            "output": str(target),
            "inner_type": identify.classify(inner_head),
            "next": "Run image_info or image_unpack on the output file.",
        }

    if kind == "vbmeta":
        info = identify.info(path)
        (out_dir / "vbmeta.json").write_text(json.dumps(info.get("avb"), indent=2))
        return {"kind": "vbmeta", "output": str(out_dir / "vbmeta.json"), "descriptors": len(info.get("avb", {}).get("descriptors", []))}

    hints = {
        "ext4": "ext4 images need e2fsprogs: debugfs -R 'rdump / OUT' IMG, or 7z x IMG, or mount -o loop,ro IMG DIR",
        "erofs": "EROFS images need erofs-utils: fsck.erofs --extract=OUT IMG (or 7z x IMG)",
        "f2fs": "f2fs images must be loop-mounted read-only on Linux",
        "squashfs": "use unsquashfs from squashfs-tools",
    }
    if kind in hints:
        raise AdbError(f"{kind} filesystem image: {hints[kind]}. For a live device, firmware_pull_filesystem gets the same files without an image.")
    raise AdbError(f"Don't know how to unpack a {kind!r} file. image_info may tell you more about it.")
