"""cpio "newc" archives (the Android ramdisk format), plus a lossless mapping to a host directory.

Extraction writes a manifest with each entry's mode/uid/gid/mtime, because a host checkout loses
ownership and cannot hold device nodes. Repacking walks the directory, takes metadata from the
manifest for known paths, and picks up files the user added, changed or deleted.
"""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path

S_IFMT = 0o170000
TYPE_BITS = {
    "dir": 0o040000,
    "file": 0o100000,
    "symlink": 0o120000,
    "chardev": 0o020000,
    "blockdev": 0o060000,
    "fifo": 0o010000,
    "socket": 0o140000,
}
TYPES = {bits: name for name, bits in TYPE_BITS.items()}
TRAILER = "TRAILER!!!"


@dataclass
class Entry:
    name: str
    mode: int
    uid: int = 0
    gid: int = 0
    mtime: int = 0
    data: bytes = b""
    nlink: int = 1
    rdevmajor: int = 0
    rdevminor: int = 0

    @property
    def kind(self) -> str:
        return TYPES.get(self.mode & S_IFMT, "unknown")


def _align(base: int, pos: int) -> int:
    return base + ((pos - base + 3) & ~3)


def parse(data: bytes) -> list[Entry]:
    """Parse one or more concatenated newc archives (zero padding between them is allowed)."""
    entries: list[Entry] = []
    n = len(data)
    i = base = 0
    while i + 110 <= n:
        if data[i : i + 6] not in (b"070701", b"070702"):
            j = data.find(b"07070", i)
            if j < 0 or data[i:j].strip(b"\0"):
                if not entries:
                    raise ValueError(f"not a cpio newc archive (bad magic at offset {i})")
                break
            i = base = j
            continue
        try:
            fields = [int(data[i + 6 + 8 * k : i + 14 + 8 * k], 16) for k in range(13)]
        except ValueError as exc:
            raise ValueError(f"corrupt cpio header at offset {i}") from exc
        _ino, mode, uid, gid, nlink, mtime, size, _dmaj, _dmin, rmaj, rmin, namesize, _check = fields
        name_end = i + 110 + namesize
        name = data[i + 110 : name_end - 1].decode("utf-8", "surrogateescape")
        i = _align(base, name_end)
        body = data[i : i + size]
        if len(body) < size:
            raise ValueError(f"truncated cpio member {name!r}")
        i = _align(base, i + size)
        if name == TRAILER:
            j = data.find(b"07070", i)
            if j < 0 or data[i:j].strip(b"\0"):
                break
            i = base = j
            continue
        entries.append(Entry(name, mode, uid, gid, mtime, body, nlink, rmaj, rmin))
    return entries


def build(entries: list[Entry]) -> bytes:
    out = bytearray()
    ino = 300000
    for entry in [*entries, Entry(TRAILER, 0)]:
        name = entry.name.encode("utf-8", "surrogateescape") + b"\0"
        is_trailer = entry.name == TRAILER
        fields = [
            0 if is_trailer else ino,
            entry.mode,
            entry.uid,
            entry.gid,
            2 if entry.kind == "dir" else 1,
            entry.mtime,
            len(entry.data),
            0,
            0,
            entry.rdevmajor,
            entry.rdevminor,
            len(name),
            0,
        ]
        ino += 1
        out += b"070701" + "".join(f"{v:08x}" for v in fields).encode()
        out += name
        out += b"\0" * (_align(0, len(out)) - len(out))
        out += entry.data
        out += b"\0" * (_align(0, len(out)) - len(out))
    return bytes(out)


def _safe_rel(name: str) -> str | None:
    parts = []
    for part in name.replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return None
        parts.append(part)
    return "/".join(parts) if parts else "."


def _parent_is_plain_dir(root: Path, rel: str) -> bool:
    """Refuse to write through symlinked parents (an archive could point them outside `root`)."""
    current = root
    for part in rel.split("/")[:-1]:
        current = current / part
        if current.is_symlink() or (current.exists() and not current.is_dir()):
            return False
    return True


def _clear(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()


def extract(entries: list[Entry], dest: Path) -> list[dict]:
    """Write entries under `dest` and return the manifest needed to repack them faithfully."""
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    unique: dict[str, Entry] = {}
    for entry in entries:  # later duplicates win (as in the kernel) but keep the first position
        rel = _safe_rel(entry.name)
        unique[rel if rel is not None else "\0" + entry.name] = entry
    manifest: list[dict] = []
    for key, entry in unique.items():
        record: dict = {
            "path": key,
            "type": entry.kind,
            "mode": entry.mode & 0o7777,
            "uid": entry.uid,
            "gid": entry.gid,
            "mtime": entry.mtime,
        }
        if key.startswith("\0"):
            record.update(path=entry.name, skipped="unsafe path")
            manifest.append(record)
            continue
        target = root if key == "." else root / key
        if key != "." and not _parent_is_plain_dir(root, key):
            record["skipped"] = "parent is a symlink"
            manifest.append(record)
            continue
        materialized = False
        try:
            if entry.kind == "dir":
                if target.is_symlink():
                    target.unlink()
                target.mkdir(parents=True, exist_ok=True)
                materialized = True
            elif entry.kind == "file":
                target.parent.mkdir(parents=True, exist_ok=True)
                _clear(target)
                target.write_bytes(entry.data)
                os.chmod(target, (entry.mode & 0o777) | 0o600)
                record["sha256"] = hashlib.sha256(entry.data).hexdigest()
                materialized = True
            elif entry.kind == "symlink":
                record["target"] = entry.data.decode("utf-8", "surrogateescape")
                target.parent.mkdir(parents=True, exist_ok=True)
                _clear(target)
                os.symlink(record["target"], target)
                materialized = True
            else:  # device nodes, fifos, sockets: kept in the manifest only
                record["rdev"] = [entry.rdevmajor, entry.rdevminor]
        except OSError as exc:
            record["error"] = str(exc)
        record["materialized"] = materialized
        manifest.append(record)
    return manifest


def _host_perms(st: os.stat_result, kind: str) -> int:
    if os.name == "nt":
        return {"dir": 0o755, "symlink": 0o777}.get(kind, 0o644)
    return st.st_mode & 0o7777


def collect(dest: Path, manifest: list[dict]) -> tuple[list[Entry], dict[str, list[str]]]:
    """Rebuild cpio entries from an extracted directory plus its manifest."""
    root = dest.resolve()
    entries: list[Entry] = []
    seen: set[str] = set()
    changes: dict[str, list[str]] = {"modified": [], "added": [], "removed": []}
    for rec in manifest:
        if rec.get("skipped"):
            continue
        rel = rec["path"]
        seen.add(rel)
        kind = rec["type"]
        entry = Entry(rel, TYPE_BITS.get(kind, 0) | rec["mode"], rec["uid"], rec["gid"], rec["mtime"])
        if not rec.get("materialized"):
            if kind == "symlink":
                entry.data = rec.get("target", "").encode("utf-8", "surrogateescape")
            elif "rdev" in rec:
                entry.rdevmajor, entry.rdevminor = rec["rdev"]
            entries.append(entry)
            continue
        path = root if rel == "." else root / rel
        if not os.path.lexists(path):
            changes["removed"].append(rel)
            continue
        st = os.lstat(path)
        disk_kind = TYPES.get(stat.S_IFMT(st.st_mode), "unknown")
        if disk_kind != kind:
            entry.mode = stat.S_IFMT(st.st_mode) | _host_perms(st, disk_kind)
            changes["modified"].append(rel)
            kind = disk_kind
        if kind == "file":
            entry.data = path.read_bytes()
            if os.name != "nt":  # carry over chmod +x / -x done on the host
                entry.mode = (entry.mode & ~0o111) | (st.st_mode & 0o111)
            if hashlib.sha256(entry.data).hexdigest() != rec.get("sha256") and rel not in changes["modified"]:
                changes["modified"].append(rel)
        elif kind == "symlink":
            target = os.readlink(path)
            entry.data = target.encode("utf-8", "surrogateescape")
            if target != rec.get("target") and rel not in changes["modified"]:
                changes["modified"].append(rel)
        entries.append(entry)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in [*dirnames, *sorted(filenames)]:
            path = Path(dirpath, name)
            rel = path.relative_to(root).as_posix()
            if rel in seen:
                continue
            st = os.lstat(path)
            kind = TYPES.get(stat.S_IFMT(st.st_mode), "unknown")
            if kind not in ("dir", "file", "symlink"):
                continue
            entry = Entry(rel, stat.S_IFMT(st.st_mode) | _host_perms(st, kind))
            if kind == "file":
                entry.data = path.read_bytes()
            elif kind == "symlink":
                entry.data = os.readlink(path).encode("utf-8", "surrogateescape")
            entries.append(entry)
            changes["added"].append(rel)
    return entries, changes
