"""Firmware on the device: partition discovery, raw dumps, filesystem pulls, info bundles, flashing."""

from __future__ import annotations

import gzip
import json
import posixpath
import re
import shutil
import tarfile
import time
from pathlib import Path

from . import jobs
from .adb import ROOT_HELP, Adb, quote
from .errors import AdbError
from .images.unpack import safe_extract_tar
from .util import human, safe_name, sha256_file

KNOWN_ROLES = {
    "boot": "kernel + ramdisk (generic ramdisk moved to init_boot on Android 13+ GKI devices)",
    "init_boot": "generic ramdisk (Android 13+ GKI); the usual target for Magisk patching",
    "vendor_boot": "vendor ramdisk, DTB, vendor kernel cmdline/bootconfig",
    "vendor_kernel_boot": "vendor kernel modules ramdisk",
    "recovery": "recovery image (non-A/B devices)",
    "dtbo": "device-tree overlays",
    "vbmeta": "AVB root metadata: hashes/keys for other partitions, verity flags",
    "vbmeta_system": "AVB metadata for system partitions",
    "vbmeta_vendor": "AVB metadata for vendor partitions",
    "super": "dynamic-partition container (system, vendor, product, ...)",
    "system": "Android OS framework",
    "system_ext": "system extensions",
    "product": "product apps/overlays",
    "vendor": "SoC/OEM HALs and firmware",
    "odm": "ODM customisations",
    "vendor_dlkm": "vendor kernel modules",
    "system_dlkm": "GKI kernel modules",
    "userdata": "user data (encrypted; very large)",
    "metadata": "encryption metadata / OTA snapshot state",
    "misc": "bootloader control messages",
    "frp": "factory reset protection",
    "persist": "device-specific calibration (sensors, Wi-Fi/BT MAC, DRM keys); irreplaceable",
    "modem": "baseband firmware",
    "radio": "baseband firmware",
    "md1img": "MediaTek modem firmware",
    "abl": "Android bootloader (Qualcomm)",
    "xbl": "primary bootloader (Qualcomm)",
    "xbl_config": "primary bootloader config (Qualcomm)",
    "lk": "little kernel bootloader (MediaTek)",
    "preloader": "first-stage bootloader (MediaTek)",
    "tz": "TrustZone OS",
    "hyp": "hypervisor",
    "keymaster": "keymaster trusted app",
    "devcfg": "TrustZone device config",
    "efs": "radio calibration and IMEI; irreplaceable",
    "modemst1": "radio NV data; irreplaceable",
    "modemst2": "radio NV data; irreplaceable",
    "fsg": "radio NV golden copy",
    "nvram": "MediaTek radio calibration and IMEI; irreplaceable",
    "nvdata": "MediaTek radio NV data; irreplaceable",
    "cache": "cache",
    "logo": "boot logo",
    "splash": "boot splash",
    "pvmfw": "protected VM firmware",
}
IRREPLACEABLE = {
    "efs",
    "efs_backup",
    "sec_efs",
    "modemst1",
    "modemst2",
    "fsg",
    "fsc",
    "persist",
    "persistent",
    "nvram",
    "nvdata",
    "nvcfg",
    "protect1",
    "protect2",
    "devinfo",
    "oem_stanvbk",
    "mdm1m9kefs1",
    "mdm1m9kefs2",
    "mdm1m9kefs3",
    "mdm1m9kefsc",
    "keystore",
}
PRESETS = {
    "boot": ["boot", "init_boot", "vendor_boot", "vendor_kernel_boot", "recovery", "dtbo", "vbmeta", "vbmeta_system", "vbmeta_vendor", "pvmfw"],
    "system": ["system", "system_ext", "product", "vendor", "odm", "vendor_dlkm", "system_dlkm", "odm_dlkm"],
    "critical": sorted(IRREPLACEABLE),
}
EXCLUDED_FROM_ALL = {"userdata", "super", "cache"}
DEFAULT_FS_PATHS = ["/system", "/system_ext", "/product", "/vendor", "/odm", "/vendor_dlkm", "/system_dlkm", "/odm_dlkm"]

PARTITION_SCRIPT = r"""
d=""
for c in /dev/block/by-name /dev/block/bootdevice/by-name /dev/block/platform/*/by-name /dev/block/platform/*/*/by-name; do
  if [ -d "$c" ]; then d="$c"; break; fi
done
echo "BYNAME $d"
if [ -n "$d" ]; then
  for p in "$d"/*; do
    t=$(readlink -f "$p"); b=${t##*/}
    echo "P ${p##*/} $t $(cat /sys/class/block/$b/size 2>/dev/null)"
  done
fi
if [ -d /dev/block/mapper ]; then
  for p in /dev/block/mapper/*; do
    n=${p##*/}; [ "$n" = control ] && continue
    t=$(readlink -f "$p"); b=${t##*/}
    echo "L $n $t $(cat /sys/class/block/$b/size 2>/dev/null)"
  done
fi
"""


# ------------------------------------------------------------------------------------------ discovery


def list_partitions(adb: Adb, serial: str) -> dict:
    root = adb.root_mode(serial) is not None
    r = adb.shell(serial, PARTITION_SCRIPT, root=root, timeout=90)
    by_name_dir = None
    parts: list[dict] = []
    for line in r.stdout.splitlines():
        bits = line.split()
        if not bits:
            continue
        if bits[0] == "BYNAME":
            by_name_dir = bits[1] if len(bits) > 1 else None
        elif bits[0] in ("P", "L") and len(bits) >= 3:
            sectors = int(bits[3]) if len(bits) > 3 and bits[3].isdigit() else None
            parts.append(
                {"name": bits[1], "device": bits[2], "size": sectors * 512 if sectors is not None else None, "logical": bits[0] == "L"}
            )
    if not parts:
        need = "" if root else " Listing block devices usually needs root on production builds."
        raise AdbError(f"Could not find /dev/block/by-name on this device.{need} Output: {r.text[-400:]}")
    props = adb.getprops(serial)
    slot = props.get("ro.boot.slot_suffix") or None
    names = {p["name"] for p in parts}
    for p in parts:
        name = p["name"]
        p["base"], p["slot"] = name, None
        if name.endswith(("_a", "_b")) and (name[:-2] + ("_b" if name.endswith("_a") else "_a")) in names:
            p["base"], p["slot"] = name[:-2], name[-1]
        p["size_human"] = human(p["size"])
        if "-cow" in name:
            p["snapshot_cow"] = True
        if p["base"] in KNOWN_ROLES:
            p["role"] = KNOWN_ROLES[p["base"]]
        if p["base"] in IRREPLACEABLE:
            p["irreplaceable"] = True
    physical = [p for p in parts if not p["logical"]]
    return {
        "by_name_dir": by_name_dir,
        "current_slot": slot,
        "ab": bool(slot),
        "dynamic_partitions": props.get("ro.boot.dynamic_partitions") == "true",
        "root_used": root,
        "physical_count": len(physical),
        "physical_total": human(sum(p["size"] or 0 for p in physical)),
        "partitions": parts,
    }


def _suffixes(info: dict, slot: str) -> list[str]:
    if not info["ab"]:
        return [""]
    return {"current": [info["current_slot"]], "a": ["_a"], "b": ["_b"], "both": ["_a", "_b"]}[slot]


def resolve_targets(info: dict, names: list[str], slot: str) -> list[dict]:
    by_name: dict[str, dict] = {}
    for p in info["partitions"]:  # a physical partition wins over a logical one of the same name
        if p["name"] not in by_name or not p["logical"]:
            by_name[p["name"]] = p
    suffixes = _suffixes(info, slot)
    chosen: list[dict] = []
    missing: list[str] = []

    def add(p: dict) -> None:
        if all(c["name"] != p["name"] for c in chosen):
            chosen.append(p)

    wanted: list[tuple[str, bool]] = []
    for name in names:
        if name == "all":
            for p in by_name.values():
                if p["base"] in EXCLUDED_FROM_ALL or p.get("snapshot_cow"):
                    continue
                if p["slot"] is not None and f"_{p['slot']}" not in suffixes:
                    continue
                add(p)
        elif name in PRESETS:
            wanted += [(n, True) for n in PRESETS[name]]
        else:
            wanted.append((name, False))
    for name, optional in wanted:
        hits = [by_name[name]] if name in by_name else [by_name[name + s] for s in suffixes if s and name + s in by_name]
        for hit in hits:
            add(hit)
        if not hits and not optional:
            missing.append(name)
    if missing:
        raise AdbError(f"Unknown partition(s) {missing}. Available: {', '.join(sorted(by_name))}")
    if not chosen:
        raise AdbError("Nothing matched; check firmware_partitions for names.")
    return chosen


# ------------------------------------------------------------------------------------------ dumps


def _dump_staged(adb: Adb, serial: str, part: dict, dest: Path) -> int:
    tmp = f"/data/local/tmp/adb_mcp_{safe_name(part['name'])}.img"
    timeout = 120 + (part["size"] or 0) / (15 << 20)
    adb.shell(serial, f"dd if={quote(part['device'])} of={tmp} bs=1048576 && chmod 644 {tmp}", root=True, check=True, timeout=timeout)
    try:
        adb.pull(serial, tmp, dest, timeout=timeout)
    finally:
        adb.shell(serial, f"rm -f {tmp}", root=True, timeout=30)
    return dest.stat().st_size


def dump_partitions(adb: Adb, serial: str, names: list[str], slot: str, out_dir: Path, method: str, verify: bool) -> dict:
    if adb.root_mode(serial) is None:
        raise AdbError(ROOT_HELP)
    info = list_partitions(adb, serial)
    targets = resolve_targets(info, names, slot)
    total = sum(p["size"] or 0 for p in targets)
    out_dir.mkdir(parents=True, exist_ok=True)
    free = shutil.disk_usage(out_dir).free
    if total > free - (256 << 20):
        raise AdbError(f"Dump needs {human(total)} but only {human(free)} is free under {out_dir}.")
    props = adb.getprops(serial)
    (out_dir / "getprop.txt").write_text("".join(f"[{k}]: [{v}]\n" for k, v in sorted(props.items())))
    manifest: dict = {
        "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "serial": serial,
        "model": props.get("ro.product.model"),
        "fingerprint": props.get("ro.build.fingerprint"),
        "current_slot": info["current_slot"],
        "method": method,
        "partitions": [],
    }
    done = 0
    for part in targets:
        jobs.check_cancelled()
        dest = out_dir / f"{part['name']}.img"
        entry: dict = {"name": part["name"], "device": part["device"], "file": dest.name, "expected_size": part["size"]}

        def progress(n: int, base: int = done, part: dict = part) -> None:
            jobs.report(f"{part['name']}: {human(n)} / {human(part['size'])}", (base + n) / total if total else None)

        try:
            if method == "stream":
                got = adb.exec_out_to_file(serial, f"dd if={quote(part['device'])} bs=1048576 2>/dev/null", dest, root=True, progress=progress)
            else:
                got = _dump_staged(adb, serial, part, dest)
            entry["size"] = got
            if part["size"] is not None and got != part["size"]:
                if got < 4096:
                    entry["status"] = "error"
                    entry["error"] = dest.read_bytes()[:300].decode(errors="replace").strip() or "no data returned"
                else:
                    entry["status"] = "size_mismatch"
            else:
                entry["status"] = "ok"
            if entry["status"] != "error":
                entry["sha256"] = sha256_file(dest)
            if verify and entry["status"] == "ok":
                r = adb.shell(serial, f"sha256sum {quote(part['device'])}", root=True, timeout=120 + (part["size"] or 0) / (40 << 20))
                device_hash = r.stdout.split()[0] if r.ok and r.stdout.strip() else None
                entry["device_sha256_match"] = (device_hash == entry["sha256"]) if device_hash else None
        except AdbError as exc:
            entry["status"] = "error"
            entry["error"] = str(exc)
        if entry["status"] == "error" and dest.exists() and dest.stat().st_size < 4096:
            dest.unlink()
        manifest["partitions"].append(entry)
        done += part["size"] or 0
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    rows = [
        {k: e[k] for k in ("name", "status") if k in e} | {"size": human(e.get("size")), **({"error": e["error"][:300]} if "error" in e else {})}
        for e in manifest["partitions"]
    ]
    return {
        "output_dir": str(out_dir),
        "manifest": str(out_dir / "manifest.json"),
        "ok": sum(e["status"] == "ok" for e in manifest["partitions"]),
        "failed": sum(e["status"] != "ok" for e in manifest["partitions"]),
        "partitions": rows,
        "next": "Inspect with image_info(path=...); unpack boot images with image_unpack. Keep this dump as your restore backup.",
    }


# ------------------------------------------------------------------------------------------ filesystem


def _used_bytes(adb: Adb, serial: str, path: str) -> int | None:
    r = adb.shell(serial, f"df -k {quote(path)} 2>/dev/null | tail -n 1", timeout=20)
    cols = r.stdout.split()
    try:
        return int(cols[2]) * 1024
    except (IndexError, ValueError):
        return None


def _pull_tree(adb: Adb, serial: str, remote: str, local_parent: Path, failures: list[dict], depth: int = 0) -> None:
    jobs.check_cancelled()
    r = adb.run(["-s", serial, "pull", "-a", remote, str(local_parent)], timeout=None)
    if r.ok:
        return
    listing = adb.shell(serial, f"if [ -d {quote(remote)} ]; then echo __DIR__; ls -1A {quote(remote)}; fi 2>/dev/null", timeout=60).stdout
    lines = [ln for ln in listing.splitlines() if ln.strip()]
    if depth >= 6 or not lines or lines[0] != "__DIR__" or len(lines) == 1:
        failures.append({"path": remote, "error": r.text.strip()[-200:]})
        return
    sub = local_parent / posixpath.basename(remote.rstrip("/"))
    sub.mkdir(parents=True, exist_ok=True)
    for child in lines[1:]:
        _pull_tree(adb, serial, posixpath.join(remote, child), sub, failures, depth + 1)


def pull_filesystem(
    adb: Adb,
    serial: str,
    paths: list[str],
    out_dir: Path,
    *,
    method: str,
    extract: bool,
    keep_tar: bool,
    use_root: bool | None,
) -> dict:
    have_root = adb.root_mode(serial) is not None
    if use_root and not have_root:
        raise AdbError(ROOT_HELP)
    root = have_root if use_root is None else use_root
    for p in paths:
        if not p.startswith("/") or p.rstrip("/") in ("", "/proc", "/sys", "/dev"):
            raise AdbError(f"Refusing to pull {p!r}: give absolute paths below / such as /system or /vendor/etc.")
    probe = "; ".join(f"[ -e {quote(p)} ] && printf '%s %s\\n' {quote(p)} \"$(readlink -f {quote(p)})\"" for p in paths)
    probe += "; command -v tar >/dev/null 2>&1 && echo __HAS_TAR__; true"
    r = adb.shell(serial, probe, root=root, timeout=30)
    resolved, has_tar = [], False
    for line in r.stdout.splitlines():
        if line.strip() == "__HAS_TAR__":
            has_tar = True
        elif " " in line:
            path, real = line.split(" ", 1)
            resolved.append((path, real.strip() or path))
    reals = [real for _, real in resolved]
    chosen: list[tuple[str, str]] = []
    for path, real in resolved:
        nested = any(real != other and real.startswith(other.rstrip("/") + "/") for other in reals)
        if not nested and real not in (c[1] for c in chosen):
            chosen.append((path, real))
    missing = [p for p in paths if p not in {x[0] for x in resolved}]
    if not chosen:
        raise AdbError(f"None of {paths} exist on the device.")
    if method == "tar" and not has_tar:
        raise AdbError("The device has no tar; use method='pull'.")
    use_tar = has_tar and method in ("auto", "tar")
    out_dir.mkdir(parents=True, exist_ok=True)
    fs_root = out_dir / "fs"
    results = []
    for index, (path, real) in enumerate(chosen):
        jobs.check_cancelled()
        label = real
        if use_tar:
            expected = _used_bytes(adb, serial, real)
            tar_path = out_dir / f"{safe_name(real.strip('/').replace('/', '_'))}.tar"

            def progress(n: int, label: str = label, expected: int | None = expected, index: int = index) -> None:
                frac = min(0.99, n / expected) if expected else None
                overall = (index + frac) / len(chosen) if frac is not None else None
                jobs.report(f"{label}: {human(n)} streamed" + (f" (~{human(expected)} used)" if expected else ""), overall)

            size = adb.exec_out_to_file(
                serial, f"tar -cf - -C / {quote(real.lstrip('/'))} 2>/dev/null", tar_path, root=root, progress=progress, stall_timeout=300
            )
            entry: dict = {"path": path, "real_path": real, "method": "tar", "tar_size": human(size)}
            if extract:
                try:
                    entry.update(safe_extract_tar(tar_path, fs_root))
                except tarfile.TarError as exc:
                    entry["error"] = f"tar stream unreadable ({exc}); retry with method='pull'"
                    keep_tar = True
            if keep_tar or not extract:
                entry["tar"] = str(tar_path)
            else:
                tar_path.unlink(missing_ok=True)
        else:
            parent = fs_root / posixpath.dirname(real).lstrip("/")
            parent.mkdir(parents=True, exist_ok=True)
            failures: list[dict] = []
            jobs.report(f"pulling {real}", index / len(chosen))
            _pull_tree(adb, serial, real, parent, failures)
            entry = {"path": path, "real_path": real, "method": "pull", "unreadable": len(failures), "unreadable_examples": failures[:20]}
        results.append(entry)
    return {
        "output_dir": str(fs_root),
        "root_used": root,
        "results": results,
        "missing_on_device": missing,
        "note": None if root else "Pulled as the shell user: files only root can read were skipped. With root, more is captured.",
    }


# ------------------------------------------------------------------------------------------ info bundle

INFO_COMMANDS = [
    ("uname.txt", "uname -a; cat /proc/version", False),
    ("cmdline.txt", "cat /proc/cmdline", True),
    ("bootconfig.txt", "cat /proc/bootconfig", True),
    ("mounts.txt", "cat /proc/mounts", False),
    ("proc_partitions.txt", "cat /proc/partitions", False),
    ("packages.txt", "pm list packages -f -U", False),
    ("features.txt", "pm list features", False),
    ("libraries.txt", "pm list libraries", False),
    ("services.txt", "service list", False),
    ("hals.txt", "lshal --neat 2>/dev/null || lshal", True),
    ("processes.txt", "ps -A -o USER,PID,PPID,NAME,LABEL", True),
    ("listening_sockets.txt", "netstat -tulpn 2>/dev/null || ss -tulpn", True),
    ("kernel_modules.txt", "cat /proc/modules", True),
    ("selinux.txt", "getenforce; cat /sys/fs/selinux/policyvers 2>/dev/null", False),
    ("cpuinfo.txt", "cat /proc/cpuinfo", False),
    ("meminfo.txt", "cat /proc/meminfo", False),
]
INFO_FILES = [
    ("build.prop", "/system/build.prop"),
    ("vendor_build.prop", "/vendor/build.prop"),
    ("product_build.prop", "/product/etc/build.prop"),
    ("system_ext_build.prop", "/system_ext/etc/build.prop"),
    ("odm_build.prop", "/odm/etc/build.prop"),
    ("vendor_vintf_manifest.xml", "/vendor/etc/vintf/manifest.xml"),
    ("system_vintf_manifest.xml", "/system/etc/vintf/manifest.xml"),
]


def collect_info(adb: Adb, serial: str, out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    root = adb.root_mode(serial) is not None
    saved: dict[str, int] = {}
    failed: dict[str, str] = {}

    def save(name: str, data: bytes | str) -> None:
        raw = data.encode() if isinstance(data, str) else data
        (out_dir / name).write_bytes(raw)
        saved[name] = len(raw)

    props = adb.getprops(serial)
    save("getprop.txt", "".join(f"[{k}]: [{v}]\n" for k, v in sorted(props.items())))
    for name, cmd, wants_root in INFO_COMMANDS:
        jobs.check_cancelled()
        try:
            r = adb.shell(serial, cmd, root=root and wants_root, timeout=60)
            if r.stdout.strip():
                save(name, r.stdout)
            else:
                failed[name] = r.text.strip()[-200:] or "empty"
        except AdbError as exc:
            failed[name] = str(exc)[:200]
    for name, remote in INFO_FILES:
        data = adb.exec_out(serial, f"cat {quote(remote)} 2>/dev/null", root=root, timeout=60)
        if data:
            save(name, data)
    fstabs = adb.shell(serial, "ls /vendor/etc/fstab.* /odm/etc/fstab.* /system/etc/fstab.* 2>/dev/null", root=root, timeout=20).stdout.split()
    for remote in fstabs[:10]:
        data = adb.exec_out(serial, f"cat {quote(remote)} 2>/dev/null", root=root, timeout=30)
        if data:
            save(safe_name(remote.strip("/").replace("/", "_")), data)
    config = adb.exec_out(serial, "cat /proc/config.gz 2>/dev/null", root=root, timeout=60)
    if config[:2] == b"\x1f\x8b":
        try:
            save("kernel_config.txt", gzip.decompress(config))
        except OSError as exc:
            failed["kernel_config.txt"] = str(exc)
    else:
        failed["kernel_config.txt"] = "no /proc/config.gz (CONFIG_IKCONFIG_PROC off) or unreadable"
    if root:
        policy = adb.exec_out(serial, "cat /sys/fs/selinux/policy 2>/dev/null", root=True, timeout=120)
        if policy:
            save("sepolicy.bin", policy)
    try:
        save("partitions.json", json.dumps(list_partitions(adb, serial), indent=2))
    except AdbError as exc:
        failed["partitions.json"] = str(exc)[:200]
    summary = {
        "output_dir": str(out_dir),
        "root_used": root,
        "fingerprint": props.get("ro.build.fingerprint"),
        "files": saved,
        "unavailable": failed,
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2))
    return summary


# ------------------------------------------------------------------------------------------ flashing


def fastboot_flash(adb: Adb, serial: str | None, partition: str, image: Path, slot: str | None, dry_run: bool) -> dict:
    fb = adb.resolve_fastboot(serial)
    state = adb.fastboot_getvar(fb, "all")
    values, parts = state.get("vars", {}), state.get("partitions", {})
    plan = ["fastboot", "-s", fb, "flash", *(["--slot", slot] if slot else []), partition, str(image)]
    notes: list[str] = []
    if values.get("unlocked") == "no":
        raise AdbError(
            "The bootloader is locked, so fastboot will refuse to flash. Unlocking (after enabling OEM unlocking in "
            "Developer options) is fastboot_command(args=['flashing','unlock']) and WIPES ALL USER DATA."
        )
    info = parts.get(partition) or parts.get(f"{partition}_{(slot or values.get('current-slot', 'a'))[-1:]}") or {}
    if info.get("logical") == "yes" and values.get("is-userspace") != "yes":
        raise AdbError(
            f"{partition} is a logical (dynamic) partition and can only be flashed from fastbootd. Run "
            "fastboot_command(args=['reboot','fastboot']) first."
        )
    size = image.stat().st_size
    if info.get("size_bytes") and size > info["size_bytes"] and info.get("logical") != "yes":
        raise AdbError(f"Image is {human(size)} but {partition} is only {human(info['size_bytes'])}.")
    if dry_run:
        return {"dry_run": True, "would_run": plan, "image_size": human(size), "partition_info": info, "bootloader_vars": {k: values.get(k) for k in ("product", "unlocked", "current-slot", "is-userspace", "secure") if k in values}, "notes": notes}
    r = adb.fastboot_run(plan[3:], fb, timeout=3600)
    if not r.ok or "FAILED" in r.text:
        raise AdbError(f"fastboot flash failed:\n{r.text[-2000:]}")
    return {"flashed": partition, "serial": fb, "output": r.text[-1500:]}


def dd_flash(adb: Adb, serial: str, partition: str, image: Path, dry_run: bool) -> dict:
    if adb.root_mode(serial) is None:
        raise AdbError(ROOT_HELP)
    info = list_partitions(adb, serial)
    match = [p for p in info["partitions"] if p["name"] == partition and not p["logical"]]
    if not match:
        slots = [p["name"] for p in info["partitions"] if p["base"] == partition]
        extra = f" Use the slot-specific name: {', '.join(slots)} (current slot {info['current_slot']})." if slots else ""
        raise AdbError(f"No physical partition named {partition!r}.{extra}")
    part = match[0]
    size = image.stat().st_size
    if part["size"] is not None and size > part["size"]:
        raise AdbError(f"Image is {human(size)} but {partition} is only {human(part['size'])}.")
    local_hash = sha256_file(image)
    tmp = "/data/local/tmp/adb_mcp_flash.img"
    plan = [f"adb push {image} {tmp}", f"dd if={tmp} of={part['device']} bs=1048576 && sync", f"head -c {size} {part['device']} | sha256sum  # verify", f"rm {tmp}"]
    if dry_run:
        return {"dry_run": True, "would_run": plan, "image_size": human(size), "partition_size": part["size_human"], "image_sha256": local_hash}
    adb.push(serial, image, tmp, timeout=1800)
    try:
        adb.shell(serial, f"dd if={tmp} of={quote(part['device'])} bs=1048576 && sync", root=True, check=True, timeout=600 + size / (10 << 20))
        r = adb.shell(serial, f"head -c {size} {quote(part['device'])} | sha256sum", root=True, timeout=300 + size / (40 << 20))
        written = r.stdout.split()[0] if r.stdout.strip() else None
    finally:
        adb.shell(serial, f"rm -f {tmp}", root=True, timeout=30)
    if written != local_hash:
        raise AdbError(f"Verification FAILED after writing {partition}: device sha256 {written} != image {local_hash}. Do not reboot; re-flash your backup.")
    return {"flashed": partition, "device": part["device"], "sha256": local_hash, "verified": True}


def sideload(adb: Adb, serial: str, image: Path, dry_run: bool) -> dict:
    plan = ["adb", "-s", serial, "sideload", str(image)]
    if dry_run:
        return {"dry_run": True, "would_run": plan, "note": "The device must be in recovery 'Apply update from ADB' (device_reboot(mode='sideload'))."}
    r = adb.run(plan[1:], timeout=3600)
    if not r.ok:
        raise AdbError(f"sideload failed: {r.text[-1500:]}")
    return {"sideloaded": image.name, "output": r.text[-1000:]}


FASTBOOT_WARNINGS = [
    (re.compile(r"\b(flashing|oem)\s+unlock"), "Unlocking the bootloader WIPES ALL USER DATA and may void warranty or trip Knox."),
    (re.compile(r"\b(flashing|oem)\s+lock"), "Re-locking with modified or mismatched images can hard-brick the device. Restore stock images first."),
    (re.compile(r"\b(erase|format)\b|(^|\s)-w(\s|$)|wipe"), "This erases partition contents."),
    (re.compile(r"set_active|--set-active"), "Changes the active boot slot; the other slot must hold bootable firmware."),
    (re.compile(r"\bflash(all)?\b|\bupdate\b"), "Writes partitions."),
]


def fastboot_warnings(args: list[str]) -> list[str]:
    joined = " ".join(args)
    return [msg for pattern, msg in FASTBOOT_WARNINGS if pattern.search(joined)]
