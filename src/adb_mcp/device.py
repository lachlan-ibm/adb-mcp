"""Device-level operations: info, reboot, UI automation, apps, settings and logs."""

from __future__ import annotations

import io
import math
import re
import struct
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from .adb import Adb, quote
from .errors import AdbError
from .util import sha256_file

# ------------------------------------------------------------------------------------------ info

INFO_PROPS = {
    "manufacturer": "ro.product.manufacturer",
    "brand": "ro.product.brand",
    "model": "ro.product.model",
    "device": "ro.product.device",
    "product": "ro.product.name",
    "android_version": "ro.build.version.release",
    "sdk": "ro.build.version.sdk",
    "security_patch": "ro.build.version.security_patch",
    "build_id": "ro.build.id",
    "build_type": "ro.build.type",
    "build_tags": "ro.build.tags",
    "fingerprint": "ro.build.fingerprint",
    "abi": "ro.product.cpu.abi",
    "abi_list": "ro.product.cpu.abilist",
    "hardware": "ro.hardware",
    "soc": "ro.soc.model",
    "bootloader": "ro.bootloader",
    "baseband": "gsm.version.baseband",
    "slot_suffix": "ro.boot.slot_suffix",
    "ab_update": "ro.build.ab_update",
    "virtual_ab": "ro.virtual_ab.enabled",
    "dynamic_partitions": "ro.boot.dynamic_partitions",
    "treble": "ro.treble.enabled",
    "verified_boot_state": "ro.boot.verifiedbootstate",
    "flash_locked": "ro.boot.flash.locked",
    "vbmeta_device_state": "ro.boot.vbmeta.device_state",
    "verity_mode": "ro.boot.veritymode",
    "debuggable": "ro.debuggable",
    "secure": "ro.secure",
    "crypto_state": "ro.crypto.state",
    "crypto_type": "ro.crypto.type",
}

_INFO_SCRIPT = """
echo @@uname; uname -a
echo @@selinux; getenforce 2>&1
echo @@display; wm size 2>&1; wm density 2>&1
echo @@battery; dumpsys battery 2>/dev/null | grep -E '^ +(level|status|health|temperature|AC powered|USB powered|Wireless powered):'
echo @@storage; df -h /data 2>/dev/null | tail -n 1
echo @@uptime; uptime 2>&1
echo @@user; id 2>&1
"""
_BATTERY_STATUS = {"1": "unknown", "2": "charging", "3": "discharging", "4": "not charging", "5": "full"}


def _sections(text: str) -> dict[str, str]:
    out: dict[str, list[str]] = {}
    current = None
    for line in text.splitlines():
        if line.startswith("@@"):
            current = line[2:].strip()
            out[current] = []
        elif current:
            out[current].append(line)
    return {k: "\n".join(v).strip() for k, v in out.items()}


def device_info(adb: Adb, serial: str) -> dict:
    props = adb.getprops(serial)
    info: dict = {"serial": serial}
    for key, prop in INFO_PROPS.items():
        if props.get(prop):
            info[key] = props[prop]
    sec = _sections(adb.shell(serial, _INFO_SCRIPT, timeout=40).stdout)
    info["kernel"] = sec.get("uname")
    info["selinux"] = sec.get("selinux")
    info["display"] = " / ".join(sec.get("display", "").splitlines())
    battery = dict(re.findall(r"^\s*([\w ]+):\s*(.+)$", sec.get("battery", ""), re.M))
    if battery:
        info["battery"] = {
            "level": battery.get("level"),
            "status": _BATTERY_STATUS.get(battery.get("status", ""), battery.get("status")),
            "temperature_c": float(battery["temperature"]) / 10 if battery.get("temperature", "").isdigit() else None,
        }
    info["data_storage"] = sec.get("storage")
    info["uptime"] = sec.get("uptime")
    info["shell_identity"] = sec.get("user")
    info["root"] = adb.root_mode(serial) or "none"
    unlocked = (
        props.get("ro.boot.flash.locked") == "0"
        or props.get("ro.boot.vbmeta.device_state") == "unlocked"
        or props.get("ro.boot.verifiedbootstate") == "orange"
    )
    info["bootloader_unlocked"] = unlocked
    return info


# ------------------------------------------------------------------------------------------ reboot

REBOOT_ARGS = {
    "system": [],
    "bootloader": ["bootloader"],
    "recovery": ["recovery"],
    "fastboot": ["fastboot"],
    "sideload": ["sideload"],
    "sideload-auto-reboot": ["sideload-auto-reboot"],
    "edl": ["edl"],
}


def reboot(adb: Adb, serial: str, mode: str) -> str:
    try:
        r = adb.run(["-s", serial, "reboot", *REBOOT_ARGS[mode]], timeout=60)
    except AdbError as exc:
        if "closed" in str(exc):  # the device dropped the connection while rebooting: expected
            return f"Rebooting {serial} into {mode}."
        raise
    if not r.ok:
        raise AdbError(f"reboot failed: {r.text}")
    return f"Rebooting {serial} into {mode}."


def wait_for_boot(adb: Adb, serial: str, timeout: float = 300) -> float:
    start = time.monotonic()
    adb.run(["-s", serial, "wait-for-device"], timeout=timeout)
    while time.monotonic() - start < timeout:
        try:
            if adb.shell(serial, "getprop sys.boot_completed", timeout=15).stdout.strip() == "1":
                return round(time.monotonic() - start, 1)
        except AdbError:
            pass
        time.sleep(2)
    raise AdbError(f"{serial} did not finish booting within {timeout:.0f}s")


# ------------------------------------------------------------------------------------------ screen

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def screenshot(adb: Adb, serial: str) -> tuple[bytes, int, int]:
    raw = adb.exec_out(serial, "screencap -p 2>/dev/null", timeout=30)
    start = raw.find(PNG_MAGIC)  # some builds print warnings before the PNG
    if start < 0:
        snippet = raw[:200].decode(errors="replace").strip()
        raise AdbError("screencap returned no image" + (f": {snippet}" if snippet else " (screen off, or a secure window?)"))
    png = raw[start:]
    width, height = struct.unpack(">II", png[16:24])
    return png, width, height


def scale_png(png: bytes, width: int, height: int, max_edge: int = 1568, max_pixels: int = 1_150_000) -> tuple[bytes, int, int, float, str | None]:
    """Downscale so the model sees the image at the size we report (avoids silent re-scaling)."""
    factor = min(1.0, max_edge / max(width, height), math.sqrt(max_pixels / (width * height)))
    if factor >= 0.999:
        return png, width, height, 1.0, None
    try:
        from PIL import Image
    except ImportError:
        return png, width, height, 1.0, "Pillow is not installed, so the screenshot is full resolution"
    im = Image.open(io.BytesIO(png)).convert("RGB")
    new_w, new_h = max(1, round(width * factor)), max(1, round(height * factor))
    im = im.resize((new_w, new_h), Image.LANCZOS)
    buf = io.BytesIO()
    im.save(buf, "PNG", compress_level=6)
    return buf.getvalue(), new_w, new_h, new_w / width, None


def screen_size(adb: Adb, serial: str) -> tuple[int, int]:
    """Current logical display size in the current orientation (the space `input` uses)."""
    r = adb.shell(serial, "dumpsys window displays 2>/dev/null | grep -m 1 -o 'cur=[0-9]*x[0-9]*'; wm size", timeout=20)
    for pattern in (r"cur=(\d+)x(\d+)", r"Override size: (\d+)x(\d+)", r"Physical size: (\d+)x(\d+)"):
        m = re.search(pattern, r.stdout)
        if m:
            return int(m.group(1)), int(m.group(2))
    raise AdbError(f"Could not read the screen size: {r.text[-300:]}")


# ------------------------------------------------------------------------------------------ UI tree

UI_DUMP_PATH = "/data/local/tmp/adb_mcp_ui.xml"
_BOUNDS = re.compile(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]")
_FLAGS = ("clickable", "long-clickable", "scrollable", "checkable", "checked", "focused", "selected", "password")


def ui_dump_xml(adb: Adb, serial: str, compressed: bool = True) -> str:
    last = ""
    attempts = ["--compressed ", "--compressed ", ""] if compressed else ["", ""]
    for flags in attempts:
        r = adb.shell(
            serial,
            f"uiautomator dump {flags}{UI_DUMP_PATH} >/dev/null 2>&1; cat {UI_DUMP_PATH} 2>/dev/null; rm -f {UI_DUMP_PATH}",
            timeout=45,
        )
        start, end = r.stdout.find("<?xml"), r.stdout.rfind("</hierarchy>")
        if start >= 0 and end > start:
            return r.stdout[start : end + len("</hierarchy>")]
        last = r.text
        time.sleep(0.7)
    raise AdbError(
        "uiautomator dump failed. Usual causes: screen off or locked, an animation that never settles "
        "(retry, or system_toggle(feature='animations', enabled=false)), or another UiAutomation client "
        f"(Appium / UIAutomator2 server) holding the service. Last output: {last[-300:]}"
    )


def parse_ui(xml: str) -> list[dict]:
    root = ET.fromstring(xml)
    nodes = []
    for el in root.iter("node"):
        m = _BOUNDS.match(el.get("bounds", ""))
        if not m:
            continue
        x1, y1, x2, y2 = map(int, m.groups())
        node = {
            "text": el.get("text") or "",
            "desc": el.get("content-desc") or "",
            "id": el.get("resource-id") or "",
            "class": (el.get("class") or "").rsplit(".", 1)[-1],
            "package": el.get("package") or "",
            "bounds": [x1, y1, x2, y2],
            "center": [(x1 + x2) // 2, (y1 + y2) // 2],
            "enabled": el.get("enabled") != "false",
        }
        for flag in _FLAGS:
            node[flag.replace("-", "_")] = el.get(flag) == "true"
        nodes.append(node)
    return nodes


def foreground(adb: Adb, serial: str) -> str | None:
    r = adb.shell(
        serial,
        "dumpsys activity activities 2>/dev/null | grep -m 3 -E 'topResumedActivity|mResumedActivity|ResumedActivity:'",
        timeout=20,
    )
    m = re.search(r"u\d+ (\S+/\S+?)[\s}]", r.stdout)
    if m:
        return m.group(1)
    r = adb.shell(serial, "dumpsys window 2>/dev/null | grep -m 1 mCurrentFocus", timeout=20)
    m = re.search(r"u\d+ (\S+?)\}", r.stdout)
    return m.group(1) if m else None


def _interesting(node: dict) -> bool:
    return bool(node["text"] or node["desc"] or node["id"] or node["clickable"] or node["scrollable"] or node["checkable"])


def format_ui(nodes: list[dict], query: str | None, all_nodes: bool, max_nodes: int) -> tuple[str, int]:
    q = query.lower() if query else None
    lines, shown = [], 0
    for i, n in enumerate(nodes):
        if q and q not in f"{n['text']} {n['desc']} {n['id']}".lower():
            continue
        if not (all_nodes or q or _interesting(n)):
            continue
        if shown >= max_nodes:
            break
        bits = [f"#{i}", n["class"] or "View"]
        if n["text"]:
            bits.append(repr(n["text"][:80]))
        if n["desc"]:
            bits.append(f"desc={n['desc'][:60]!r}")
        if n["id"]:
            bits.append(f"id={n['id']}")
        bits.append(f"center=({n['center'][0]},{n['center'][1]})")
        x1, y1, x2, y2 = n["bounds"]
        bits.append(f"[{x1},{y1}][{x2},{y2}]")
        flags = [f for f in ("clickable", "long_clickable", "scrollable", "checkable", "checked", "focused", "selected", "password") if n[f]]
        if not n["enabled"]:
            flags.append("disabled")
        if flags:
            bits.append("{" + ",".join(flags) + "}")
        lines.append(" ".join(bits))
        shown += 1
    return "\n".join(lines), shown


def find_nodes(nodes: list[dict], text: str | None, resource_id: str | None, desc: str | None, exact: bool) -> list[dict]:
    def match(value: str, wanted: str | None) -> bool:
        if wanted is None:
            return True
        return value == wanted if exact else wanted.lower() in value.lower()

    hits = [n for n in nodes if match(n["text"], text) and match(n["id"], resource_id) and match(n["desc"], desc)]
    hits = [n for n in hits if n["bounds"][2] > n["bounds"][0] and n["bounds"][3] > n["bounds"][1]]
    if text and not exact:  # exact (case-insensitive) text matches first, then document order
        hits.sort(key=lambda n: n["text"].lower() != text.lower())
    return hits


# ------------------------------------------------------------------------------------------ input

KEY_ALIASES = {
    "backspace": "DEL",
    "delete": "FORWARD_DEL",
    "return": "ENTER",
    "recents": "APP_SWITCH",
    "overview": "APP_SWITCH",
    "esc": "ESCAPE",
    "up": "DPAD_UP",
    "down": "DPAD_DOWN",
    "left": "DPAD_LEFT",
    "right": "DPAD_RIGHT",
    "center": "DPAD_CENTER",
    "lock": "SLEEP",
}


def keycode(name: str) -> str:
    raw = name.strip()
    if raw.isdigit():
        return raw
    key = KEY_ALIASES.get(raw.lower(), raw).upper().replace(" ", "_").replace("-", "_")
    return key if key.startswith("KEYCODE_") else f"KEYCODE_{key}"


def _input(adb: Adb, serial: str, args: str) -> str:
    r = adb.shell(serial, f"input {args}", timeout=30)
    if not r.ok or re.search(r"Exception|Error:|Unknown command|usage:", r.text):
        raise AdbError(f"input {args.split()[0]} failed: {r.text[-500:]}")
    return r.text


def tap(adb: Adb, serial: str, x: int, y: int) -> None:
    _input(adb, serial, f"tap {int(x)} {int(y)}")


def long_press(adb: Adb, serial: str, x: int, y: int, duration_ms: int) -> None:
    _input(adb, serial, f"swipe {int(x)} {int(y)} {int(x)} {int(y)} {int(duration_ms)}")


def swipe(adb: Adb, serial: str, x1: int, y1: int, x2: int, y2: int, duration_ms: int) -> None:
    _input(adb, serial, f"swipe {int(x1)} {int(y1)} {int(x2)} {int(y2)} {int(duration_ms)}")


def keys(adb: Adb, serial: str, names: list[str], long: bool = False) -> list[str]:
    codes = [keycode(n) for n in names]
    _input(adb, serial, "keyevent " + ("--longpress " if long else "") + " ".join(codes))
    return codes


def type_text(adb: Adb, serial: str, text: str, clear_first: bool = False, submit: bool = False) -> None:
    bad = sorted({c for c in text if ord(c) > 126 or (ord(c) < 32 and c not in "\n\t")})
    if bad:
        raise AdbError(
            f"`input text` can only type printable ASCII (got {''.join(bad)!r}). For other characters install "
            "ADBKeyBoard (github.com/senzhk/ADBKeyBoard), select it as the keyboard, then use adb_shell: "
            "am broadcast -a ADB_INPUT_TEXT --es msg '<text>'"
        )
    if clear_first:
        r = adb.shell(serial, "input keycombination 113 29 && input keyevent 67", timeout=20)  # Ctrl+A, Del (Android 13+)
        if not r.ok or "Error" in r.text or "Unknown" in r.text:
            _input(adb, serial, "keyevent KEYCODE_MOVE_END")
            _input(adb, serial, "keyevent " + " ".join(["KEYCODE_DEL"] * 120))
    for index, line in enumerate(text.split("\n")):
        if index:
            _input(adb, serial, "keyevent KEYCODE_ENTER")
        for chunk_start in range(0, len(line), 200):  # long strings are unreliable in one call
            chunk = line[chunk_start : chunk_start + 200]
            parts = chunk.split("\t")
            for j, part in enumerate(parts):
                if j:
                    _input(adb, serial, "keyevent KEYCODE_TAB")
                if part:
                    _input(adb, serial, "text " + quote(part.replace(" ", "%s")))
    if submit:
        _input(adb, serial, "keyevent KEYCODE_ENTER")


# ------------------------------------------------------------------------------------------ apps

INSTALL_HINTS = {
    "INSTALL_FAILED_UPDATE_INCOMPATIBLE": "The installed app has a different signature: uninstall it first (deletes its data).",
    "INSTALL_FAILED_VERSION_DOWNGRADE": "A newer version is installed: pass allow_downgrade=true or uninstall first.",
    "INSTALL_FAILED_TEST_ONLY": "The APK is marked testOnly: pass allow_test=true.",
    "INSTALL_PARSE_FAILED_NO_CERTIFICATES": "Unsigned APK, or its signature broke after modification: zipalign and re-sign it with apksigner.",
    "INSTALL_FAILED_INVALID_APK": "Invalid APK or incomplete split set: pass every split APK in one call.",
    "INSTALL_FAILED_NO_MATCHING_ABIS": "Native libraries don't match the device ABI (see device_info abi_list).",
    "INSTALL_FAILED_INSUFFICIENT_STORAGE": "Not enough free space on the device.",
    "INSTALL_FAILED_USER_RESTRICTED": "USB installs are blocked: on Xiaomi/HyperOS enable 'Install via USB' in Developer options; otherwise check device policy.",
    "INSTALL_FAILED_OLDER_SDK": "The app's minSdk is higher than the device's API level.",
    "INSTALL_FAILED_DEPRECATED_SDK_VERSION": "targetSdk is too old for Android 14+: pass bypass_low_target_sdk=true.",
    "INSTALL_FAILED_ALREADY_EXISTS": "Already installed: pass replace=true.",
    "INSTALL_FAILED_VERIFICATION_FAILURE": "The package verifier rejected it: turn off 'Verify apps over USB' in Developer options.",
    "INSTALL_FAILED_SHARED_USER_INCOMPATIBLE": "sharedUserId signature mismatch (typical for modified system apps).",
    "INSTALL_FAILED_DUPLICATE_PERMISSION": "Another installed app already defines one of this app's permissions.",
}


def list_packages(adb: Adb, serial: str, filter_text: str | None, kind: str, include_paths: bool) -> list[dict]:
    flags = {"third_party": "-3", "system": "-s", "disabled": "-d", "enabled": "-e"}.get(kind, "")
    cmd = f"pm list packages -U {'-f ' if include_paths else ''}{flags}"
    if filter_text:
        cmd += " " + quote(filter_text)
    r = adb.shell(serial, cmd, timeout=60, check=True)
    out = []
    for line in r.stdout.splitlines():
        if not line.startswith("package:"):
            continue
        body = line[len("package:") :].strip()
        uid = None
        m = re.search(r"\s+uid:(\d+)$", body)
        if m:
            uid, body = int(m.group(1)), body[: m.start()]
        entry: dict = {}
        if include_paths and "=" in body:
            path, _, name = body.rpartition("=")
            entry["path"] = path
        else:
            name = body
        entry = {"package": name, **entry}
        if uid is not None:
            entry["uid"] = uid
        out.append(entry)
    return sorted(out, key=lambda e: e["package"])


def _device_abis(adb: Adb, serial: str) -> list[str]:
    r = adb.shell(serial, "getprop ro.product.cpu.abilist", timeout=15)
    return [a.strip() for a in r.stdout.strip().split(",") if a.strip()]


_ABI_TOKENS = ("arm64_v8a", "armeabi_v7a", "armeabi", "x86_64", "x86", "mips64", "mips", "riscv64")


def _bundle_apks(bundle: Path, workdir: Path, abis: list[str]) -> tuple[list[Path], list[str]]:
    """Pull the APKs out of .apks/.xapk/.apkm bundles, dropping splits for ABIs the device lacks."""
    wanted = {a.replace("-", "_") for a in abis}
    notes, out = [], []
    with zipfile.ZipFile(bundle) as zf:
        names = [n for n in zf.namelist() if n.lower().endswith(".apk")]
        if any(n.endswith("universal.apk") for n in names):
            names = [n for n in names if n.endswith("universal.apk")]
        for name in names:
            base = Path(name).name
            abi = next((t for t in _ABI_TOKENS if f".{t}." in base or base.endswith(f"_{t}.apk") or f"config.{t}" in base), None)
            if abi and abi not in wanted:
                notes.append(f"skipped {base} (ABI {abi} not supported by the device)")
                continue
            dest = workdir / f"{len(out):02d}_{base}"
            dest.write_bytes(zf.read(name))
            out.append(dest)
        if any(n.lower().endswith(".obb") for n in zf.namelist()):
            notes.append("bundle contains OBB files: push them to /sdcard/Android/obb/<package>/ with file_push")
    if not out:
        raise AdbError(f"No installable APKs found in {bundle.name}")
    return out, notes


def install(
    adb: Adb,
    serial: str,
    paths: list[Path],
    *,
    replace: bool,
    grant: bool,
    downgrade: bool,
    allow_test: bool,
    bypass_low_target_sdk: bool,
) -> dict:
    flags = [f for f, on in (("-r", replace), ("-g", grant), ("-d", downgrade), ("-t", allow_test)) if on]
    if bypass_low_target_sdk:
        flags.append("--bypass-low-target-sdk-block")
    notes: list[str] = []
    with tempfile.TemporaryDirectory(prefix="adb-mcp-") as tmp:
        apks: list[Path] = []
        for p in paths:
            if p.suffix.lower() in (".apks", ".xapk", ".apkm") or (p.suffix.lower() == ".zip" and zipfile.is_zipfile(p)):
                found, more = _bundle_apks(p, Path(tmp), _device_abis(adb, serial))
                apks += found
                notes += more
            else:
                apks.append(p)
        verb = "install" if len(apks) == 1 else "install-multiple"
        r = adb.run(["-s", serial, verb, *flags, *map(str, apks)], timeout=900)
    text = r.text.strip()
    if r.ok and "Success" in text:
        return {"status": "success", "apks": [p.name for p in apks], "output": text[-500:], "notes": notes}
    code = re.search(r"(INSTALL_[A-Z_]+)", text)
    hint = INSTALL_HINTS.get(code.group(1), "") if code else ""
    raise AdbError(f"Install failed: {text[-1500:]}" + (f"\nHint: {hint}" if hint else ""))


def uninstall(adb: Adb, serial: str, package: str, keep_data: bool, user_only: bool) -> str:
    if user_only:
        r = adb.shell(serial, f"pm uninstall {'-k ' if keep_data else ''}--user 0 {quote(package)}", timeout=120)
    else:
        r = adb.run(["-s", serial, "uninstall", *(["-k"] if keep_data else []), package], timeout=120)
    text = r.text.strip()
    if "Success" in text:
        if user_only:
            return f"Removed {package} for user 0. The APK stays on the system partition; restore with app_manage(action='install_existing')."
        return f"Uninstalled {package}."
    hint = ""
    if "DELETE_FAILED_INTERNAL_ERROR" in text or "system" in text.lower():
        hint = " System apps can't be fully uninstalled: use user_only=true to remove them for the current user."
    raise AdbError(f"Uninstall failed: {text[-800:]}.{hint}")


def _field(text: str, name: str) -> str | None:
    m = re.search(rf"\b{re.escape(name)}=([^\s,]+)", text)
    return m.group(1) if m else None


def app_info(adb: Adb, serial: str, package: str) -> tuple[dict, str]:
    r = adb.shell(serial, f"dumpsys package {quote(package)}", timeout=60)
    text = r.stdout
    marker = f"Package [{package}]"
    if marker not in text:
        raise AdbError(f"Package {package!r} is not installed (see app_list).")
    section = text[text.index(marker) :]
    info: dict = {"package": package}
    for key in (
        "versionName",
        "versionCode",
        "minSdk",
        "targetSdk",
        "codePath",
        "dataDir",
        "primaryCpuAbi",
        "installerPackageName",
        "firstInstallTime",
        "lastUpdateTime",
        "userId",
        "appId",
    ):
        value = _field(section, key)
        if value:
            info[key] = value
    for key in ("firstInstallTime", "lastUpdateTime"):
        m = re.search(rf"{key}=([0-9-]+ [0-9:]+)", section)
        if m:
            info[key] = m.group(1)
    flags = re.search(r"\bflags=\[ ([^\]]*) \]", section)
    if flags:
        info["flags"] = flags.group(1).split()
    user0 = re.search(r"User 0:.*", section)
    if user0:
        info["user0"] = dict(re.findall(r"(\w+)=(\S+)", user0.group(0)))
    runtime = re.search(r"runtime permissions:\n((?:\s+[\w.]+: granted=\w+.*\n?)+)", section)
    if runtime:
        info["runtime_permissions"] = {
            name: granted == "true" for name, granted in re.findall(r"([\w.]+): granted=(\w+)", runtime.group(1))
        }
    install = re.search(r"install permissions:\n((?:\s+[\w.]+: granted=\w+.*\n?)+)", section)
    if install:
        info["install_permissions"] = sorted(n for n, g in re.findall(r"([\w.]+): granted=(\w+)", install.group(1)) if g == "true")
    paths = adb.shell(serial, f"pm path {quote(package)}", timeout=20).stdout
    info["apk_paths"] = [ln[len("package:") :].strip() for ln in paths.splitlines() if ln.startswith("package:")]
    launcher = adb.shell(serial, f"cmd package resolve-activity --brief -c android.intent.category.LAUNCHER {quote(package)}", timeout=20).stdout
    last = launcher.strip().splitlines()[-1:] if launcher.strip() else []
    if last and "/" in last[0]:
        info["launcher_activity"] = last[0].strip()
    return info, section


def pull_apk(adb: Adb, serial: str, package: str, dest_dir: Path) -> dict:
    r = adb.shell(serial, f"pm path {quote(package)}", timeout=20)
    remote = [ln[len("package:") :].strip() for ln in r.stdout.splitlines() if ln.startswith("package:")]
    if not remote:
        raise AdbError(f"Package {package!r} not found (or it has no APK path).")
    out = dest_dir / package
    out.mkdir(parents=True, exist_ok=True)
    files = []
    for path in remote:
        local = out / Path(path).name
        adb.pull(serial, path, local, timeout=600)
        files.append({"remote": path, "local": str(local), "size": local.stat().st_size, "sha256": sha256_file(local)})
    return {"package": package, "dir": str(out), "files": files}


def app_start(
    adb: Adb,
    serial: str,
    *,
    package: str | None,
    activity: str | None,
    action: str | None,
    data_uri: str | None,
    category: str | None,
    mime_type: str | None,
    extras: dict | None,
    wait: bool,
    stop_first: bool,
) -> str:
    if not (package or action or data_uri):
        raise AdbError("Pass a package, or an action/data_uri for an implicit intent.")
    component = None
    if activity:
        if "/" in activity:
            component = activity
        elif package:
            component = f"{package}/{activity}"
        else:
            raise AdbError("activity needs package too (or pass activity as 'pkg/.Activity').")
    elif package and not (action or data_uri):
        r = adb.shell(serial, f"cmd package resolve-activity --brief -c android.intent.category.LAUNCHER {quote(package)}", timeout=20)
        lines = r.stdout.strip().splitlines()
        if lines and "/" in lines[-1]:
            component = lines[-1].strip()
        else:
            r = adb.shell(serial, f"monkey -p {quote(package)} -c android.intent.category.LAUNCHER 1", timeout=30)
            if "No activities found" in r.text or "Error" in r.text:
                raise AdbError(f"{package} has no launcher activity (or isn't installed): {r.text[-300:]}")
            return f"Launched {package} via monkey."
    parts = ["am", "start"]
    if wait:
        parts.append("-W")
    if stop_first:
        parts.append("-S")
    if action:
        parts += ["-a", quote(action)]
    if data_uri:
        parts += ["-d", quote(data_uri)]
    if mime_type:
        parts += ["-t", quote(mime_type)]
    if category:
        parts += ["-c", quote(category)]
    for key, value in (extras or {}).items():
        if isinstance(value, bool):
            parts += ["--ez", quote(key), "true" if value else "false"]
        elif isinstance(value, int):
            parts += ["--el" if abs(value) > 2**31 - 1 else "--ei", quote(key), str(value)]
        elif isinstance(value, float):
            parts += ["--ef", quote(key), str(value)]
        else:
            parts += ["--es", quote(key), quote(str(value))]
    if component:
        parts += ["-n", quote(component)]
    elif package:
        parts.append(quote(package))
    r = adb.shell(serial, " ".join(parts), timeout=60)
    if re.search(r"^Error|Exception|does not exist|unable to resolve", r.text, re.M | re.I):
        raise AdbError(f"am start failed: {r.text[-800:]}")
    return r.text.strip()


APP_ACTIONS = ("force_stop", "clear_data", "enable", "disable", "install_existing", "grant", "revoke", "appop")


def app_manage(adb: Adb, serial: str, package: str, action: str, permission: str | None, appop: str | None, mode: str | None) -> str:
    pkg = quote(package)
    if action in ("grant", "revoke"):
        if not permission:
            raise AdbError(f"{action} needs `permission`, e.g. android.permission.CAMERA")
        perm = permission if "." in permission else f"android.permission.{permission}"
        cmd = f"pm {action} {pkg} {quote(perm)}"
    elif action == "appop":
        if not (appop and mode):
            raise AdbError("appop needs `appop` (e.g. SYSTEM_ALERT_WINDOW, RUN_IN_BACKGROUND) and `appop_mode` (allow|ignore|deny|default|foreground)")
        cmd = f"appops set {pkg} {quote(appop)} {quote(mode)}"
    else:
        cmd = {
            "force_stop": f"am force-stop {pkg}",
            "clear_data": f"pm clear {pkg}",
            "enable": f"pm enable {pkg}",
            "disable": f"pm disable-user --user 0 {pkg}",
            "install_existing": f"cmd package install-existing {pkg}",
        }[action]
    r = adb.shell(serial, cmd, timeout=60)
    text = r.text.strip()
    if not r.ok or re.search(r"Exception|Error|Failed|Unknown", text):
        raise AdbError(f"{action} failed: {text[-800:]}")
    return text or f"{action} done for {package}."


# ------------------------------------------------------------------------------------------ settings

NAMESPACES = ("system", "secure", "global")


def settings_get(adb: Adb, serial: str, namespace: str, key: str | None, contains: str | None) -> dict:
    if key:
        r = adb.shell(serial, f"settings get {namespace} {quote(key)}", timeout=20, check=True)
        value = r.stdout.strip()
        return {"namespace": namespace, "key": key, "value": None if value == "null" else value}
    r = adb.shell(serial, f"settings list {namespace}", timeout=30, check=True)
    values = {}
    for line in r.stdout.splitlines():
        k, sep, v = line.partition("=")
        if sep and (not contains or contains.lower() in line.lower()):
            values[k] = v
    return {"namespace": namespace, "count": len(values), "values": values}


def settings_set(adb: Adb, serial: str, namespace: str, key: str, value: str | None) -> dict:
    if value is None:
        cmd = f"settings delete {namespace} {quote(key)}"
    else:
        cmd = f"settings put {namespace} {quote(key)} {quote(value)}"
    r = adb.shell(serial, cmd, timeout=20)
    if not r.ok or "Exception" in r.text:
        raise AdbError(f"settings failed: {r.text[-600:]}")
    after = adb.shell(serial, f"settings get {namespace} {quote(key)}", timeout=20).stdout.strip()
    return {"namespace": namespace, "key": key, "value": None if after == "null" else after}


def prop_get(adb: Adb, serial: str, name: str | None, contains: str | None) -> dict:
    if name:
        value = adb.shell(serial, f"getprop {quote(name)}", timeout=20).stdout.strip()
        return {name: value}
    props = adb.getprops(serial)
    if contains:
        props = {k: v for k, v in props.items() if contains.lower() in k.lower() or contains.lower() in v.lower()}
    return dict(sorted(props.items()))


def prop_set(adb: Adb, serial: str, name: str, value: str, root: bool) -> dict:
    r = adb.shell(serial, f"setprop {quote(name)} {quote(value)}", root=root, timeout=20)
    after = adb.shell(serial, f"getprop {quote(name)}", timeout=20).stdout.strip()
    if after != value:
        hint = (
            "ro.* properties are immutable once set; with Magisk root use adb_shell(command=\"resetprop "
            f"{name} {value}\", root=true)."
            if name.startswith("ro.")
            else "The property may need root (root=true) or be blocked by SELinux property contexts."
        )
        raise AdbError(f"setprop did not take effect (value is {after!r}). {r.text.strip()[-300:]} {hint}")
    return {name: after}


TOGGLES: dict[str, dict] = {
    "wifi": {
        "on": ["cmd wifi set-wifi-enabled enabled", "svc wifi enable"],
        "off": ["cmd wifi set-wifi-enabled disabled", "svc wifi disable"],
        "status": "settings get global wifi_on",
    },
    "mobile_data": {"on": ["svc data enable"], "off": ["svc data disable"], "status": "settings get global mobile_data"},
    "bluetooth": {
        "on": ["cmd bluetooth_manager enable", "svc bluetooth enable"],
        "off": ["cmd bluetooth_manager disable", "svc bluetooth disable"],
        "status": "settings get global bluetooth_on",
    },
    "airplane_mode": {
        "on": ["cmd connectivity airplane-mode enable"],
        "off": ["cmd connectivity airplane-mode disable"],
        "status": "settings get global airplane_mode_on",
    },
    "nfc": {"on": ["svc nfc enable"], "off": ["svc nfc disable"], "status": "settings get global nfc_on"},
    "location": {
        "on": ["cmd location set-location-enabled true", "settings put secure location_mode 3"],
        "off": ["cmd location set-location-enabled false", "settings put secure location_mode 0"],
        "status": "settings get secure location_mode",
    },
    "stay_awake": {"on": ["svc power stayon true"], "off": ["svc power stayon false"], "status": "settings get global stay_on_while_plugged_in"},
    "dark_mode": {"on": ["cmd uimode night yes"], "off": ["cmd uimode night no"], "status": "cmd uimode night"},
    "battery_saver": {
        "on": ["cmd power set-mode 1", "settings put global low_power 1"],
        "off": ["cmd power set-mode 0", "settings put global low_power 0"],
        "status": "settings get global low_power",
    },
    "do_not_disturb": {"on": ["cmd notification set_dnd priority"], "off": ["cmd notification set_dnd off"], "status": "settings get global zen_mode"},
    "animations": {
        "on": ["settings put global window_animation_scale 1; settings put global transition_animation_scale 1; settings put global animator_duration_scale 1"],
        "off": ["settings put global window_animation_scale 0; settings put global transition_animation_scale 0; settings put global animator_duration_scale 0"],
        "status": "settings get global window_animation_scale",
    },
    "auto_rotate": {"on": ["settings put system accelerometer_rotation 1"], "off": ["settings put system accelerometer_rotation 0"], "status": "settings get system accelerometer_rotation"},
    "show_touches": {"on": ["settings put system show_touches 1"], "off": ["settings put system show_touches 0"], "status": "settings get system show_touches"},
    "pointer_location": {"on": ["settings put system pointer_location 1"], "off": ["settings put system pointer_location 0"], "status": "settings get system pointer_location"},
    "screen": {
        "on": ["input keyevent KEYCODE_WAKEUP"],
        "off": ["input keyevent KEYCODE_SLEEP"],
        "status": "dumpsys power | grep -m 1 -E 'mWakefulness=|Display Power: state='",
    },
}


def system_toggle(adb: Adb, serial: str, feature: str, enabled: bool | None) -> dict:
    spec = TOGGLES[feature]
    result: dict = {"feature": feature}
    if enabled is not None:
        errors = []
        for cmd in spec["on" if enabled else "off"]:
            r = adb.shell(serial, cmd, timeout=30)
            if r.ok and not re.search(r"Unknown command|Can't find service|Exception|Error|usage:", r.text, re.I):
                result["applied"] = cmd
                break
            errors.append(f"{cmd}: {r.text.strip()[-200:] or f'exit {r.returncode}'}")
        else:
            raise AdbError(f"Could not switch {feature} {'on' if enabled else 'off'} on this Android version: " + " | ".join(errors))
        time.sleep(0.5)
    result["status"] = adb.shell(serial, spec["status"], timeout=20).stdout.strip()
    return result


# ------------------------------------------------------------------------------------------ logs


def logcat(
    adb: Adb,
    serial: str,
    *,
    lines: int,
    package: str | None,
    priority: str | None,
    tags: list[str] | None,
    grep: str | None,
    buffers: list[str] | None,
    since: str | None,
) -> str:
    parts = ["logcat", "-d", "-v", "threadtime"]
    if buffers:
        parts += ["-b", quote(",".join(buffers))]
    if since:
        parts += ["-T", quote(since)]
    else:
        parts += ["-t", str(int(lines))]
    if package:
        pid = adb.shell(serial, f"pidof {quote(package)}", timeout=15).stdout.split()
        if not pid:
            raise AdbError(f"{package} is not running (no pid); start it first or drop the package filter.")
        parts.append(f"--pid={pid[0]}")
    if tags:
        parts += [quote(f"{t}:{priority or 'V'}") for t in tags] + ["'*:S'"]
    elif priority:
        parts.append(quote(f"*:{priority}"))
    cmd = " ".join(parts)
    if grep:
        cmd += f" | grep -i -E {quote(grep)}"
    return adb.shell(serial, cmd, timeout=60).stdout
