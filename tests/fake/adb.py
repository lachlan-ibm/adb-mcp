"""Fake `adb` for tests.

Device commands really run in `sh` on the host, with absolute device paths rewritten into a fake device root
and Android-only binaries (getprop, pm, input, su, ...) provided by devtool.py. Output paths are rewritten back,
so the server sees device-style paths.
"""

import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = os.environ["FAKE_DEVICE_ROOT"]
STATE = Path(os.environ["FAKE_STATE"])
DEVBIN = os.environ["FAKE_DEVBIN"]

_REWRITE = re.compile(
    r"(?<![\w/.~-])/(?=(dev/(?!null\b|zero\b|urandom\b|random\b|tty\b)|sys/|proc/partitions\b|system\b|vendor\b|"
    r"product\b|system_ext\b|odm\b|data\b|sdcard\b|apex\b|mnt/))"
)


def load() -> dict:
    with open(STATE) as fh:
        fcntl.flock(fh, fcntl.LOCK_SH)
        return json.load(fh)


def update(fn) -> None:
    with open(STATE, "r+") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        state = json.load(fh)
        fn(state)
        fh.seek(0)
        fh.truncate()
        json.dump(state, fh)


def rewrite(cmd: str) -> str:
    cmd = _REWRITE.sub(ROOT + "/", cmd)
    return re.sub(r"(-C\s+)/(?=\s)", lambda m: m.group(1) + ROOT, cmd)


def device_path(remote: str) -> Path:
    return Path(ROOT + "/" + remote.lstrip("/"))


def fail(message: str, code: int = 1):
    sys.stderr.write(message + "\n")
    sys.exit(code)


def run_device(cmd: str, uid: int, merge_stderr: bool) -> subprocess.CompletedProcess:
    env = dict(os.environ, PATH=DEVBIN + os.pathsep + os.environ.get("PATH", ""), FAKE_UID=str(uid))
    return subprocess.run(
        ["sh", "-c", rewrite(cmd)],
        cwd=ROOT,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
    )


def readable(path: Path, uid: int) -> bool:
    return uid == 0 or bool(os.lstat(path).st_mode & 0o004) or path.is_symlink()


def pull(remote: str, local: str, uid: int) -> int:
    src = device_path(remote)
    if not os.path.lexists(src):
        fail(f"adb: error: failed to stat remote object '{remote}': No such file or directory")
    dst = Path(local)
    if dst.is_dir():
        dst = dst / src.name
    count = 0
    if src.is_file():
        if not readable(src, uid):
            fail(f"adb: error: failed to copy '{remote}' to '{dst}': remote open failed: Permission denied")
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        count = 1
    else:
        for dirpath, dirnames, filenames in os.walk(src):
            dirnames.sort()
            rel = Path(dirpath).relative_to(src)
            (dst / rel).mkdir(parents=True, exist_ok=True)
            for name in sorted(filenames) + [d for d in dirnames if (Path(dirpath) / d).is_symlink()]:
                path = Path(dirpath) / name
                target = dst / rel / name
                if path.is_symlink():
                    if os.path.lexists(target):
                        target.unlink()
                    os.symlink(os.readlink(path), target)
                    continue
                if not readable(path, uid):
                    fail(f"adb: error: failed to copy '{remote}/{rel / name}' to '{target}': remote open failed: Permission denied")
                shutil.copyfile(path, target)
                count += 1
    print(f"{remote}: {count} files pulled, 0 skipped.")
    return 0


def main(argv: list[str]) -> int:
    state = load()
    serial = None
    while argv and argv[0] in ("-s", "-t", "-H", "-P", "-d", "-e"):
        if argv[0] == "-s":
            serial = argv[1]
        argv = argv[2:] if argv[0] in ("-s", "-t", "-H", "-P") else argv[1:]
    if not argv:
        fail("adb: usage")
    cmd, args = argv[0], argv[1:]

    if cmd in ("start-server", "kill-server"):
        return 0
    if cmd == "version":
        print("Android Debug Bridge version 1.0.41\nVersion 35.0.2-fake")
        return 0
    if cmd == "devices":
        print("List of devices attached")
        for d in state["devices"]:
            extra = "" if d["state"] != "device" else f" product:fake_phone model:{d.get('model', 'Fake_Phone')} device:fake transport_id:1"
            print(f"{d['serial']}\t{d['state']}{extra}")
        print()
        return 0
    if cmd == "connect":
        print(f"connected to {args[0]}")
        return 0
    if cmd == "disconnect":
        print("disconnected everything" if not args else f"disconnected {args[0]}")
        return 0
    if cmd == "pair":
        print(f"Successfully paired to {args[0]} [guid=adb-FAKE]")
        return 0
    if cmd == "mdns":
        print("List of discovered mdns services\nadb-FAKE0001\t_adb-tls-connect._tcp\t192.168.1.50:37123")
        return 0

    ready = [d for d in state["devices"] if d["state"] in ("device", "recovery", "sideload")]
    if serial is None:
        if len(ready) != 1:
            fail("adb: error: more than one device/emulator" if ready else "adb: error: no devices/emulators found")
        serial = ready[0]["serial"]
    dev = next((d for d in state["devices"] if d["serial"] == serial), None)
    if dev is None:
        fail(f"adb: error: device '{serial}' not found")
    if dev["state"] == "unauthorized":
        fail("adb: error: device unauthorized.\nThis adb server's $ADB_VENDOR_KEYS is not set")
    uid = 0 if state.get("adbd_root") else 2000

    if cmd in ("shell", "exec-out"):
        command = " ".join(args)
        r = run_device(command, uid, merge_stderr=cmd == "exec-out")
        if cmd == "exec-out":
            sys.stdout.buffer.write(r.stdout)
            return 0
        sys.stdout.buffer.write(r.stdout.replace(ROOT.encode(), b""))
        sys.stderr.buffer.write(r.stderr.replace(ROOT.encode(), b""))
        return r.returncode
    if cmd == "pull":
        rest = [a for a in args if a != "-a"]
        return pull(rest[0], rest[1], uid)
    if cmd == "push":
        src, remote = Path(args[0]), args[1]
        dst = device_path(remote)
        if remote.endswith("/") or dst.is_dir():
            dst = dst / src.name
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, dst, dirs_exist_ok=True)
        else:
            shutil.copyfile(src, dst)
        print(f"{args[0]}: 1 file pushed, 0 skipped.")
        return 0
    if cmd in ("install", "install-multiple"):
        files = [a for a in args if not a.startswith("-")]
        if not all(Path(f).exists() for f in files):
            fail("adb: failed to stat apk")
        if any("unsigned" in Path(f).name for f in files):
            print("Performing Streamed Install")
            fail("adb: failed to install: Failure [INSTALL_PARSE_FAILED_NO_CERTIFICATES: Failed collecting certificates]")
        update(lambda s: (s["packages"].__setitem__("com.example.installed", {"system": False}), s.setdefault("installs", []).append(args)))
        print("Performing Streamed Install\nSuccess")
        return 0
    if cmd == "uninstall":
        pkg = [a for a in args if not a.startswith("-")][0]
        if pkg not in state["packages"]:
            fail("Failure [DELETE_FAILED_INTERNAL_ERROR]")
        update(lambda s: s["packages"].pop(pkg, None))
        print("Success")
        return 0
    if cmd == "root":
        if state.get("user_build"):
            fail("adbd cannot run as root in production builds")
        update(lambda s: s.__setitem__("adbd_root", True))
        print("restarting adbd as root")
        return 0
    if cmd == "unroot":
        update(lambda s: s.__setitem__("adbd_root", False))
        print("restarting adbd as non root")
        return 0
    if cmd == "remount":
        print("Remount succeeded")
        return 0
    if cmd in ("disable-verity", "enable-verity"):
        print("Verity disabled on /system\nNow reboot your device for settings to take effect")
        return 0
    if cmd == "reboot":
        update(lambda s: s.setdefault("reboots", []).append(args[0] if args else "system"))
        return 0
    if cmd == "wait-for-device":
        return 0
    if cmd == "tcpip":
        print(f"restarting in TCP mode port: {args[0]}")
        return 0
    if cmd == "bugreport":
        with zipfile.ZipFile(args[0], "w") as zf:
            zf.writestr("bugreport-fake.txt", "== dumpstate ==\n")
        print(f"Bug report copied to {args[0]}")
        return 0
    if cmd == "sideload":
        print("serving: 'ota.zip'  (~100%)\nTotal xfer: 1.00x")
        return 0
    fail(f"adb: unknown command {cmd}")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
