"""Wrapper around the adb and fastboot CLIs: device selection, shell, root, binary streaming."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

from . import jobs
from .errors import AdbError

READY_STATES = ("device", "recovery", "sideload", "rescue")

ROOT_HELP = (
    "Root is required, but neither adbd-as-root nor a working `su` was found on the device. Options: "
    "on userdebug/eng builds and emulators call adb_root_control(action='root'); on Magisk/KernelSU/APatch "
    "devices grant the Shell app superuser access in the root manager (a prompt appears on the device the "
    "first time, so retry after accepting it); or boot a custom recovery such as TWRP, where adbd runs as "
    "root. Without root, firmware_pull_filesystem and OTA extraction (image_unpack on the OTA zip) still work."
)


def quote(value: object) -> str:
    """Quote one argument for the device's POSIX shell (mksh/toybox sh)."""
    return shlex.quote(str(value))


@dataclass
class CmdResult:
    args: list[str]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    raw: bytes = b""

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    @property
    def text(self) -> str:
        return "\n".join(p for p in (self.stdout.strip("\n"), self.stderr.strip("\n")) if p)


def _decode(data: bytes | None) -> str:
    return (data or b"").decode("utf-8", errors="replace")


def _display(cmd: list[str]) -> str:
    text = shlex.join(cmd)
    return text if len(text) < 400 else text[:400] + "..."


def _popen_extra() -> dict:
    if os.name == "nt":
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}
    return {}


def _uid(text: str) -> int | None:
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    if not lines:
        return None
    if lines[-1].isdigit():
        return int(lines[-1])
    m = re.search(r"uid=(\d+)", text)
    return int(m.group(1)) if m else None


def _sdk_dirs() -> Iterator[Path]:
    for env in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        if os.environ.get(env):
            yield Path(os.environ[env])
    home = Path.home()
    yield home / "Android" / "Sdk"
    yield home / "Library" / "Android" / "sdk"
    if os.environ.get("LOCALAPPDATA"):
        yield Path(os.environ["LOCALAPPDATA"]) / "Android" / "Sdk"


def find_tool(name: str, override: str | None = None) -> str | None:
    if override:
        return override
    found = shutil.which(name)
    if found:
        return found
    exe = name + (".exe" if os.name == "nt" else "")
    for sdk in _sdk_dirs():
        candidate = sdk / "platform-tools" / exe
        if candidate.is_file():
            return str(candidate)
    return None


_DEVICE_LINE = re.compile(r"^(?P<serial>\S+)\s+(?P<state>no permissions|\S+)(?P<rest>.*)$")
_STATE_NOTES = {
    "unauthorized": "Unlock the device and accept the 'Allow USB debugging?' prompt (tick 'Always allow').",
    "offline": "Device is offline: reconnect the cable, toggle USB debugging, or restart adb (adb kill-server).",
    "no permissions": "Host lacks USB permission: on Linux install udev rules (android-udev-rules) or add "
    "the user to the plugdev group, then reconnect.",
    "authorizing": "Authorization in progress; retry in a few seconds.",
    "connecting": "Still connecting; retry in a few seconds.",
}


def parse_devices(output: str) -> list[dict]:
    devices = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("List of devices", "*", "adb server")):
            continue
        m = _DEVICE_LINE.match(line)
        if not m:
            continue
        entry: dict = {"serial": m["serial"], "state": m["state"]}
        for token in m["rest"].split():
            key, sep, value = token.partition(":")
            if sep and key.isidentifier() and value:
                entry[key] = value
        if entry["state"] in _STATE_NOTES:
            entry["note"] = _STATE_NOTES[entry["state"]]
        devices.append(entry)
    return devices


_TRANSPORT_ERROR = re.compile(
    r"error: (device '[^']*' not found|device not found|device offline|device unauthorized[^\n]*|"
    r"device still authorizing|no devices/emulators found|more than one device/emulator|closed|"
    r"protocol fault[^\n]*|cannot connect to daemon[^\n]*)",
    re.IGNORECASE,
)


def _transport_hint(message: str) -> str:
    low = message.lower()
    for key, note in (
        ("unauthorized", _STATE_NOTES["unauthorized"]),
        ("offline", _STATE_NOTES["offline"]),
        ("authorizing", _STATE_NOTES["authorizing"]),
        ("not found", "The device disconnected, rebooted, or the serial is wrong; call adb_devices."),
        ("no devices", "No device is connected; call adb_devices."),
        ("more than one", "Pass `serial` (see adb_devices)."),
        ("closed", "The device closed the connection (it may be rebooting or adbd restarted); retry shortly."),
    ):
        if key in low:
            return note
    return ""


class Adb:
    def __init__(self, adb_path: str | None = None, fastboot_path: str | None = None):
        self.adb = find_tool("adb", adb_path)
        self.fastboot = find_tool("fastboot", fastboot_path)
        self._server_started = False
        self._lock = threading.Lock()
        self._root_cache: dict[str, tuple[str | None, float]] = {}

    # ------------------------------------------------------------------ process plumbing

    def _exe(self, tool: str) -> str:
        exe = self.adb if tool == "adb" else self.fastboot
        if not exe:
            raise AdbError(
                f"`{tool}` was not found. Install Android SDK platform-tools "
                f"(https://developer.android.com/tools/releases/platform-tools) and put it on PATH, "
                f"or set ADB_MCP_{tool.upper()} to the binary's full path."
            )
        return exe

    def _ensure_server(self) -> None:
        # Start the adb server with no pipes attached: if a captured command started it instead,
        # the daemon could inherit our pipes and make communicate() wait forever (seen on Windows).
        if self._server_started:
            return
        with self._lock:
            if self._server_started:
                return
            try:
                subprocess.run(
                    [self._exe("adb"), "start-server"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=30,
                    **_popen_extra(),
                )
            except (OSError, subprocess.SubprocessError):
                pass
            self._server_started = True

    def run(
        self,
        args: list[str],
        *,
        tool: str = "adb",
        timeout: float | None = 60.0,
        binary: bool = False,
        input_bytes: bytes | None = None,
    ) -> CmdResult:
        exe = self._exe(tool)
        if tool == "adb":
            self._ensure_server()
        jobs.check_cancelled()
        cmd = [exe, *map(str, args)]
        try:
            # stdin is never inherited: our stdin is the MCP protocol stream.
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                **_popen_extra(),
            )
        except OSError as exc:
            raise AdbError(
                f"Could not run {exe}: {exc}. Install Android SDK platform-tools or point ADB_MCP_{tool.upper()} at the binary."
            ) from exc
        jobs.register_process(proc)
        try:
            out, err = proc.communicate(input=input_bytes, timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
            tail = _decode(out)[-1500:] if out and not binary else ""
            raise AdbError(f"Timed out after {timeout:g}s: {_display(cmd)}" + (f"\nLast output:\n{tail}" if tail else "")) from None
        finally:
            jobs.unregister_process(proc)
        jobs.check_cancelled()
        result = CmdResult(
            cmd,
            proc.returncode,
            stdout="" if binary else _decode(out),
            stderr=_decode(err),
            raw=out if binary else b"",
        )
        if tool == "adb" and result.returncode != 0:
            m = _TRANSPORT_ERROR.search(result.stderr)
            if m:
                raise AdbError(f"adb: {m.group(1)}. {_transport_hint(m.group(1))}".strip())
        return result

    # ------------------------------------------------------------------ devices

    def version(self) -> str:
        r = self.run(["version"], timeout=15)
        return " / ".join(line.strip() for line in r.stdout.splitlines()[:2] if line.strip())

    def devices(self) -> list[dict]:
        return parse_devices(self.run(["devices", "-l"], timeout=20).stdout)

    def fastboot_devices(self) -> list[dict]:
        if not self.fastboot:
            return []
        r = self.run(["devices"], tool="fastboot", timeout=20)
        found = []
        for line in r.stdout.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2:
                found.append({"serial": parts[0], "state": parts[1].strip()})
        return found

    def resolve(self, serial: str | None = None) -> str:
        """Pick the target adb device, with actionable errors when that is ambiguous or impossible."""
        if serial:
            return serial
        if os.environ.get("ANDROID_SERIAL"):
            return os.environ["ANDROID_SERIAL"]
        devs = self.devices()
        ready = [d for d in devs if d["state"] in READY_STATES]
        if len(ready) == 1:
            return ready[0]["serial"]
        if len(ready) > 1:
            listing = ", ".join(f"{d['serial']} ({d.get('model', d['state'])})" for d in ready)
            raise AdbError(f"Several devices are connected; pass `serial`. Devices: {listing}")
        if devs:
            listing = "; ".join(f"{d['serial']} is {d['state']}: {d.get('note', '')}" for d in devs)
            raise AdbError(f"No usable adb device. {listing}")
        fb = self.fastboot_devices()
        if fb:
            raise AdbError(
                f"No adb device, but {', '.join(d['serial'] for d in fb)} is in fastboot mode. Use the "
                "fastboot tools, or device_reboot(mode='system') to boot Android."
            )
        raise AdbError(
            "No devices found. Enable Developer options > USB debugging, connect the cable and accept the "
            "authorization prompt, or use adb_wireless to pair/connect over Wi-Fi."
        )

    def resolve_fastboot(self, serial: str | None = None) -> str:
        if serial:
            return serial
        devs = self.fastboot_devices()
        if len(devs) == 1:
            return devs[0]["serial"]
        if not devs:
            raise AdbError(
                "No device in fastboot mode. Reboot into it with device_reboot(mode='bootloader'), or "
                "mode='fastboot' for userspace fastbootd (needed to flash logical partitions such as system)."
            )
        raise AdbError("Several fastboot devices; pass `serial`: " + ", ".join(d["serial"] for d in devs))

    # ------------------------------------------------------------------ shell & transfer

    def shell(
        self,
        serial: str,
        command: str,
        *,
        root: bool = False,
        timeout: float | None = 60.0,
        check: bool = False,
    ) -> CmdResult:
        if root:
            command = self.root_wrap(serial, command)
        r = self.run(["-s", serial, "shell", command], timeout=timeout)
        if check and not r.ok:
            raise AdbError(f"Device command failed (exit {r.returncode}): {command[:300]}\n{r.text[-3000:]}")
        return r

    def exec_out(self, serial: str, command: str, *, root: bool = False, timeout: float | None = 60.0) -> bytes:
        """Run a command and return its raw stdout. Redirect stderr in `command`: exec-out merges it."""
        if root:
            command = self.root_wrap(serial, command)
        return self.run(["-s", serial, "exec-out", command], timeout=timeout, binary=True).raw

    def exec_out_to_file(
        self,
        serial: str,
        command: str,
        dest: Path,
        *,
        root: bool = False,
        stall_timeout: float = 120.0,
        progress: Callable[[int], None] | None = None,
    ) -> int:
        """Stream a command's stdout straight into `dest` (no device-side staging). Returns bytes written."""
        if root:
            command = self.root_wrap(serial, command)
        self._ensure_server()
        jobs.check_cancelled()
        cmd = [self._exe("adb"), "-s", serial, "exec-out", command]
        dest.parent.mkdir(parents=True, exist_ok=True)
        stalled = threading.Event()
        stop = threading.Event()
        with open(dest, "wb") as fh:
            proc = subprocess.Popen(
                cmd, stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.PIPE, **_popen_extra()
            )
            jobs.register_process(proc)

            def watch() -> None:
                last_size, last_change = -1, time.monotonic()
                while not stop.wait(0.5):
                    try:
                        size = os.fstat(fh.fileno()).st_size
                    except OSError:
                        continue
                    now = time.monotonic()
                    if size != last_size:
                        last_size, last_change = size, now
                        if progress:
                            progress(size)
                    elif now - last_change > stall_timeout:
                        stalled.set()
                        proc.kill()
                        return

            watcher = threading.Thread(target=watch, daemon=True)
            watcher.start()
            try:
                _, err = proc.communicate()
            finally:
                stop.set()
                watcher.join(timeout=2)
                jobs.unregister_process(proc)
        jobs.check_cancelled()
        size = dest.stat().st_size
        if stalled.is_set():
            raise AdbError(f"Transfer stalled for {stall_timeout:.0f}s after {size} bytes: {command[:200]}")
        message = _decode(err)
        m = _TRANSPORT_ERROR.search(message)
        if proc.returncode != 0 and m:
            raise AdbError(f"adb: {m.group(1)}. {_transport_hint(m.group(1))}".strip())
        if progress:
            progress(size)
        return size

    def pull(self, serial: str, remote: str, local: Path, *, preserve: bool = False, timeout: float | None = None) -> CmdResult:
        args = ["-s", serial, "pull", *(["-a"] if preserve else []), remote, str(local)]
        r = self.run(args, timeout=timeout)
        if not r.ok:
            raise AdbError(f"adb pull {remote} failed: {r.text.strip()[-1500:]}")
        return r

    def push(self, serial: str, local: Path, remote: str, *, timeout: float | None = None) -> CmdResult:
        r = self.run(["-s", serial, "push", str(local), remote], timeout=timeout)
        if not r.ok:
            raise AdbError(f"adb push to {remote} failed: {r.text.strip()[-1500:]}")
        return r

    # ------------------------------------------------------------------ root

    def root_mode(self, serial: str, refresh: bool = False) -> str | None:
        """'adbd' (adbd runs as root), 'su-c' (su -c CMD), 'su-0' (AOSP su 0 CMD), or None."""
        cached = self._root_cache.get(serial)
        now = time.monotonic()
        if cached and not refresh:
            mode, ts = cached
            if now - ts < (600 if mode else 30):
                return mode
        mode = None
        if _uid(self.run(["-s", serial, "shell", "id -u"], timeout=20).stdout) == 0:
            mode = "adbd"
        else:
            for probe, name in (("su -c 'id -u'", "su-c"), ("su 0 id -u", "su-0")):
                try:
                    r = self.run(["-s", serial, "shell", probe], timeout=45)
                except AdbError as exc:
                    if "Timed out" in str(exc):
                        continue
                    raise
                if r.ok and _uid(r.stdout) == 0:
                    mode = name
                    break
        self._root_cache[serial] = (mode, now)
        return mode

    def forget_root(self, serial: str | None = None) -> None:
        if serial is None:
            self._root_cache.clear()
        else:
            self._root_cache.pop(serial, None)

    def root_wrap(self, serial: str, command: str) -> str:
        mode = self.root_mode(serial)
        if mode is None:
            raise AdbError(ROOT_HELP)
        if mode == "adbd":
            return command
        if mode == "su-c":
            return f"su -c {quote(command)}"
        return f"su 0 sh -c {quote(command)}"

    # ------------------------------------------------------------------ properties

    def getprops(self, serial: str) -> dict[str, str]:
        r = self.shell(serial, "getprop", timeout=30)
        props: dict[str, str] = {}
        for line in r.stdout.splitlines():
            m = re.match(r"^\[(.*?)\]: \[(.*)\]\s*$", line)
            if m:
                props[m.group(1)] = m.group(2)
        return props

    # ------------------------------------------------------------------ fastboot

    def fastboot_run(self, args: list[str], serial: str | None = None, *, timeout: float | None = 120.0) -> CmdResult:
        prefix = ["-s", serial] if serial else []
        return self.run([*prefix, *args], tool="fastboot", timeout=timeout)

    def fastboot_getvar(self, serial: str, variable: str = "all") -> dict:
        r = self.fastboot_run(["getvar", variable], serial, timeout=60)
        text = f"{r.stderr}\n{r.stdout}"
        values: dict[str, str] = {}
        partitions: dict[str, dict] = {}
        two_level = ("partition-size", "partition-type", "is-logical", "has-slot")
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("(bootloader)"):
                line = line[len("(bootloader)") :].strip()
            if not line or line.startswith(("Finished.", "Total time", "OKAY", "all:", "getvar:")) or ":" not in line:
                continue
            first, _, rest = line.partition(":")
            if first in two_level and ":" in rest:
                part, _, value = rest.rpartition(":")
                field = {"partition-size": "size", "partition-type": "type", "is-logical": "logical", "has-slot": "has_slot"}[first]
                partitions.setdefault(part.strip(), {})[field] = value.strip()
                continue
            values[first.strip()] = rest.strip()
        if variable != "all" and variable not in values and r.text:
            values.setdefault(variable, r.text.strip().splitlines()[0])
        for part in partitions.values():
            if "size" in part:
                try:
                    part["size_bytes"] = int(part["size"], 16) if part["size"].lower().startswith("0x") else int(part["size"])
                except ValueError:
                    pass
        result: dict = {"vars": values}
        if partitions:
            result["partitions"] = partitions
        if not r.ok:
            result["error"] = r.text.strip()[-1000:]
        return result
