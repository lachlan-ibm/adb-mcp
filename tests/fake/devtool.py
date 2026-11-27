"""Android-only device binaries for the fake device (dispatched by name: getprop, pm, input, su, ...)."""

import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(__file__))
from adb import ROOT, STATE, load, update  # noqa: E402

UID = int(os.environ.get("FAKE_UID", "2000"))


def out(text: str = "") -> None:
    sys.stdout.write(text + ("\n" if text and not text.endswith("\n") else ""))


def die(text: str, code: int = 1):
    sys.stderr.write(text + "\n")
    sys.exit(code)


def getprop(args):
    props = load()["props"]
    if args:
        out(props.get(args[0], ""))
    else:
        for k in sorted(props):
            out(f"[{k}]: [{props[k]}]")


def setprop(args):
    name, value = args
    if name.startswith("ro.") and name in load()["props"]:
        die(f"Failed to set property '{name}' to '{value}'.\nSee dmesg for error reason.")
    update(lambda s: s["props"].__setitem__(name, value))


def id_(args):
    if "-u" in args:
        out(str(UID))
    elif UID == 0:
        out("uid=0(root) gid=0(root) groups=0(root) context=u:r:su:s0")
    else:
        out("uid=2000(shell) gid=2000(shell) groups=2000(shell),1004(input) context=u:r:shell:s0")


def su(args):
    if not load().get("su"):
        die("/system/bin/sh: su: inaccessible or not found", 127)
    if args[:1] != ["-c"]:
        die(f"su: invalid option -- '{args[:1]}'")
    env = dict(os.environ, FAKE_UID="0")
    sys.exit(subprocess.run(["sh", "-c", args[1]], env=env, cwd=ROOT).returncode)


def settings(args):
    verb, ns = args[0], args[1]
    if verb == "get":
        out(load()["settings"].get(ns, {}).get(args[2], "null"))
    elif verb == "put":
        update(lambda s: s["settings"].setdefault(ns, {}).__setitem__(args[2], args[3]))
    elif verb == "delete":
        update(lambda s: s["settings"].setdefault(ns, {}).pop(args[2], None))
        out("Deleted 1 rows")
    elif verb == "list":
        for k, v in sorted(load()["settings"].get(ns, {}).items()):
            out(f"{k}={v}")


def apk_paths(pkg):
    return [f"/data/app/~~abc==/{pkg}-xyz==/base.apk", f"/data/app/~~abc==/{pkg}-xyz==/split_config.arm64_v8a.apk"]


def pm(args):
    st = load()
    pkgs = st["packages"]
    if args[:2] == ["list", "packages"]:
        flags = [a for a in args[2:] if a.startswith("-")]
        filt = [a for a in args[2:] if not a.startswith("-")]
        for name in sorted(pkgs):
            info = pkgs[name]
            if "-3" in flags and info["system"] or "-s" in flags and not info["system"]:
                continue
            if filt and filt[0] not in name:
                continue
            line = "package:" + (f"{apk_paths(name)[0]}=" if "-f" in flags else "") + name
            if "-U" in flags:
                line += f" uid:{info.get('uid', 10100)}"
            out(line)
    elif args[:2] == ["list", "features"]:
        out("feature:android.hardware.camera\nfeature:android.hardware.nfc")
    elif args[:2] == ["list", "libraries"]:
        out("library:android.test.base")
    elif args[0] == "path":
        if args[1] not in pkgs:
            sys.exit(1)
        for p in apk_paths(args[1]):
            out(f"package:{p}")
    elif args[0] == "clear":
        out("Success")
    elif args[0] in ("grant", "revoke"):
        update(lambda s: s.setdefault("grants", []).append([args[0], args[1], args[2]]))
    elif args[0] == "disable-user":
        out(f"Package {args[-1]} new state: disabled-user")
    elif args[0] == "enable":
        out(f"Package {args[-1]} new state: enabled")
    elif args[0] == "uninstall":
        out("Success")
    else:
        die(f"Unknown command: {args[0]}")


def cmd(args):
    if args[:2] == ["package", "resolve-activity"]:
        pkg = args[-1]
        if pkg in load()["packages"]:
            out("priority=0 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=false")
            out(f"{pkg}/.MainActivity")
        else:
            out("No activity found")
    elif args[:2] == ["wifi", "set-wifi-enabled"]:
        update(lambda s: s["settings"]["global"].__setitem__("wifi_on", "1" if args[2] == "enabled" else "0"))
    elif args[:2] == ["uimode", "night"] and len(args) == 2:
        out("Night mode: no")
    elif args[0] == "bluetooth_manager":
        die("Can't find service: bluetooth_manager", 20)


def am(args):
    if args[0] == "start":
        comp = args[args.index("-n") + 1] if "-n" in args else "implicit"
        update(lambda s: s.setdefault("started", []).append(" ".join(args)))
        out(f"Starting: Intent {{ cmp={comp} }}\nStatus: ok\nLaunchState: COLD\nActivity: {comp}\nTotalTime: 321\nWaitTime: 330\nComplete")


DUMPSYS_PACKAGE = """Packages:
  Package [{pkg}] (c0ffee):
    userId=10123
    pkg=Package{{c0ffee {pkg}}}
    codePath=/data/app/~~abc==/{pkg}-xyz==
    flags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ALLOW_BACKUP ]
    primaryCpuAbi=arm64-v8a
    versionCode=4200 minSdk=26 targetSdk=34
    versionName=4.2.0
    dataDir=/data/user/0/{pkg}
    timeStamp=2024-06-01 10:00:00
    firstInstallTime=2024-06-01 10:00:01
    lastUpdateTime=2024-06-02 11:00:00
    installerPackageName=com.android.vending
    install permissions:
      android.permission.INTERNET: granted=true
      android.permission.ACCESS_NETWORK_STATE: granted=true
    User 0: ceDataInode=1234 installed=true hidden=false suspended=false stopped=false notLaunched=false enabled=0 instant=false
      runtime permissions:
        android.permission.CAMERA: granted=false, flags=[ USER_SENSITIVE_WHEN_GRANTED ]
        android.permission.POST_NOTIFICATIONS: granted=true, flags=[ USER_SET ]
"""


def dumpsys(args):
    if args[:1] == ["package"] and len(args) > 1:
        if args[1] in load()["packages"]:
            out(DUMPSYS_PACKAGE.format(pkg=args[1]))
        else:
            out("Unable to find package: " + args[1])
    elif args[:2] == ["activity", "activities"]:
        out("  topResumedActivity=ActivityRecord{6b3f u0 com.android.settings/.Settings t12}")
    elif args[:1] == ["battery"]:
        out("Current Battery Service state:\n  AC powered: false\n  USB powered: true\n  status: 2\n  health: 2\n  level: 87\n  temperature: 301")
    elif args[:2] == ["window", "displays"]:
        out("  Display: mDisplayId=0\n    init=1080x2400 420dpi base=1080x2400 420dpi cur=1080x2400 app=1080x2337")
    elif args[:1] == ["power"]:
        out("  mWakefulness=Awake")


def uiautomator(args):
    path = args[-1]
    with open(os.path.join(os.path.dirname(STATE), "ui.xml")) as src, open(path, "w") as dst:
        dst.write(src.read())
    out(f"UI hierchary dumped to: {path}")


def input_(args):
    update(lambda s: s.setdefault("input", []).append(args))


def screencap(args):
    with open(os.path.join(os.path.dirname(STATE), "screen.png"), "rb") as fh:
        png = fh.read()
    sys.stdout.buffer.write(b"WARNING: linker: unused DT entry\n" + png)


def wm(args):
    out({"size": "Physical size: 1080x2400", "density": "Physical density: 420"}[args[0]])


def svc(args):
    if args[0] == "data":
        update(lambda s: s["settings"]["global"].__setitem__("mobile_data", "1" if args[1] == "enable" else "0"))
    elif args[0] == "bluetooth":
        update(lambda s: s["settings"]["global"].__setitem__("bluetooth_on", "1" if args[1] == "enable" else "0"))


def logcat(args):
    if "-c" in args:
        return
    out("06-01 10:00:00.000  1000  1000 I ActivityManager: Start proc 4242:com.example.app/u0a123\n"
        "06-01 10:00:01.000  4242  4242 E AndroidRuntime: FATAL EXCEPTION: main\n"
        "06-01 10:00:01.001  4242  4242 E AndroidRuntime: java.lang.IllegalStateException: boom")


TOOLS = {
    "getprop": getprop,
    "setprop": setprop,
    "id": id_,
    "su": su,
    "settings": settings,
    "pm": pm,
    "cmd": cmd,
    "am": am,
    "dumpsys": dumpsys,
    "uiautomator": uiautomator,
    "input": input_,
    "screencap": screencap,
    "wm": wm,
    "svc": svc,
    "logcat": logcat,
    "getenforce": lambda a: out("Enforcing"),
    "monkey": lambda a: out("Events injected: 1"),
    "appops": lambda a: None,
    "pidof": lambda a: out("4242") if a and a[0] in load()["packages"] else sys.exit(1),
    "service": lambda a: out("Found 1 services:\n0\tactivity: [android.app.IActivityManager]"),
    "lshal": lambda a: out("android.hardware.fake@1.0::IFake/default"),
}

if __name__ == "__main__":
    TOOLS[sys.argv[1]](sys.argv[2:])
