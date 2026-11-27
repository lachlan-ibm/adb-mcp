"""Fake `fastboot` for tests: bootloader variables, flash (writes into the fake block devices), boot, reboot."""

import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))
from adb import ROOT, load, update  # noqa: E402


def err(text: str) -> None:
    sys.stderr.write(text + "\n")


def main(argv: list[str]) -> int:
    state = load()
    serial = None
    if argv[:1] == ["-s"]:
        serial, argv = argv[1], argv[2:]
    cmd, args = argv[0], argv[1:]
    devices = state.get("fastboot_devices", [])
    if cmd == "devices":
        for d in devices:
            print(f"{d}\tfastboot")
        return 0
    if not devices or (serial and serial not in devices):
        err("< waiting for any device >")
        return 1
    vars_ = state["fastboot_vars"]
    if cmd == "getvar":
        if args[0] == "all":
            for k, v in vars_.items():
                err(f"(bootloader) {k}:{v}")
            err("all:\nFinished. Total time: 0.012s")
        else:
            err(f"{args[0]}: {vars_.get(args[0], '')}")
            err("Finished. Total time: 0.001s")
        return 0
    if cmd == "flash":
        if "--slot" in args:
            i = args.index("--slot")
            args = args[:i] + args[i + 2 :]
        part, image = args
        name = part if f"partition-size:{part}" in vars_ else f"{part}_{vars_['current-slot']}"
        target = Path(ROOT, "dev/block/by-name", name).resolve()
        if not target.exists():
            err(f"FAILED (remote: 'No such partition {part}')")
            return 1
        data = Path(image).read_bytes()
        with open(target, "r+b") as fh:
            fh.write(data)
        update(lambda s: s.setdefault("flashed", []).append(name))
        err(f"Sending '{name}' ({len(data) // 1024} KB)  OKAY\nWriting '{name}'  OKAY\nFinished. Total time: 0.050s")
        return 0
    if cmd == "boot":
        err(f"Sending 'boot.img' ({Path(args[0]).stat().st_size // 1024} KB)  OKAY\nBooting  OKAY\nFinished. Total time: 0.100s")
        update(lambda s: s.setdefault("fastboot_booted", []).append(Path(args[0]).name))
        return 0
    if cmd == "reboot":
        update(lambda s: s.setdefault("fastboot_reboots", []).append(args[0] if args else "system"))
        err("Rebooting  OKAY")
        return 0
    err(f"{' '.join(argv)}  OKAY\nFinished. Total time: 0.001s")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
