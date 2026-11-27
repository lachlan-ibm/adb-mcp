"""Build a fake rooted A/B device (block devices, filesystem, packages, UI) for the server tests."""

import gzip
import json
import os
import stat
import sys
from pathlib import Path

import builders as B
from adb_mcp.images import lz4

HERE = Path(__file__).resolve().parent
SERIAL = "FAKE0001"
DEVICE_TOOLS = (
    "getprop setprop id su settings pm cmd am dumpsys uiautomator input screencap wm svc logcat "
    "getenforce monkey appops pidof service lshal"
).split()

UI_XML = """<?xml version='1.0' encoding='UTF-8' standalone='yes' ?><hierarchy rotation="0">
<node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="com.android.settings" content-desc="" checkable="false" checked="false" clickable="false" enabled="true" focusable="false" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[0,0][1080,2400]">
<node index="0" text="" resource-id="com.android.settings:id/search_action_bar" class="android.widget.ImageButton" package="com.android.settings" content-desc="Search settings" checkable="false" checked="false" clickable="true" enabled="true" focusable="true" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[42,160][1038,300]" />
<node index="1" text="" resource-id="com.android.settings:id/recycler_view" class="androidx.recyclerview.widget.RecyclerView" package="com.android.settings" content-desc="" checkable="false" checked="false" clickable="false" enabled="true" focusable="true" focused="false" scrollable="true" long-clickable="false" password="false" selected="false" bounds="[0,320][1080,2337]">
<node index="0" text="" resource-id="" class="android.widget.LinearLayout" package="com.android.settings" content-desc="" checkable="false" checked="false" clickable="true" enabled="true" focusable="true" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[0,320][1080,520]">
<node index="0" text="Network &amp; internet" resource-id="android:id/title" class="android.widget.TextView" package="com.android.settings" content-desc="" checkable="false" checked="false" clickable="false" enabled="true" focusable="false" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[200,360][700,420]" />
</node>
<node index="1" text="Connected devices" resource-id="android:id/title" class="android.widget.TextView" package="com.android.settings" content-desc="" checkable="false" checked="false" clickable="false" enabled="true" focusable="false" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[200,560][760,620]" />
<node index="2" text="" resource-id="android:id/switch_widget" class="android.widget.Switch" package="com.android.settings" content-desc="Wi-Fi" checkable="true" checked="true" clickable="true" enabled="true" focusable="true" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[900,700][1040,780]" />
</node></node></hierarchy>"""


def _partition_images() -> dict[str, bytes]:
    ramdisk = lz4.compress_legacy(B.cpio_archive(B.SAMPLE_RAMDISK))
    boot = B.mkbootimg(4, kernel=B.fake_kernel(), cmdline="")
    init_boot = B.mkbootimg(4, ramdisk=ramdisk)
    vendor_frag = gzip.compress(B.cpio_archive([("fstab.fake", 0o100640, b"/dev/block/by-name/userdata /data f2fs noatime latemount,wait,fileencryption=aes-256-xts\n")]), mtime=0)
    vendor_boot = B.mkvendorboot([("", 1, vendor_frag)], dtb=B.mkdtb("Fake Board rev1", ["fake,board"]), cmdline="androidboot.console=ttyMSM0", bootconfig=b"androidboot.hardware=fake\n")
    vbmeta = B.mkvbmeta(
        [
            B.avb_hash_descriptor("boot", boot),
            B.avb_hash_descriptor("init_boot", init_boot),
            B.avb_hash_descriptor("vendor_boot", vendor_boot),
            B.avb_chain_descriptor("vbmeta_system", 1, b"K" * 64),
            B.avb_property_descriptor("com.android.build.boot.security_patch", "2024-06-05"),
        ],
        rollback=3,
    ).ljust(64 << 10, b"\0")
    images = {
        "boot_a": B.add_hash_footer(boot, "boot", 1 << 20),
        "init_boot_a": B.add_hash_footer(init_boot, "init_boot", 512 << 10),
        "vendor_boot_a": B.add_hash_footer(vendor_boot, "vendor_boot", 512 << 10),
        "vbmeta_a": vbmeta,
        "dtbo_a": B.mkdtbo([B.mkdtb("Fake overlay", ["fake,overlay"])]).ljust(64 << 10, b"\0"),
        "persist": os.urandom(64 << 10),
        "misc": bytes(16 << 10),
        "userdata": os.urandom(128 << 10),
    }
    for name in ("boot", "init_boot", "vendor_boot", "vbmeta", "dtbo"):
        images[f"{name}_b"] = images[f"{name}_a"]
    return images


def build(tmp: Path) -> dict[str, str]:
    root = tmp / "device"
    bin_dir, devbin = tmp / "bin", tmp / "devbin"
    for d in (root, bin_dir, devbin):
        d.mkdir(parents=True)

    # --- block devices
    by_name = root / "dev/block/by-name"
    by_name.mkdir(parents=True)
    images = _partition_images()
    for i, (name, data) in enumerate(images.items(), start=1):
        dev = root / f"dev/block/sda{i}"
        dev.write_bytes(data)
        (by_name / name).symlink_to(f"../sda{i}")
        sysdir = root / f"sys/class/block/sda{i}"
        sysdir.mkdir(parents=True)
        (sysdir / "size").write_text(str(len(data) // 512))
    system_img = bytearray(256 << 10)
    system_img[1080:1082] = b"\x53\xef"
    (root / "dev/block/dm-0").write_bytes(bytes(system_img))
    (root / "dev/block/mapper").mkdir()
    (root / "dev/block/mapper/system_a").symlink_to("../dm-0")
    (root / "dev/block/mapper/control").write_text("")
    (root / "sys/class/block/dm-0").mkdir(parents=True)
    (root / "sys/class/block/dm-0/size").write_text(str(len(system_img) // 512))
    (root / "sys/fs/selinux").mkdir(parents=True)
    (root / "sys/fs/selinux/policy").write_bytes(b"\x8c\xff\x7c\xf9SE Linux policy")

    # --- filesystem
    files = {
        "system/build.prop": "ro.build.fingerprint=fake/fake_phone/fake:14/UP1A.240505/42:user/release-keys\n",
        "system/bin/toybox": "\x7fELF toybox",
        "system/etc/init/hw/init.rc": "on early-init\n    start ueventd\n",
        "system/etc/selinux/plat_sepolicy.cil": "(allow shell_t self (process (fork)))\n",
        "system/priv-app/Secret/Secret.apk": "PK secret",
        "vendor/build.prop": "ro.vendor.build.fingerprint=fake\n",
        "vendor/etc/fstab.fake": "/dev/block/by-name/userdata /data f2fs noatime latemount,wait\n",
        "vendor/etc/vintf/manifest.xml": "<manifest version='2.0' type='device'/>\n",
        "product/etc/build.prop": "ro.product.build.id=UP1A\n",
        "data/app/~~abc==/com.example.app-xyz==/base.apk": "PK base apk",
        "data/app/~~abc==/com.example.app-xyz==/split_config.arm64_v8a.apk": "PK split apk",
        "proc/partitions": "major minor  #blocks  name\n 8 0 1024 sda\n",
    }
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    os.chmod(root / "system/bin/toybox", 0o755)
    os.chmod(root / "system/priv-app/Secret/Secret.apk", 0o600)  # unreadable for the shell user
    (root / "system/bin/ls").symlink_to("toybox")
    (root / "system/bin/linker64").symlink_to("/apex/com.android.runtime/bin/linker64")
    (root / "data/local/tmp").mkdir(parents=True)

    # --- state, UI, screen
    from PIL import Image

    Image.new("RGB", (1080, 2400), (30, 90, 200)).save(tmp / "screen.png")
    (tmp / "ui.xml").write_text(UI_XML)
    state = {
        "devices": [{"serial": SERIAL, "state": "device", "model": "Fake_Phone"}],
        "adbd_root": False,
        "su": True,
        "props": {
            "ro.product.manufacturer": "FakeCorp",
            "ro.product.model": "Fake Phone",
            "ro.product.device": "fake",
            "ro.build.version.release": "14",
            "ro.build.version.sdk": "34",
            "ro.build.version.security_patch": "2024-06-05",
            "ro.build.fingerprint": "fake/fake_phone/fake:14/UP1A.240505/42:user/release-keys",
            "ro.build.type": "user",
            "ro.product.cpu.abi": "arm64-v8a",
            "ro.product.cpu.abilist": "arm64-v8a,armeabi-v7a,armeabi",
            "ro.boot.slot_suffix": "_a",
            "ro.boot.dynamic_partitions": "true",
            "ro.boot.verifiedbootstate": "orange",
            "ro.boot.flash.locked": "0",
            "sys.boot_completed": "1",
        },
        "settings": {"global": {"wifi_on": "0", "window_animation_scale": "1.0"}, "system": {"screen_off_timeout": "30000"}, "secure": {}},
        "packages": {
            "com.example.app": {"system": False, "uid": 10123},
            "com.android.settings": {"system": True, "uid": 1000},
            "com.android.chrome": {"system": True, "uid": 10090},
        },
        "fastboot_devices": [],
        "fastboot_vars": {
            "product": "fake",
            "unlocked": "yes",
            "current-slot": "a",
            "is-userspace": "no",
            "partition-size:boot_a": hex(1 << 20),
            "partition-size:boot_b": hex(1 << 20),
            "partition-type:boot_a": "raw",
            "is-logical:system_a": "yes",
            "partition-size:persist": hex(64 << 10),
        },
    }
    (tmp / "state.json").write_text(json.dumps(state))

    # --- executables
    for name, script in (("adb", "adb.py"), ("fastboot", "fastboot.py")):
        wrapper = bin_dir / name
        wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{HERE / "fake" / script}" "$@"\n')
        wrapper.chmod(wrapper.stat().st_mode | stat.S_IEXEC)
    for tool in DEVICE_TOOLS:
        wrapper = devbin / tool
        wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{HERE / "fake" / "devtool.py"}" {tool} "$@"\n')
        wrapper.chmod(wrapper.stat().st_mode | stat.S_IEXEC)
    return {
        "FAKE_DEVICE_ROOT": str(root),
        "FAKE_STATE": str(tmp / "state.json"),
        "FAKE_DEVBIN": str(devbin),
        "ADB_MCP_ADB": str(bin_dir / "adb"),
        "ADB_MCP_FASTBOOT": str(bin_dir / "fastboot"),
        "ADB_MCP_WORKDIR": str(tmp / "workspace"),
        "_images": json.dumps({k: len(v) for k, v in images.items()}),
    }
