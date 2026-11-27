"""End-to-end tool tests: MCP client -> MCPServer -> adb wrapper -> fake adb -> sh on a fake device."""

import importlib
import json
import os
from pathlib import Path

import anyio
import pytest
from mcp import Client

import fakedevice


@pytest.fixture(scope="session")
def env(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("fake")
    values = fakedevice.build(tmp)
    values["ADB_MCP_ALLOW_FLASH"] = "1"
    os.environ.update({k: v for k, v in values.items() if not k.startswith("_")})
    return values


@pytest.fixture(scope="session")
def srv(env):
    return importlib.import_module("adb_mcp.server")


def state(env) -> dict:
    return json.loads(Path(env["FAKE_STATE"]).read_text())


def set_state(env, **changes) -> None:
    s = state(env)
    s.update(changes)
    Path(env["FAKE_STATE"]).write_text(json.dumps(s))


def call(srv, tool, /, **args):
    async def go():
        async with Client(srv.mcp) as client:
            return await client.call_tool(tool, args)

    return anyio.run(go)


def text(result) -> str:
    return "\n".join(c.text for c in result.content if c.type == "text")


def ok(srv, tool, /, **args):
    result = call(srv, tool, **args)
    assert not result.is_error, text(result)
    body = text(result)
    try:
        return json.loads(body)
    except json.JSONDecodeError:
        return body


def err(srv, tool, /, **args) -> str:
    result = call(srv, tool, **args)
    assert result.is_error, text(result)
    return text(result)


# ------------------------------------------------------------------------------- registration


def test_tools_registered_with_annotations(srv):
    async def go():
        async with Client(srv.mcp) as client:
            return (await client.list_tools()).tools

    tools = {t.name: t for t in anyio.run(go)}
    assert len(tools) == 42
    for tool in tools.values():
        assert tool.description and len(tool.description) > 30, tool.name
        assert tool.annotations is not None, tool.name
        assert "ctx" not in tool.input_schema.get("properties", {}), tool.name
    assert tools["firmware_flash"].annotations.destructive_hint is True
    assert tools["image_info"].annotations.read_only_hint is True
    schema = tools["ui_tap"].input_schema["properties"]
    assert "description" in schema["text"]
    assert set(tools["system_toggle"].input_schema["properties"]["feature"]["enum"]) >= {"wifi", "airplane_mode", "dark_mode"}


# ------------------------------------------------------------------------------- device


def test_devices_and_info(srv):
    devices = ok(srv, "adb_devices")
    assert devices["adb"][0]["serial"] == "FAKE0001" and devices["adb"][0]["model"] == "Fake_Phone"
    info = ok(srv, "device_info")
    assert info["model"] == "Fake Phone" and info["root"] == "su-c" and info["bootloader_unlocked"] is True
    assert info["battery"]["level"] == "87" and info["slot_suffix"] == "_a"


def test_errors_reach_the_model(srv, env):
    assert "not found" in err(srv, "device_info", serial="NOPE")
    s = state(env)
    set_state(env, devices=s["devices"] + [{"serial": "OTHER", "state": "device"}])
    try:
        assert "Several devices" in err(srv, "device_info")
    finally:
        set_state(env, devices=s["devices"])
    set_state(env, devices=[{"serial": "FAKE0001", "state": "unauthorized"}])
    try:
        assert "Allow USB debugging" in err(srv, "device_info")
    finally:
        set_state(env, devices=s["devices"])


def test_shell_root_and_guard(srv):
    out = ok(srv, "adb_shell", command="echo hello; ls /system/bin; exit 3")
    assert out.startswith("[exit 3]") and "hello" in out and "toybox" in out
    assert "uid=0(root)" in ok(srv, "adb_shell", command="id", root=True)
    srv.CFG.allow_flash = False
    try:
        assert "raw block device" in err(srv, "adb_shell", command="dd if=/sdcard/x of=/dev/block/by-name/boot_a")
        assert "[exit 0]" in ok(srv, "adb_shell", command="dd if=/dev/block/by-name/misc of=/dev/null bs=4096 count=1")
        assert "[exit 1]" in ok(srv, "adb_shell", command="ls /system/bin | grep mkfs")
        for bad in ("su -c 'mkfs.ext4 /dev/block/by-name/userdata'", "cat x >/dev/block/sda1", "true && blkdiscard /dev/block/sda"):
            assert "raw block device" in err(srv, "adb_shell", command=bad), bad
    finally:
        srv.CFG.allow_flash = True


def test_path_confinement(srv):
    assert "outside the allowed roots" in err(srv, "image_info", path="/etc/passwd")
    assert "outside the allowed roots" in err(srv, "file_pull", remote_path="/system/build.prop", local_path="/tmp/evil")


def test_files_and_root_pull(srv, env):
    pulled = ok(srv, "file_pull", remote_path="/system/build.prop")
    assert "fake_phone" in Path(pulled["to"]).read_text()
    secret = ok(srv, "file_pull", remote_path="/system/priv-app/Secret/Secret.apk", root=True)
    assert Path(secret["to"]).read_text() == "PK secret"
    workdir = Path(env["ADB_MCP_WORKDIR"])
    (workdir / "hello.txt").write_text("hi")
    ok(srv, "file_push", local_path="hello.txt", remote_path="/data/local/tmp/")
    assert (Path(env["FAKE_DEVICE_ROOT"]) / "data/local/tmp/hello.txt").read_text() == "hi"


def test_logcat_and_reboot(srv, env):
    assert "FATAL EXCEPTION" in ok(srv, "logcat", grep="AndroidRuntime")
    assert "boom" in ok(srv, "logcat", package="com.example.app")
    assert ok(srv, "device_reboot", mode="bootloader")["mode"] == "bootloader"
    assert state(env)["reboots"][-1] == "bootloader"


# ------------------------------------------------------------------------------- UI


def test_screenshot_scaling_and_tap_mapping(srv, env):
    result = call(srv, "screenshot", save_to="shots/full.png")
    assert not result.is_error
    kinds = [c.type for c in result.content]
    assert kinds == ["text", "image"]
    assert "Screen 1080x2400" in result.content[0].text and "scale 0.6" in result.content[0].text
    assert Path(env["ADB_MCP_WORKDIR"], "shots/full.png").read_bytes().startswith(b"\x89PNG")
    import re

    scale = float(re.search(r"scale ([0-9.]+)", result.content[0].text).group(1))
    image = result.content[1]
    assert image.mime_type == "image/png"
    out = ok(srv, "ui_tap", x=353, y=784, coord_space="screenshot")
    expected = [round(353 / scale), round(784 / scale)]
    assert out.startswith(f"Tapped ({expected[0]},{expected[1]})")
    assert state(env)["input"][-1] == ["tap", *map(str, expected)]
    assert abs(expected[0] - 540) <= 1 and abs(expected[1] - 1200) <= 1


def test_ui_dump_and_element_tap(srv, env):
    dump = ok(srv, "ui_dump")
    assert dump.startswith("Foreground: com.android.settings/.Settings | screen 1080x2400")
    assert "'Network & internet'" in dump and "center=(450,390)" in dump
    assert "desc='Search settings'" in dump and "{clickable}" in dump
    assert "Wi-Fi" in ok(srv, "ui_dump", query="wi-fi")
    assert "Tapped TextView 'Network & internet' at (450,390)" in ok(srv, "ui_tap", text="network")
    assert state(env)["input"][-1] == ["tap", "450", "390"]
    ok(srv, "ui_tap", content_desc="Search settings", long_press=True)
    assert state(env)["input"][-1] == ["swipe", "540", "230", "540", "230", "800"]
    assert "No element matched" in err(srv, "ui_tap", text="does not exist")


def test_typing_keys_swipes(srv, env):
    ok(srv, "ui_type_text", text="it's a test", submit=True)
    log = state(env)["input"]
    assert ["text", "it's%sa%stest"] in log[-2:] and log[-1] == ["keyevent", "KEYCODE_ENTER"]
    assert "ASCII" in err(srv, "ui_type_text", text="héllo")
    assert ok(srv, "ui_key", keys=["home", "back", "recents", "26"]) == "Sent KEYCODE_HOME, KEYCODE_BACK, KEYCODE_APP_SWITCH, 26"
    ok(srv, "ui_swipe", direction="up")
    assert state(env)["input"][-1] == ["swipe", "540", "1800", "540", "600", "300"]


# ------------------------------------------------------------------------------- apps & settings


def test_apps(srv, env):
    listing = ok(srv, "app_list", kind="third_party", include_paths=True)
    assert listing["packages"] == [{"package": "com.example.app", "path": "/data/app/~~abc==/com.example.app-xyz==/base.apk", "uid": 10123}]
    info = ok(srv, "app_info", package="com.example.app")
    assert info["versionName"] == "4.2.0" and info["targetSdk"] == "34"
    assert info["runtime_permissions"] == {"android.permission.CAMERA": False, "android.permission.POST_NOTIFICATIONS": True}
    assert info["launcher_activity"] == "com.example.app/.MainActivity"
    pulled = ok(srv, "app_pull_apk", package="com.example.app")
    assert [Path(f["local"]).name for f in pulled["files"]] == ["base.apk", "split_config.arm64_v8a.apk"]
    workdir = Path(env["ADB_MCP_WORKDIR"])
    (workdir / "good.apk").write_bytes(b"PK")
    (workdir / "unsigned.apk").write_bytes(b"PK")
    assert ok(srv, "app_install", apk_paths=["good.apk"], grant_permissions=True)["status"] == "success"
    assert "apksigner" in err(srv, "app_install", apk_paths=["unsigned.apk"])
    assert "Status: ok" in ok(srv, "app_start", package="com.example.app")
    assert "-n com.example.app/.MainActivity" in state(env)["started"][-1]
    ok(srv, "app_start", action="android.intent.action.VIEW", data_uri="https://example.com/a b", extras={"flag": True, "n": 3})
    assert "--ez flag true --ei n 3" in state(env)["started"][-1]
    ok(srv, "app_manage", package="com.example.app", action="grant", permission="CAMERA")
    assert state(env)["grants"][-1] == ["grant", "com.example.app", "android.permission.CAMERA"]
    assert "install_existing" in ok(srv, "app_uninstall", package="com.android.chrome", user_only=True)


def test_settings_props_toggles(srv):
    assert ok(srv, "settings_set", namespace="system", key="screen_off_timeout", value="600000")["value"] == "600000"
    assert ok(srv, "settings_get", namespace="system", key="screen_off_timeout")["value"] == "600000"
    assert ok(srv, "settings_set", namespace="system", key="screen_off_timeout", value=None)["value"] is None
    assert ok(srv, "prop_set", name="debug.fake.flag", value="1") == {"debug.fake.flag": "1"}
    assert "resetprop" in err(srv, "prop_set", name="ro.build.type", value="userdebug")
    assert ok(srv, "prop_get", contains="slot") == {"ro.boot.slot_suffix": "_a"}
    wifi = ok(srv, "system_toggle", feature="wifi", enabled=True)
    assert wifi["applied"].startswith("cmd wifi") and wifi["status"] == "1"
    bt = ok(srv, "system_toggle", feature="bluetooth", enabled=True)  # first command fails -> falls back to svc
    assert bt["applied"] == "svc bluetooth enable" and bt["status"] == "1"


# ------------------------------------------------------------------------------- firmware


def test_partitions(srv):
    info = ok(srv, "firmware_partitions")
    parts = {p["name"]: p for p in info["partitions"]}
    assert info["current_slot"] == "_a" and info["ab"] and info["dynamic_partitions"]
    assert parts["boot_a"]["size"] == 1 << 20 and parts["boot_a"]["slot"] == "a" and parts["boot_a"]["base"] == "boot"
    assert parts["persist"]["irreplaceable"] is True and parts["persist"]["slot"] is None
    assert parts["system_a"]["logical"] is True and "control" not in parts


def test_dump_verify_unpack_repack(srv, env):
    dump = ok(srv, "firmware_dump", partitions=["boot", "persist"], verify_on_device=True)
    names = {p["name"]: p for p in dump["partitions"]}
    assert set(names) == {"boot_a", "init_boot_a", "vendor_boot_a", "dtbo_a", "vbmeta_a", "persist"}
    assert all(p["status"] == "ok" for p in names.values()), dump
    out = Path(dump["output_dir"])
    device_root = Path(env["FAKE_DEVICE_ROOT"])
    for name in names:
        assert (out / f"{name}.img").read_bytes() == (device_root / "dev/block/by-name" / name).resolve().read_bytes()
    manifest = json.loads((out / "manifest.json").read_text())
    assert all(p.get("device_sha256_match") for p in manifest["partitions"])

    vb = ok(srv, "image_info", path=str(out / "vbmeta_a.img"), verify_hashes=True)
    assert {v["partition"]: v["status"] for v in vb["avb_verification"]} == {"boot": "match", "init_boot": "match", "vendor_boot": "match"}
    boot = ok(srv, "image_info", path=str(out / "boot_a.img"))
    assert boot["header_version"] == 4 and boot["kernel"]["linux_version"].startswith("6.1.75")

    unpacked = ok(srv, "image_unpack", path=str(out / "init_boot_a.img"))
    udir = Path(unpacked["output_dir"])
    rc = udir / "ramdisk/system/etc/init.rc"
    rc.write_text(rc.read_text() + "service fakesvc /system/bin/sh\n    oneshot\n")
    repacked = ok(srv, "bootimg_repack", unpacked_dir=str(udir))
    assert repacked["ramdisk"]["changes"] == {"modified": ["system/etc/init.rc"]}
    new = ok(srv, "image_info", path=repacked["output"])
    assert new["ramdisk"]["compression"] == "lz4-legacy" and new["ramdisk"]["entries"] == 10

    patched = ok(srv, "vbmeta_patch", path=str(out / "vbmeta_a.img"))
    assert patched["flags_after"] == 3

    srv.CFG.allow_flash = False
    try:
        dry = ok(srv, "firmware_flash", image_path=repacked["output"], partition="init_boot_a", method="dd", confirm=True)
        assert dry["dry_run"] is True and dry["writes_enabled"] is False
    finally:
        srv.CFG.allow_flash = True
    flashed = ok(srv, "firmware_flash", image_path=repacked["output"], partition="init_boot_a", method="dd", confirm=True)
    assert flashed["verified"] is True
    device_img = (device_root / "dev/block/by-name/init_boot_a").resolve().read_bytes()
    assert device_img.startswith(Path(repacked["output"]).read_bytes())
    assert "protected" in err(srv, "firmware_flash", image_path=repacked["output"], partition="persist", method="dd", confirm=True)


def test_dump_as_background_job(srv):
    started = ok(srv, "firmware_dump", partitions=["userdata"], method="stage", wait_seconds=0)
    assert started["status"] == "running" and started["job_id"]
    done = ok(srv, "job_status", job_id=started["job_id"], wait_seconds=60)
    assert done["status"] == "done" and done["result"]["partitions"][0]["status"] == "ok"
    assert any(j["job_id"] == started["job_id"] for j in ok(srv, "job_status")["jobs"])


def test_filesystem_pull_tar_and_pull(srv, env):
    tar = ok(srv, "firmware_pull_filesystem", paths=["/system", "/vendor", "/nonexistent"])
    fs = Path(tar["output_dir"])
    assert (fs / "system/build.prop").exists() and (fs / "vendor/etc/fstab.fake").exists()
    assert (fs / "system/bin/ls").is_symlink()
    assert "linker64 -> /apex" in (fs / "_absolute_symlinks.txt").read_text()
    assert tar["missing_on_device"] == ["/nonexistent"] and tar["root_used"] is True
    pulled = ok(srv, "firmware_pull_filesystem", paths=["/system"], method="pull", output_dir="fs-pull")
    entry = pulled["results"][0]
    assert entry["unreadable"] == 1 and entry["unreadable_examples"][0]["path"].endswith("Secret.apk")
    fs2 = Path(pulled["output_dir"])
    assert (fs2 / "system/etc/init/hw/init.rc").exists() and not (fs2 / "system/priv-app/Secret/Secret.apk").exists()


def test_collect_info(srv):
    info = ok(srv, "firmware_collect_info")
    assert {"getprop.txt", "build.prop", "vendor_vintf_manifest.xml", "vendor_etc_fstab.fake", "sepolicy.bin", "partitions.json"} <= set(info["files"])
    # the fake device reads the host's /proc, which may or may not expose config.gz
    assert ("kernel_config.txt" in info["files"]) != ("kernel_config.txt" in info["unavailable"])


def test_fastboot_flow(srv, env):
    set_state(env, fastboot_devices=["FAKEFB01"])
    try:
        vars_ = ok(srv, "fastboot_getvar")
        assert vars_["vars"]["unlocked"] == "yes" and vars_["partitions"]["boot_a"]["size_bytes"] == 1 << 20
        workdir = Path(env["ADB_MCP_WORKDIR"])
        image = workdir / "boot-test.img"
        image.write_bytes(b"ANDROID!" + bytes(4096))
        assert ok(srv, "fastboot_boot", image_path=str(image))["booted"] == "boot-test.img"
        dry = ok(srv, "firmware_flash", image_path=str(image), partition="boot")
        assert dry["dry_run"] is True and dry["would_run"][-2:] == ["boot", str(image)]
        ok(srv, "firmware_flash", image_path=str(image), partition="boot", confirm=True)
        assert state(env)["flashed"][-1] == "boot_a"
        assert "fastbootd" in err(srv, "firmware_flash", image_path=str(image), partition="system", confirm=True)
        unlock = ok(srv, "fastboot_command", args=["flashing", "unlock"])
        assert unlock["dry_run"] is True and any("WIPES ALL USER DATA" in w for w in unlock["warnings"])
        assert ok(srv, "fastboot_command", args=["getvar", "product"])["exit_code"] == 0
    finally:
        set_state(env, fastboot_devices=[])


def test_ota_extraction_tool(srv, env):
    import builders as B

    boot = B.mkbootimg(4, kernel=B.fake_kernel())
    boot += b"\0" * (-len(boot) % 4096)
    workdir = Path(env["ADB_MCP_WORKDIR"])
    (workdir / "ota.zip").write_bytes(B.mkota_zip({"boot": boot, "vendor": os.urandom(4096 * 4)}))
    info = ok(srv, "image_info", path="ota.zip")
    assert info["payload"]["partitions"][0] == {"name": "boot", "size": len(boot), "operations": ["REPLACE", "REPLACE_BZ", "REPLACE_XZ"]} or info["payload"]["partitions"][0]["name"] == "boot"
    result = ok(srv, "image_unpack", path="ota.zip", partitions=["boot"])
    assert result["extracted"][0]["sha256_verified"] is True


def test_progress_notifications_reach_the_client(srv):
    import time

    def slow():
        for step in range(1, 4):
            srv.jobs.report(f"step {step}", step / 4)
            time.sleep(1.1)
        return {"done": True}

    job = srv.JOBS.start("slow", "test job", slow)
    seen = []

    async def go():
        async def on_progress(progress, total, message):
            seen.append((progress, total, message))

        async with Client(srv.mcp) as client:
            return await client.call_tool("job_status", {"job_id": job.id, "wait_seconds": 10}, progress_callback=on_progress)

    result = anyio.run(go)
    assert json.loads(text(result))["result"] == {"done": True}
    assert seen and seen[0][1] == 100.0 and seen[0][2].startswith("step")


def test_misc_tools(srv, env):
    assert ok(srv, "adb_root_control", action="status")["root"] == "su-c"
    assert ok(srv, "adb_root_control", action="root")["output"] == "restarting adbd as root"
    assert ok(srv, "adb_root_control", action="status")["root"] == "adbd"
    assert ok(srv, "adb_root_control", action="unroot")["action"] == "unroot"
    assert "connected to 192.168.1.50:5555" in ok(srv, "adb_wireless", action="connect", address="192.168.1.50")["output"]
    assert "Successfully paired" in ok(srv, "adb_wireless", action="pair", address="192.168.1.50:37000", pairing_code="123456")["output"]
    assert "pairing_code" in err(srv, "adb_wireless", action="pair", address="192.168.1.50:37000")
    assert "_adb-tls-connect" in ok(srv, "adb_wireless", action="discover")["output"]
    report = ok(srv, "bugreport")
    assert Path(report["bugreport"]).exists()
    booted = ok(srv, "device_reboot", mode="system", wait=True)
    assert booted["boot_seconds"] >= 0
    listing = ok(srv, "settings_get", namespace="global", contains="anim")
    assert listing["values"] == {"window_animation_scale": "1.0"}
    assert ok(srv, "system_toggle", feature="animations")["status"] == "1.0"  # status only
    assert ok(srv, "system_toggle", feature="animations", enabled=False)["status"] == "0"
    assert "disabled-user" in ok(srv, "app_manage", package="com.example.app", action="disable")
    assert "appop_mode" in err(srv, "app_manage", package="com.example.app", action="appop", appop="RUN_IN_BACKGROUND")
    pulled = ok(srv, "file_pull", remote_path="/vendor/etc", root=True, local_path="vendor-etc")
    assert Path(pulled["to"], "fstab.fake").exists() and Path(pulled["to"], "vintf/manifest.xml").exists()
    set_state(env, fastboot_devices=["FAKEFB01"], devices=[])
    try:
        assert ok(srv, "device_reboot", mode="recovery")["serial"] == "FAKEFB01"
        assert state(env)["fastboot_reboots"][-1] == "recovery"
        assert "fastboot mode" in err(srv, "device_info")
    finally:
        set_state(env, fastboot_devices=[], devices=[{"serial": "FAKE0001", "state": "device", "model": "Fake_Phone"}])


def test_job_cancel(srv):
    import time

    def forever():
        while True:
            srv.jobs.check_cancelled()
            time.sleep(0.05)

    job = srv.JOBS.start("forever", "test", forever)
    assert ok(srv, "job_cancel", job_id=job.id)["status"] == "cancelled"
    assert "Unknown job_id" in err(srv, "job_status", job_id="nope")
