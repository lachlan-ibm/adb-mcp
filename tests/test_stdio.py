"""Launch the real server over stdio (as an MCP client would) and drive it against the fake device."""

import json
import os
import sys
from pathlib import Path

import anyio
from mcp import Client, StdioServerParameters

import fakedevice

SRC = Path(__file__).resolve().parents[1] / "src"


def test_stdio_session(tmp_path):
    env = fakedevice.build(tmp_path)
    env.pop("_images")
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "adb_mcp"],
        env={**os.environ, **env, "PYTHONPATH": str(SRC), "ADB_MCP_TOOLSETS": "core,ui,images"},
    )

    async def go():
        async with Client(params) as client:
            names = {t.name for t in (await client.list_tools()).tools}
            devices = await client.call_tool("adb_devices", {})
            shot = await client.call_tool("screenshot", {})
            dump = await client.call_tool("ui_dump", {"query": "Connected"})
            missing = await client.call_tool("image_info", {"path": "nope.img"})
            return names, devices, shot, dump, missing, client.instructions

    names, devices, shot, dump, missing, instructions = anyio.run(go)
    assert "app_install" not in names and "firmware_dump" not in names  # toolsets filter
    assert {"adb_devices", "screenshot", "ui_tap", "image_unpack", "job_status"} <= names
    assert json.loads(devices.content[0].text)["adb"][0]["serial"] == "FAKE0001"
    assert [c.type for c in shot.content] == ["text", "image"] and len(shot.content[1].data) > 1000
    assert "Connected devices" in dump.content[0].text
    assert missing.is_error and "not found" in missing.content[0].text
    assert "ADB_MCP_ALLOW_FLASH" in instructions
