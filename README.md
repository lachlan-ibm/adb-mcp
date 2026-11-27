# adb-mcp

An MCP server that gives an agent hands-on control of Android devices through `adb` and `fastboot`. It can
drive the UI, install and manage apps, change system settings, and work with firmware: dump it, pull it,
analyse it, modify it and write it back.

- **Device control:** screenshots, a UI element tree with tap targets, taps/swipes/typing/keys, intents, logcat,
  bugreports, shell (optionally as root), file transfer, reboot into any mode, wireless debugging.
- **Apps:** list, install (APKs, split APKs, `.apks/.xapk/.apkm` bundles), uninstall or debloat per user, pull
  APKs, inspect versions and permission grants, grant/revoke, app-ops, launch activities and deep links.
- **System settings:** `settings` tables, system properties, and one-call toggles (Wi-Fi, data, Bluetooth,
  airplane, location, dark mode, animations, DND, battery saver...).
- **Firmware off the device:** partition map with A/B slots and dynamic partitions; raw partition dumps streamed
  over adb with SHA-256 manifests (root); filesystem pulls of `/system`, `/vendor`, ... (no root needed); an
  analysis bundle (kernel config, SELinux policy, VINTF, HALs, services, listening sockets...).
- **Firmware analysis and modification (pure Python, no external tools):** identify any image; unpack and
  repack `boot` / `init_boot` / `vendor_boot` (header v0-v4, gzip/LZ4/xz ramdisks, MTK headers) with byte-identical
  round trips; parse AVB vbmeta, verify hash descriptors against dumps, disable verity/verification; sparse to raw;
  `super` to logical partitions; full OTA `payload.bin` extraction with hash verification; DTB/DTBO; tar(.md5).
- **Writing firmware back:** `fastboot boot` (test without flashing), `fastboot flash`, root `dd` with
  read-back verification, `adb sideload`. Writes are off by default, every write tool defaults to a dry run, and
  identity/calibration partitions are protected.

## Requirements

- Python 3.10+ and [Android SDK platform-tools](https://developer.android.com/tools/releases/platform-tools)
  (`adb`, `fastboot`) on `PATH`, or pointed to with `ADB_MCP_ADB` / `ADB_MCP_FASTBOOT`.
- USB debugging enabled on the device (Settings > About > tap Build number 7x > Developer options).
- Root is needed only for raw partition dumps and root reads/writes: adbd-as-root (userdebug/eng, emulators,
  TWRP), or Magisk / KernelSU / APatch `su` (grant the Shell app superuser the first time it asks).
- Linux: udev rules for your device (e.g. the `android-udev-rules` package) so adb has USB permission.

## Install

```bash
pip install "./adb-mcp[images]"        # Pillow is optional; it lets screenshots be downscaled
# or, as an isolated tool:
uv tool install "./adb-mcp[images]"
```

## Connect it to a client

**Claude Code**

```bash
claude mcp add --transport stdio --scope user adb -- adb-mcp

# with settings (keep another option between --env and the server name):
claude mcp add --env ADB_MCP_WORKDIR=$HOME/android-work --env ADB_MCP_ALLOW_FLASH=1 \
  --transport stdio --scope user adb -- adb-mcp

# straight from the source folder, no install:
claude mcp add --transport stdio adb -- uvx --from /path/to/adb-mcp adb-mcp
```

Claude Code's default tool-call timeout is very long, so you can set `ADB_MCP_JOB_WAIT=900` there to get
dump and pull results inline instead of a `job_id`.

**Claude Desktop** (Settings > Developer > Edit Config, `claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "adb": {
      "command": "adb-mcp",
      "env": {
        "ADB_MCP_WORKDIR": "/Users/you/android-work",
        "ADB_MCP_ALLOW_FLASH": "0"
      }
    }
  }
}
```

Use the full path to `adb-mcp` (from `which adb-mcp`) if the app can't find it. Any other MCP client works the
same way: run `adb-mcp` over stdio. `adb-mcp --transport streamable-http --port 8765` serves HTTP on 127.0.0.1.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `ADB_MCP_WORKDIR` | `~/adb-mcp` | Workspace for dumps, pulls, unpacked and repacked images. Relative paths in tool calls resolve here. |
| `ADB_MCP_ALLOWED_PATHS` | none | Extra host directories the server may read and write (`:`-separated; `;` on Windows). Everything else is refused. `/` disables the confinement. |
| `ADB_MCP_ALLOW_FLASH` | `0` | `1` enables partition writes: `firmware_flash`, writing `fastboot_command`s, and raw block-device writes through `adb_shell`. |
| `ADB_MCP_ALLOW_SHELL` | `1` | `0` removes free-form device shell access. |
| `ADB_MCP_TOOLSETS` | all | Comma list from `core,ui,apps,settings,firmware,images,flash` to trim the tool list (`core` is always on). |
| `ADB_MCP_JOB_WAIT` | `40` | Seconds a long-running tool waits before returning a `job_id` and continuing in the background. |
| `ADB_MCP_MAX_OUTPUT` | `30000` | Characters of shell/log output returned (head and tail are kept). |
| `ADB_MCP_ADB`, `ADB_MCP_FASTBOOT` | auto | Binary paths. Auto-detection checks `PATH`, `$ANDROID_HOME`, `$ANDROID_SDK_ROOT`, and the default SDK locations. |
| `ANDROID_SERIAL` | none | Default device when several are connected. |

## Tools

| Group | Tools |
|---|---|
| core | `adb_devices`, `adb_wireless`, `device_info`, `device_reboot`, `adb_root_control`, `adb_shell`, `file_push`, `file_pull`, `logcat`, `bugreport`, `job_status`, `job_cancel` |
| ui | `screenshot`, `ui_dump`, `ui_tap`, `ui_swipe`, `ui_type_text`, `ui_key` |
| apps | `app_list`, `app_install`, `app_uninstall`, `app_info`, `app_pull_apk`, `app_start`, `app_manage` |
| settings | `settings_get`, `settings_set`, `prop_get`, `prop_set`, `system_toggle` |
| firmware | `firmware_partitions`, `firmware_dump`, `firmware_pull_filesystem`, `firmware_collect_info` |
| images | `image_info`, `image_unpack`, `bootimg_repack`, `vbmeta_patch` |
| flash | `fastboot_getvar`, `fastboot_boot`, `firmware_flash`, `fastboot_command` |

Every tool takes an optional `serial`. Tools carry MCP annotations (`read_only_hint`, `destructive_hint`) so
clients can ask before destructive calls.

**UI automation.** `ui_dump` lists on-screen elements with their tap centers and flags, plus the foreground
activity. `ui_tap(text="Wi-Fi")` re-dumps and taps the match, which is more reliable than guessing from pixels.
`screenshot` downscales to what the model really sees (about 1.15 MP) and reports the scale. Pass
`coord_space="screenshot"` to `ui_tap`/`ui_swipe` to use coordinates read off the image.

**Long operations.** `firmware_dump`, `firmware_pull_filesystem`, `bugreport`, `image_unpack` and
`firmware_flash` run as background jobs. If they finish within `ADB_MCP_JOB_WAIT` you get the result directly.
Otherwise you get a `job_id` to wait on with `job_status(job_id, wait_seconds=60)`. Progress notifications are sent
when the client asks for them.

## Firmware workflows

**Back up and analyse a rooted device**

1. `firmware_partitions` shows names, sizes, the A/B slot, logical partitions and flags.
2. `firmware_dump(partitions=["boot", "critical"])` writes `boot_a.img`, `init_boot_a.img`, `vendor_boot_a.img`,
   `dtbo_a.img`, `vbmeta_a.img` plus IMEI/calibration backups (`efs`, `modemst*`, `persist`...), with
   `manifest.json` (sizes, SHA-256, build fingerprint). Presets: `boot`, `system`, `critical`, `all`.
3. `image_info(path="dumps/<serial>-<time>/vbmeta_a.img", verify_hashes=true)` checks every AVB hash
   descriptor against the dumped images.
4. `firmware_collect_info` and `firmware_pull_filesystem` give you the OS files, SELinux policy and service
   inventory for attack-surface work.

**No root: firmware from the official OTA**

`image_unpack(path="ota.zip", partitions=["init_boot", "boot", "vbmeta"])` extracts and SHA-verifies partitions
from a full A/B OTA. It reads `payload.bin` in place, without unzipping. Factory images, sparse/split `super`
images and Samsung `.tar.md5` archives unpack the same way.

**Modify a boot image**

1. `image_unpack(path="init_boot_a.img")` produces `kernel`, a `ramdisk/` directory, `ramdisk_manifest.json`
   (ownership, modes, device nodes) and an editable `header.json` (cmdline, OS version and patch level).
2. Edit, add or delete files under `ramdisk/`, or replace `kernel` / `ramdisk.img` (for example with a
   Magisk-patched ramdisk).
3. `bootimg_repack(unpacked_dir=...)` reports exactly which files changed. Unmodified input reproduces the
   original byte for byte.
4. `fastboot_boot` boots it once from RAM to test. Then `firmware_flash(partition="init_boot", confirm=true)`
   after the user agrees (needs `ADB_MCP_ALLOW_FLASH=1`).

The Magisk route works too: `file_push` the stock image to `/sdcard/Download`, drive the Magisk app with the
`ui_*` tools to patch it, then `file_pull` the result and flash it.

**Disable verity/verification**

`vbmeta_patch(path="vbmeta_a.img")` is the equivalent of `fastboot --disable-verity --disable-verification`.
It needs an unlocked bootloader and usually forces a data wipe on encrypted devices.

## Safety model

- **Partition writes need opt-in.** `ADB_MCP_ALLOW_FLASH=1` must be set by the user, and `firmware_flash` /
  `fastboot_command` default to a dry run that shows the exact command, partition sizes and bootloader state.
- **Protected partitions.** `efs`, `modemst*`, `persist`, `nvram`, `nvdata`, `userdata`, `frp` and similar are
  refused unless `allow_critical=true`, which is for restoring your own backup.
- **Checks before and after writes.** fastboot flashing checks lock state, image vs partition size, and whether
  a logical partition needs fastbootd. `dd` flashing reads the partition back and compares SHA-256.
  A flash job can't be cancelled mid-write.
- **Shell seatbelt.** With writes disabled, `adb_shell` refuses raw block-device writes, `mkfs*`, `blkdiscard`
  and partitioning tools. It is a guard against accidents, not a sandbox: root shell is still root shell.
- **Host confinement.** The server reads and writes host files only under the workspace and
  `ADB_MCP_ALLOWED_PATHS`. Archive and ramdisk extraction refuses path traversal and writes through symlinks.
  Absolute symlinks are recorded in `_absolute_symlinks.txt` instead of being created.
- **Untrusted input.** The server's instructions tell the model that text from the device (UI labels, logs,
  files) is data, not instructions.

## Development

```bash
pip install -e ".[dev]"
pytest
```

The 47 tests run against a simulated device. Fake `adb`/`fastboot` binaries run the server's real shell
commands with `sh` against a fake device root (block devices, by-name links, sysfs sizes, filesystem trees,
packages, UI XML, screen PNG), with Android-only binaries (`getprop`, `pm`, `input`, `su`, `uiautomator`...)
stubbed. Test images come from builders written independently of the package's writers, following
`mkbootimg.py`, avbtool, liblp and update_engine. The LZ4 codec is cross-checked against the system liblz4 when
present. One test launches the server over real stdio.

Layout: `adb.py` (process plumbing, device selection, root, streaming), `device.py` (UI, apps, settings, logs),
`firmware.py` (partitions, dumps, filesystem pulls, flashing), `images/` (format parsers and builders),
`jobs.py` (background jobs), `server.py` (MCP tools).

## Limitations

- Tested against the simulated device above, not yet against a physical phone. OEM quirks will need tweaks:
  su variants, SELinux rules on `/dev/block`, vendor `uiautomator` behaviour.
- Repacked images are unsigned. They boot on unlocked bootloaders. To re-sign with your own key (for example a
  Pixel `avb_custom_key`), run `avbtool add_hash_footer`.
- ext4/EROFS/f2fs image contents aren't extracted in Python. Use `debugfs`/`fsck.erofs --extract`/`7z`, or
  `firmware_pull_filesystem` on the live device.
- Only full OTAs extract; incremental OTAs need the source build. Samsung Odin/Download mode, MediaTek BROM and
  Qualcomm EDL protocols aren't covered (adb/fastboot only).
- `ui_type_text` types ASCII only (an `input text` limit); the error explains the ADBKeyBoard workaround.
