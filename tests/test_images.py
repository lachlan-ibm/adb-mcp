import ctypes
import ctypes.util
import gzip
import os
import struct

import pytest

import builders as B
from adb_mcp.images import avb, bootimg, compression, cpio, identify, lp, lz4, payload
from adb_mcp.images import unpack as U


def lz4_ramdisk() -> bytes:
    return lz4.compress_legacy(B.cpio_archive(B.SAMPLE_RAMDISK))


# ------------------------------------------------------------------------------------- codecs


def _liblz4():
    name = ctypes.util.find_library("lz4")
    if not name:
        pytest.skip("system liblz4 not available")
    lib = ctypes.CDLL(name)
    lib.LZ4_decompress_safe.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int]
    lib.LZ4_compress_HC.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int]
    return lib


@pytest.mark.parametrize(
    "data",
    [b"", b"x", b"abcdefghijklm", bytes(100_000), b"ab" * 50_000, os.urandom(70_000), b"init.rc\n" * 9000 + os.urandom(3000) + bytes(9000)],
)
def test_lz4_block_matches_reference(data):
    lib = _liblz4()
    block = lz4.block_compress(data)
    out = ctypes.create_string_buffer(max(1, len(data)))
    assert lib.LZ4_decompress_safe(block, out, len(block), len(data)) == len(data)
    assert out.raw[: len(data)] == data
    if data:
        cap = len(data) + len(data) // 255 + 64
        ref = ctypes.create_string_buffer(cap)
        n = lib.LZ4_compress_HC(data, ref, len(data), cap, 12)
        assert lz4.block_decompress(ref.raw[:n]) == data


def test_lz4_legacy_multi_block_and_padding():
    data = os.urandom(1000) + bytes(9 << 20) + b"tail"
    stream = lz4.compress_legacy(data)
    assert lz4.decompress(stream + bytes(4096)) == data
    assert lz4.decompress(lz4.compress_legacy(b"a") + lz4.compress_legacy(b"b")) == b"ab"


def test_compression_roundtrips():
    data = B.cpio_archive(B.SAMPLE_RAMDISK)
    for fmt in ("gzip", "lz4-legacy", "xz", "lzma", "bzip2", "none"):
        packed = compression.compress(data, fmt)
        assert compression.detect(packed) == fmt
        assert compression.decompress(packed, fmt) == data


def test_cpio_parse_extract_collect(tmp_path):
    raw = B.cpio_archive(B.SAMPLE_RAMDISK)
    entries = cpio.parse(raw)
    assert [e.name for e in entries][:3] == ["first_stage_ramdisk", "first_stage_ramdisk/fstab.fake", "init"]
    manifest = cpio.extract(entries, tmp_path / "rd")
    assert (tmp_path / "rd/system/bin/sh").is_symlink()
    assert os.readlink(tmp_path / "rd/system/bin/sh") == "toybox"
    console = next(m for m in manifest if m["path"] == "dev/console")
    assert console["materialized"] is False and console["rdev"] == [5, 1]
    rebuilt, changes = cpio.collect(tmp_path / "rd", manifest)
    assert not any(changes.values())
    again = {e.name: (e.mode, e.data, e.rdevmajor) for e in cpio.parse(cpio.build(rebuilt))}
    original = {e.name: (e.mode, e.data, e.rdevmajor) for e in entries}
    assert again == original
    # edit, add, delete
    (tmp_path / "rd/system/etc/init.rc").write_text("on boot\n")
    (tmp_path / "rd/system/etc/new.rc").write_text("service x /system/bin/x\n")
    (tmp_path / "rd/init").unlink()
    _, changes = cpio.collect(tmp_path / "rd", manifest)
    assert changes == {"modified": ["system/etc/init.rc"], "added": ["system/etc/new.rc"], "removed": ["init"]}


def test_cpio_refuses_traversal(tmp_path):
    evil = B.cpio_archive([("../escape", 0o100644, b"x"), ("lnk", 0o120777, b"/etc"), ("lnk/passwd", 0o100644, b"pwned")])
    manifest = cpio.extract(cpio.parse(evil), tmp_path / "out")
    assert not (tmp_path / "escape").exists()
    assert {m.get("skipped") for m in manifest} >= {"unsafe path", "parent is a symlink"}


# ------------------------------------------------------------------------------------- boot images


@pytest.mark.parametrize("version", [0, 1, 2, 3, 4])
def test_boot_roundtrip_is_byte_identical(tmp_path, version):
    kw = dict(kernel=B.fake_kernel(), ramdisk=gzip.compress(B.cpio_archive(B.SAMPLE_RAMDISK), mtime=0), cmdline="console=ttyMSM0 " + "x" * 600)
    if version < 3:
        kw.update(second=b"SECOND" * 10, board="fakeboard")
    if version in (1, 2):
        kw["recovery_dtbo"] = B.mkdtbo([B.mkdtb("Fake", ["fake,a"])])
    if version == 2:
        kw["dtb"] = B.mkdtb("Fake Board", ["fake,board"])
    if version == 4:
        kw["signature"] = b"SIG" * 100
    if version >= 3:
        kw["cmdline"] = kw["cmdline"][:1500]
    image = B.mkbootimg(version, **kw)
    src = tmp_path / "boot.img"
    src.write_bytes(image)
    meta = bootimg.unpack(src, tmp_path / "u")
    assert meta["header"]["header_version"] == version
    assert meta["header"]["cmdline"] == kw["cmdline"]
    assert meta["components"]["kernel"]["linux_version"].startswith("6.1.75")
    assert meta["components"]["ramdisk"]["entries"] == len(B.SAMPLE_RAMDISK)
    result = bootimg.repack(tmp_path / "u", tmp_path / "new.img")
    assert (tmp_path / "new.img").read_bytes() == image
    assert result["identical_to_source"] is True


def test_boot_modify_ramdisk_lz4(tmp_path):
    image = B.mkbootimg(4, ramdisk=lz4_ramdisk())  # init_boot style: ramdisk only
    src = tmp_path / "init_boot.img"
    src.write_bytes(image)
    meta = bootimg.unpack(src, tmp_path / "u")
    assert meta["components"]["ramdisk"]["compression"] == "lz4-legacy"
    rc = tmp_path / "u/ramdisk/system/etc/init.rc"
    rc.write_text(rc.read_text() + "on property:sys.boot_completed=1\n    exec -- /system/bin/sh -c 'echo hi'\n")
    result = bootimg.repack(tmp_path / "u", tmp_path / "patched.img", os_patch_level="2025-01")
    assert result["ramdisk"]["changes"] == {"modified": ["system/etc/init.rc"]}
    patched = (tmp_path / "patched.img").read_bytes()
    h = bootimg.parse_boot_header(patched)
    assert h["os_patch_level"] == "2025-01"
    layout, _ = bootimg.boot_layout(h)
    _, off, size = next(c for c in layout if c[0] == "ramdisk")
    entries = {e.name: e for e in cpio.parse(lz4.decompress(patched[off : off + size]))}
    assert b"echo hi" in entries["system/etc/init.rc"].data
    assert entries["dev/console"].rdevmajor == 5  # device node survived via the manifest
    assert entries["init"].mode == 0o100750


def test_vendor_boot_v4_roundtrip_and_edit(tmp_path):
    frag = gzip.compress(B.cpio_archive([("fstab.fake", 0o100640, b"/dev/block/by-name/userdata /data f2fs noatime wait,fileencryption=aes-256-xts\n")]), mtime=0)
    dlkm = gzip.compress(B.cpio_archive([("lib", 0o040755), ("lib/modules", 0o040755), ("lib/modules/a.ko", 0o100644, b"\x7fELF ko")]), mtime=0)
    image = B.mkvendorboot([("", 1, frag), ("dlkm", 3, dlkm)], dtb=B.mkdtb("Fake Board", ["fake,board"]), cmdline="androidboot.console=ttyMSM0", bootconfig=b"androidboot.hardware=fake\n")
    src = tmp_path / "vendor_boot.img"
    src.write_bytes(image)
    bootimg.unpack(src, tmp_path / "u")
    bootimg.repack(tmp_path / "u", tmp_path / "same.img")
    assert (tmp_path / "same.img").read_bytes() == image
    fstab = tmp_path / "u/vendor_ramdisk_00/fstab.fake"
    fstab.write_text(fstab.read_text().replace("fileencryption=aes-256-xts", "encryptable=aes-256-xts"))
    bootimg.repack(tmp_path / "u", tmp_path / "edited.img")
    info = identify.info(tmp_path / "edited.img")
    assert [e["name"] for e in info["ramdisk_table"]] == ["", "dlkm"]
    assert info["dtb"][0]["model"] == "Fake Board"


# ------------------------------------------------------------------------------------- AVB


def test_vbmeta_parse_verify_and_patch(tmp_path):
    boot = B.mkbootimg(4, kernel=B.fake_kernel())
    dtbo = B.mkdtbo([B.mkdtb("Overlay", ["fake,overlay"])])
    (tmp_path / "boot_a.img").write_bytes(B.add_hash_footer(boot, "boot", 1 << 20))
    tampered = bytearray(dtbo)
    tampered[60] ^= 0xFF  # flip a byte inside the hashed range
    (tmp_path / "dtbo_a.img").write_bytes(bytes(tampered) + b"trailing bytes beyond image_size are not hashed")
    vb = B.mkvbmeta(
        [
            B.avb_hash_descriptor("boot", boot),
            B.avb_hash_descriptor("dtbo", dtbo),
            B.avb_chain_descriptor("vbmeta_system", 1, b"KEY" * 100),
            B.avb_property_descriptor("com.android.build.boot.os_version", "14"),
            B.avb_cmdline_descriptor("dm=foo"),
        ],
        rollback=7,
    )
    (tmp_path / "vbmeta_a.img").write_bytes(vb)
    info = identify.info(tmp_path / "vbmeta_a.img", verify_hashes=True)
    assert info["type"] == "vbmeta"
    meta = info["avb"]
    assert meta["rollback_index"] == 7 and meta["flags"] == 0 and meta["public_key_sha1"]
    assert [d["type"] for d in meta["descriptors"]] == ["hash", "hash", "chain_partition", "property", "kernel_cmdline"]
    assert {r["partition"]: r["status"] for r in info["avb_verification"]} == {"boot": "match", "dtbo": "MISMATCH"}
    # the footer inside the boot partition dump verifies its own image too
    boot_info = identify.info(tmp_path / "boot_a.img", verify_hashes=True)
    assert boot_info["avb"]["footer"]["original_image_size"] == len(boot)
    assert boot_info["avb_verification"] == [{"partition": "boot", "image": "boot_a.img", "status": "match"}]
    patched = avb.patch_flags(tmp_path / "vbmeta_a.img", tmp_path / "vb2.img", disable_verity=True, disable_verification=True)
    assert patched["flags_after"] == 3
    assert avb.read(tmp_path / "vb2.img")["flag_names"] == ["HASHTREE_DISABLED", "VERIFICATION_DISABLED"]
    with pytest.raises(ValueError):
        avb.patch_flags(tmp_path / "boot_a.img", tmp_path / "x.img", disable_verity=True, disable_verification=True)


# ------------------------------------------------------------------------------------- sparse / super / payload


def test_sparse_super_pipeline(tmp_path):
    system = (os.urandom(4096) * 3) + bytes(8192) + (b"FILL" * 1024) + os.urandom(4096 * 5)
    vendor = os.urandom(4096 * 7)
    raw_super = B.mksuper([("system_a", system, 1), ("vendor_a", vendor, 3), ("system_b", b"", 0)])
    (tmp_path / "super.raw").write_bytes(raw_super)
    with open(tmp_path / "super.raw", "rb") as fh:
        meta = lp.read_metadata(fh)
    assert meta["checksums_ok"] is True
    assert [(p["name"], len(p["extents"])) for p in meta["partitions"]] == [("system_a", 1), ("vendor_a", 3), ("system_b", 0)]
    (tmp_path / "super.img").write_bytes(B.mksparse(raw_super))
    assert identify.classify((tmp_path / "super.img").read_bytes()[:65536]) == "sparse"
    result = U.unpack(tmp_path / "super.img", tmp_path / "out")
    assert (tmp_path / "out/super.raw.img").read_bytes() == raw_super
    logical = tmp_path / "out/logical"
    assert (logical / "system_a.img").read_bytes()[: len(system)] == system
    assert (logical / "vendor_a.img").read_bytes()[: len(vendor)] == vendor
    assert {s["name"] for s in result["super"]["skipped"]} == {"system_b"}


def test_sparse_split_chunks_merge(tmp_path):
    raw = os.urandom(4096 * 4) + bytes(4096 * 4)
    first = B.mksparse(raw[: 4096 * 2] + bytes(4096 * 6))
    second = B.mksparse(bytes(4096 * 2) + raw[4096 * 2 :])
    (tmp_path / "super.img_sparsechunk.0").write_bytes(first)
    (tmp_path / "super.img_sparsechunk.1").write_bytes(second)
    U.unpack(tmp_path / "super.img_sparsechunk.0", tmp_path / "out")
    assert (tmp_path / "out/super.raw.img").read_bytes() == raw


def test_ota_payload_extract_verified(tmp_path):
    boot = B.mkbootimg(4, kernel=B.fake_kernel())
    boot += b"\0" * (-len(boot) % 4096)
    vendor = os.urandom(4096 * 3) + bytes(4096 * 4) + os.urandom(4096)
    (tmp_path / "ota.zip").write_bytes(B.mkota_zip({"boot": boot, "vendor": vendor}))
    info = identify.info(tmp_path / "ota.zip")
    assert info["kind"] == "A/B OTA package"
    assert info["payload"]["type"] == "full OTA"
    assert info["ota_metadata"]["pre-device"] == "fake"
    result = U.unpack(tmp_path / "ota.zip", tmp_path / "out", partitions=["boot", "vendor", "nope"])
    assert {r["name"]: r["sha256_verified"] for r in result["extracted"]} == {"boot": True, "vendor": True}
    assert result["missing"] == ["nope"]
    assert (tmp_path / "out/boot.img").read_bytes() == boot
    (tmp_path / "payload.bin").write_bytes(payload.Payload(tmp_path / "ota.zip").path.read_bytes()[payload.Payload(tmp_path / "ota.zip").base :])
    assert identify.info(tmp_path / "payload.bin")["payload"]["partitions"][1]["name"] == "vendor"


def test_identify_misc(tmp_path):
    (tmp_path / "dtbo.img").write_bytes(B.mkdtbo([B.mkdtb("A", ["x,a"]), B.mkdtb("B", ["x,b"])]))
    assert [e["model"] for e in identify.info(tmp_path / "dtbo.img")["dtbo_entries"]] == ["A", "B"]
    ext4 = bytearray(8192)
    ext4[1080:1082] = b"\x53\xef"
    struct.pack_into("<I", ext4, 1024 + 4, 1000)
    ext4[1024 + 120 : 1024 + 126] = b"system"
    (tmp_path / "system.img").write_bytes(bytes(ext4))
    info = identify.info(tmp_path / "system.img")
    assert info["type"] == "ext4" and info["ext4"]["volume_name"] == "system"
    (tmp_path / "zero.img").write_bytes(bytes(70000))
    assert identify.info(tmp_path / "zero.img")["type"].startswith("empty")
    (tmp_path / "rd.lz4").write_bytes(lz4_ramdisk())
    out = U.unpack(tmp_path / "rd.lz4", tmp_path / "rd")
    assert out["kind"] == "cpio" and out["entries"] == len(B.SAMPLE_RAMDISK)
    with pytest.raises(Exception, match="debugfs"):
        U.unpack(tmp_path / "system.img", tmp_path / "x")


def test_safe_extract_tar(tmp_path):
    import io
    import tarfile

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        def add(name, data=b"", **kw):
            ti = tarfile.TarInfo(name)
            for k, v in kw.items():
                setattr(ti, k, v)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        add("system/bin/toybox", b"\x7fELF", mode=0o4755)
        add("system/bin/ls", type=tarfile.SYMTYPE, linkname="toybox")
        add("system/bin/linker64", type=tarfile.SYMTYPE, linkname="/apex/com.android.runtime/bin/linker64")
        add("../evil", b"x")
        add("system/escape", type=tarfile.SYMTYPE, linkname="../../../etc")
    (tmp_path / "s.tar").write_bytes(buf.getvalue())
    stats = U.safe_extract_tar(tmp_path / "s.tar", tmp_path / "fs")
    assert (tmp_path / "fs/system/bin/ls").is_symlink()
    assert not (tmp_path / "evil").exists() and not (tmp_path / "fs/system/escape").exists()
    assert stats["absolute_symlinks"] == 1
    assert "linker64 -> /apex" in (tmp_path / "fs/_absolute_symlinks.txt").read_text()
    assert not os.stat(tmp_path / "fs/system/bin/toybox").st_mode & 0o4000  # setuid dropped
