"""Detect, decompress and recompress the formats used for Android kernels and ramdisks."""

from __future__ import annotations

import bz2
import gzip
import lzma
import shutil
import subprocess
import zlib

from . import lz4


def detect(data: bytes) -> str:
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if data[:4] == b"\x02\x21\x4c\x18":
        return "lz4-legacy"
    if data[:4] == b"\x04\x22\x4d\x18":
        return "lz4-frame"
    if data[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if data[:3] == b"\x5d\x00\x00":
        return "lzma"
    if data[:3] == b"BZh":
        return "bzip2"
    if data[:4] == b"\x28\xb5\x2f\xfd":
        return "zstd"
    if data[:6] in (b"070701", b"070702"):
        return "none"
    return "unknown"


def gunzip_members(data: bytes) -> tuple[bytes, int]:
    """Decompress concatenated gzip members. Returns (output, number of trailing non-gzip bytes)."""
    out = bytearray()
    rest = data
    while rest[:2] == b"\x1f\x8b":
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out += d.decompress(rest)
        out += d.flush()
        rest = d.unused_data.lstrip(b"\0")
    return bytes(out), len(rest)


def _zstd(data: bytes, compress: bool) -> bytes:
    try:  # Python 3.14+
        from compression import zstd  # type: ignore[import-not-found]

        return zstd.compress(data, level=19) if compress else zstd.decompress(data)
    except ImportError:
        pass
    try:
        import zstandard  # type: ignore[import-not-found]

        if compress:
            return zstandard.ZstdCompressor(level=19).compress(data)
        return zstandard.ZstdDecompressor().decompressobj().decompress(data)
    except ImportError:
        pass
    cli = shutil.which("zstd")
    if not cli:
        raise ValueError("zstd data needs Python 3.14+, the `zstandard` package, or the zstd CLI")
    args = [cli, "-19", "-c"] if compress else [cli, "-d", "-c"]
    r = subprocess.run(args, input=data, capture_output=True, check=False)
    if r.returncode:
        raise ValueError(f"zstd failed: {r.stderr.decode(errors='replace')}")
    return r.stdout


def decompress(data: bytes, fmt: str) -> bytes:
    if fmt == "none":
        return data
    if fmt == "gzip":
        return gunzip_members(data)[0]
    if fmt in ("lz4-legacy", "lz4-frame"):
        return lz4.decompress(data)
    if fmt == "xz":
        return lzma.decompress(data, format=lzma.FORMAT_XZ)
    if fmt == "lzma":
        return lzma.decompress(data, format=lzma.FORMAT_ALONE)
    if fmt == "bzip2":
        return bz2.decompress(data)
    if fmt == "zstd":
        return _zstd(data, compress=False)
    raise ValueError(f"unsupported compression: {fmt}")


def compress(data: bytes, fmt: str) -> bytes:
    if fmt == "none":
        return data
    if fmt == "gzip":
        return gzip.compress(data, compresslevel=9, mtime=0)
    if fmt == "lz4-legacy":
        return lz4.compress_legacy(data)
    if fmt == "lz4-frame":
        raise ValueError("kernels only decode lz4 legacy; repack with ramdisk_compression='lz4-legacy'")
    if fmt == "xz":
        return lzma.compress(data, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)
    if fmt == "lzma":
        return lzma.compress(data, format=lzma.FORMAT_ALONE)
    if fmt == "bzip2":
        return bz2.compress(data, 9)
    if fmt == "zstd":
        return _zstd(data, compress=True)
    raise ValueError(f"unsupported compression: {fmt}")
