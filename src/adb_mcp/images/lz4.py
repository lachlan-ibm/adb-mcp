"""LZ4 block, legacy and frame formats in pure Python.

Android kernels and ramdisks use the LZ4 *legacy* format (`lz4 -l`). Decompression here is complete.
Compression emits valid legacy streams; when the `lz4` Python package or the `lz4` CLI is installed
they are used instead, because they are much faster and compress better.
"""

from __future__ import annotations

import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

LEGACY_MAGIC = 0x184C2102
FRAME_MAGIC = 0x184D2204
SKIPPABLE_MAGIC = 0x184D2A50
LEGACY_BLOCK_SIZE = 8 << 20

_MINMATCH = 4
_LASTLITERALS = 5
_MFLIMIT = 12
_MAX_DISTANCE = 65535


def compress_bound(n: int) -> int:
    return n + n // 255 + 16


def block_decompress(src: bytes, prefix: bytes = b"") -> bytes:
    """Decompress one raw LZ4 block. `prefix` is preceding output for linked frame blocks."""
    src = bytes(src)
    dst = bytearray(prefix)
    base = len(prefix)
    n = len(src)
    i = 0
    try:
        while True:
            token = src[i]
            i += 1
            lit = token >> 4
            if lit == 15:
                while True:
                    b = src[i]
                    i += 1
                    lit += b
                    if b != 255:
                        break
            if lit:
                if i + lit > n:
                    raise ValueError("LZ4 literal run extends past the end of the block")
                dst += src[i : i + lit]
                i += lit
            if i >= n:
                break  # the last sequence carries literals only
            offset = src[i] | (src[i + 1] << 8)
            i += 2
            ml = token & 15
            if ml == 15:
                while True:
                    b = src[i]
                    i += 1
                    ml += b
                    if b != 255:
                        break
            ml += _MINMATCH
            start = len(dst) - offset
            if offset == 0 or start < 0:
                raise ValueError("LZ4 match offset points before the start of the output")
            if offset >= ml:
                dst += dst[start : start + ml]
            else:  # overlapping copy: the last `offset` bytes repeat
                pattern = dst[start:]
                reps, rem = divmod(ml, offset)
                dst += pattern * reps + pattern[:rem]
    except IndexError as exc:
        raise ValueError("truncated LZ4 block") from exc
    return bytes(dst[base:])


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def decompress_legacy(data: bytes, offset: int = 0) -> tuple[bytes, int]:
    """Decode a legacy stream starting at `offset`. Returns (output, bytes consumed)."""
    if _u32(data, offset) != LEGACY_MAGIC:
        raise ValueError("not an LZ4 legacy stream")
    i = offset + 4
    n = len(data)
    bound = compress_bound(LEGACY_BLOCK_SIZE)
    out = bytearray()
    while i + 4 <= n:
        size = _u32(data, i)
        if size == LEGACY_MAGIC:  # concatenated stream
            i += 4
            continue
        if size == 0 or size > bound or i + 4 + size > n:
            break  # end of stream: padding or an appended size field follows
        out += block_decompress(data[i + 4 : i + 4 + size])
        i += 4 + size
    return bytes(out), i - offset


def decompress_frame(data: bytes, offset: int = 0) -> tuple[bytes, int]:
    """Decode one LZ4 frame starting at `offset`. Returns (output, bytes consumed)."""
    if _u32(data, offset) != FRAME_MAGIC:
        raise ValueError("not an LZ4 frame")
    i = offset + 4
    flg = data[i]
    i += 2  # FLG, BD
    if flg >> 6 != 1:
        raise ValueError("unsupported LZ4 frame version")
    independent = bool(flg & 0x20)
    block_checksum = bool(flg & 0x10)
    if flg & 0x08:
        i += 8  # content size
    if flg & 0x01:
        i += 4  # dictionary id
    i += 1  # header checksum
    out = bytearray()
    while True:
        size = _u32(data, i)
        i += 4
        if size == 0:
            break
        stored = size & 0x80000000
        size &= 0x7FFFFFFF
        block = data[i : i + size]
        i += size + (4 if block_checksum else 0)
        if stored:
            out += block
        else:
            out += block_decompress(block, b"" if independent else bytes(out[-65536:]))
    if flg & 0x04:
        i += 4  # content checksum
    return bytes(out), i - offset


def decompress(data: bytes) -> bytes:
    """Decompress any mix of concatenated legacy streams, frames and skippable frames."""
    out = bytearray()
    i = 0
    n = len(data)
    while i + 4 <= n:
        magic = _u32(data, i)
        if magic == LEGACY_MAGIC:
            chunk, used = decompress_legacy(data, i)
        elif magic == FRAME_MAGIC:
            chunk, used = decompress_frame(data, i)
        elif magic & 0xFFFFFFF0 == SKIPPABLE_MAGIC:
            i += 8 + _u32(data, i + 4)
            continue
        else:
            break
        out += chunk
        i += used
        if used <= 4:
            break
    if i == 0:
        raise ValueError("no LZ4 data found")
    return bytes(out)


def _write_length(out: bytearray, value: int) -> None:
    out += b"\xff" * (value // 255)
    out.append(value % 255)


def block_compress(src: bytes) -> bytes:
    """Greedy single-pass LZ4 block compressor (hash table of 4-byte sequences)."""
    src = bytes(src)
    n = len(src)
    out = bytearray()
    anchor = 0
    if n > _MFLIMIT:
        table: dict[bytes, int] = {}
        limit = n - _MFLIMIT  # matches must start before this
        end_limit = n - _LASTLITERALS  # ...and end at or before this
        i = 0
        misses = 0
        while i < limit:
            key = src[i : i + 4]
            ref = table.get(key)
            table[key] = i
            if ref is None or i - ref > _MAX_DISTANCE:
                misses += 1
                i += 1 + (misses >> 6)  # skip faster through incompressible data
                continue
            misses = 0
            ml = 4
            max_ml = end_limit - i
            while ml + 16 <= max_ml and src[ref + ml : ref + ml + 16] == src[i + ml : i + ml + 16]:
                ml += 16
            while ml < max_ml and src[ref + ml] == src[i + ml]:
                ml += 1
            while i > anchor and ref > 0 and src[i - 1] == src[ref - 1]:
                i -= 1
                ref -= 1
                ml += 1
            lit = i - anchor
            code = ml - _MINMATCH
            out.append((min(lit, 15) << 4) | min(code, 15))
            if lit >= 15:
                _write_length(out, lit - 15)
            out += src[anchor:i]
            dist = i - ref
            out.append(dist & 0xFF)
            out.append(dist >> 8)
            if code >= 15:
                _write_length(out, code - 15)
            i += ml
            anchor = i
            if i < limit:
                table[src[i - 2 : i + 2]] = i - 2
    lit = n - anchor
    out.append(min(lit, 15) << 4)
    if lit >= 15:
        _write_length(out, lit - 15)
    out += src[anchor:]
    return bytes(out)


def _compress_with_cli(cli: str, data: bytes) -> bytes | None:
    with tempfile.TemporaryDirectory() as tmp:
        src, dst = Path(tmp, "in"), Path(tmp, "out")
        src.write_bytes(data)
        for extra in (["--favor-decSpeed"], []):
            r = subprocess.run(
                [cli, "-f", "-l", "-12", *extra, str(src), str(dst)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
            )
            if r.returncode == 0 and dst.exists():
                return dst.read_bytes()
    return None


def compress_legacy(data: bytes) -> bytes:
    """Compress into the LZ4 legacy format (8 MiB blocks), as `lz4 -l` does."""
    block_fn = None
    try:
        import lz4.block as lz4_block  # type: ignore[import-not-found]

        def block_fn(chunk: bytes) -> bytes:
            return lz4_block.compress(chunk, mode="high_compression", compression=12, store_size=False)

    except ImportError:
        cli = shutil.which("lz4")
        if cli:
            produced = _compress_with_cli(cli, data)
            if produced is not None:
                return produced
        block_fn = block_compress
    out = bytearray(struct.pack("<I", LEGACY_MAGIC))
    for off in range(0, len(data), LEGACY_BLOCK_SIZE):
        block = block_fn(data[off : off + LEGACY_BLOCK_SIZE])
        out += struct.pack("<I", len(block)) + block
    return bytes(out)
