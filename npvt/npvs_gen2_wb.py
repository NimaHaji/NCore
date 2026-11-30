"""White-box derivation for the NPVS gen-2 (v5) ``appKey`` unlock method.

Gen-2 envelopes derive the key-encryption KDK from a 16-byte salt through
a 13-block white-box program (tables extracted by the Pantegnos project,
``assets/npvs/gen2_tables.bin.z``). This is a faithful port of
``npvGen2A16`` / ``npvGen2Sub7DC0`` from ``npvs_gen2_wb.go``.
"""

from __future__ import annotations

import hashlib
import zlib
from pathlib import Path

ASSETS = Path(__file__).resolve().parent / "assets" / "npvs"

BLOCK_SIZE = 57344
BLOCK_COUNT = 13
PAGE_SIZE = 4096
TABLES_SIZE = BLOCK_COUNT * BLOCK_SIZE + PAGE_SIZE

APP_KEY_LABEL = b"npvtunnel/appkey/v2 "

SHIFT_ORDER = (0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11)

_M32 = 0xFFFFFFFF
_M64 = 0xFFFFFFFFFFFFFFFF


class Gen2WhiteboxError(Exception):
    """Raised when the gen-2 tables cannot be loaded."""


def _load_tables() -> bytes:
    path = ASSETS / "gen2_tables.bin.z"
    try:
        packed = path.read_bytes()
    except OSError as e:
        raise Gen2WhiteboxError(f"gen2 whitebox asset missing: {path.name}") from e
    try:
        tables = zlib.decompress(packed)
    except zlib.error as e:
        raise Gen2WhiteboxError(f"gen2 whitebox asset is corrupt: {e}") from e
    if len(tables) != TABLES_SIZE:
        raise Gen2WhiteboxError(
            f"gen2 whitebox tables have wrong size ({len(tables)} != {TABLES_SIZE})"
        )
    return tables


_tables_cache: bytes | None = None


def _tables() -> bytes:
    global _tables_cache
    if _tables_cache is None:
        _tables_cache = _load_tables()
    return _tables_cache


def _be32(block: bytes, offset: int) -> int:
    return int.from_bytes(block[offset:offset + 4], "big")


def _sub7dc0(block: bytes, index: int, x3: int, x4: int, x5: int, x6: int) -> bytes:
    """13-table lookup block; line-by-line port of the reference decompile."""

    def m32(v: int) -> int:
        return v & _M32

    def at(addr: int) -> int:
        return block[addr]

    x3, x4, x5, x6 = m32(x3), m32(x4), m32(x5), m32(x6)

    x2 = m32(index)
    x8 = m32(x2 + m32(x2 << 1))
    x12 = m32(x3 >> 0x14)
    x11 = m32(x3 >> 0x18)
    x13 = (x4 >> 0x18) & 0xF
    x14 = m32(x5 >> 0x18)
    x10 = x6
    x9 = m32(x8 << 3)
    x8 = x4
    x12 &= 0xF0
    x12 += x13
    x13 = m32(x5 >> 0x14)
    x16 = x8 >> 0x1C
    x9 &= _M32
    x11 &= 0xF0
    x14 &= 0xF0
    x15 = m32(x6 >> 0x18) & 0xF
    x13 &= 0xF0
    x17 = m32(x3 >> 0x10)
    x9 <<= 8
    x8 &= 0xF
    x13 += x15
    x17 &= 0xF0
    x11 = x9 + x11
    x14 = x9 + x14
    x12 = x9 + x12
    x16 = at(x11 + x16)
    x14 += x10 >> 28
    x12 = at(x12 + 0x200)
    x13 = x9 + x13
    x0 = m32(x6 >> 0x14) & 0xF
    x14 = at(x14 + 0x100)
    x15 = x9 + (x16 << 4)
    x13 = at(x13 + 0x300)
    x12 = x9 + (x12 << 4)
    x16 = m32(x4 >> 0x14) & 0xF
    x10 &= 0xF
    x14 = x15 + x14
    x15 = m32(x5 >> 0x10)
    x12 += x13
    x13 = m32(x3 >> 0xC)
    x14 = at(x14 + 0x400)
    x12 = at(x12 + 0x500)
    x15 &= 0xF0
    x16 = x17 + x16
    x15 += x0
    x0 = m32(x4 >> 0x10) & 0xF
    x17 = m32(x5 >> 0xC)
    x12 |= x14 << 4
    x13 &= 0xF0
    x14 = m32(x6 >> 0x10) & 0xF
    x13 += x0
    x17 &= 0xF0
    x16 = x9 + x16
    out0 = x12 & 0xFF
    x13 = x9 + x13
    x12 = x17 + x14
    x14 = at(x16 + 0x600)
    x13 = at(x13 + 0x800)
    x15 = x9 + x15
    x12 = x9 + x12
    x15 = at(x15 + 0x700)
    x16 = m32(x5 >> 8)
    x12 = at(x12 + 0x900)
    x14 = x9 + (x14 << 4)
    x13 = x9 + (x13 << 4)
    x0 = m32(x6 >> 0xC) & 0xF
    x17 = m32(x3 >> 8)
    x14 += x15
    x12 = x13 + x12
    x13 = x16 & 0xF0
    x14 = at(x14 + 0xA00)
    x12 = at(x12 + 0xB00)
    x15 = m32(x3 >> 4)
    x13 += x0
    x0 = m32(x4 >> 8) & 0xF
    x16 = m32(x4 >> 0xC) & 0xF
    x12 |= x14 << 4
    x14 = x15 & 0xF0
    x17 &= 0xF0
    x14 += x0
    x15 = x9 + 0xC00
    x0 = m32(x5 >> 4)
    x17 = x15 + x17
    out1 = x12 & 0xFF
    x12 = m32(x6 >> 8) & 0xF
    x16 = at(x17 + x16)
    x14 = x9 + x14
    x17 = x0 & 0xF0
    x14 = at(x14 + 0xE00)
    x12 = x17 + x12
    x13 = x15 + x13
    x12 = x9 + x12
    x13 = at(x13 + 0x100)
    x15 = x9 + (x16 << 4)
    x12 = at(x12 + 0xF00)
    x14 = x9 + (x14 << 4)
    x16 = 0x1000
    x13 = x15 + x13
    x17 = m32(x6 >> 4) & 0xF
    x0 = x5 & 0xF0
    x12 = x14 + x12
    x14 = 0x1100
    x13 = at(x13 + x16)
    x12 = at(x12 + x14)
    x14 = 0x1200
    x15 = m32(x4 >> 4) & 0xF
    x16 = x3 & 0xF0
    x17 = x0 + x17
    x14 = x9 + x14
    x12 |= x13 << 4
    x13 = (x3 & 0xF) << 4
    x16 = x14 + x16
    out2 = x12 & 0xFF
    x8 = x13 + x8
    x12 = x14 + x17
    x14 = (x5 & 0xF) << 4
    x13 = at(x16 + x15)
    x8 = x9 + x8
    x15 = 0x1400
    x12 = at(x12 + 0x100)
    x8 = at(x8 + x15)
    x10 = x14 + x10
    x14 = 0x1500
    x10 = x9 + x10
    x13 = x9 + (x13 << 4)
    x10 = at(x10 + x14)
    x8 = x9 + (x8 << 4)
    x9 = x13 + x12
    x12 = 0x1600
    x8 += x10
    x10 = 0x1700
    x9 = at(x9 + x12)
    x8 = at(x8 + x10)
    x8 |= x9 << 4
    out3 = x8 & 0xFF
    return bytes((out0, out1, out2, out3))


def _shift(state: bytearray) -> None:
    snapshot = bytes(state)
    for i in range(16):
        state[i] = snapshot[SHIFT_ORDER[i]]


def _group_args(block: bytes, half: int, group: int, s) -> tuple:
    base = half + 0x1000 * group
    return (
        _be32(block, base + 4 * s[0]),
        _be32(block, base + 0x400 + 4 * s[1]),
        _be32(block, base + 0x800 + 4 * s[2]),
        _be32(block, base + 0xC00 + 4 * s[3]),
    )


def _group(state: bytearray, block: bytes, group: int) -> None:
    base = 4 * group
    args = _group_args(block, 0x6000, group, state[base:base + 4])
    state[base:base + 4] = _sub7dc0(block, group, *args)
    args = _group_args(block, 0xA000, group, state[base:base + 4])
    state[base:base + 4] = _sub7dc0(block, group, *args)


def app_key_a16(salt: bytes) -> bytes:
    """The 16-byte white-box output binding an app-key salt."""
    if len(salt) != 16:
        raise ValueError("gen2 salt must be 16 bytes")
    tables = _tables()
    state = bytearray(salt)
    for b in range(BLOCK_COUNT):
        block = tables[b * BLOCK_SIZE:(b + 1) * BLOCK_SIZE]
        _shift(state)
        for group in range(4):
            _group(state, block, group)
    page = tables[BLOCK_COUNT * BLOCK_SIZE:]
    out = bytearray(16)
    for i in range(16):
        out[i] = page[0x100 * i + state[SHIFT_ORDER[i]]]
    return bytes(out)


def app_key_kdk(a16: bytes, config_id: bytes) -> bytes:
    """The 32-byte KDK derived from the A16 value and the config id."""
    return hashlib.sha256(APP_KEY_LABEL + a16 + config_id).digest()
