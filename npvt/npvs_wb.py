"""White-box primitives for the NPVS v1 ``appKey`` unlock method.

The NapsternetV/NPV Tunnel app ships a hidden cipher used only to derive
the "custodian" keys that unwrap the envelope DEK. Its lookup tables were
extracted by the Pantegnos project (``assets/npvs/*.bin``, see
``assets/npvs/provenance.json``); this module is a faithful port of
``npvs_wb.go`` from that project.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import List, Tuple

ASSETS = Path(__file__).resolve().parent / "assets" / "npvs"

SHIFT_ORDER = (0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11)

KDF_PREFIX = b"npvtunnel/appkey/v1 "

_TLAST_SIZE = 4096
_TABLE_SIZE = 16384
_XOR_SIZE = 24576


class WhiteboxError(Exception):
    """Raised when the bundled tables are missing or malformed."""


def _read(name: str, size: int) -> bytes:
    path = ASSETS / name
    try:
        data = path.read_bytes()
    except OSError as e:
        raise WhiteboxError(f"npvs whitebox asset missing: {name}") from e
    if len(data) != size:
        raise WhiteboxError(f"npvs whitebox asset {name} has wrong size")
    return data


class NpvsWhitebox:
    """The one-round white-box cipher behind v1 ``appKey`` wraps."""

    def __init__(self) -> None:
        tlast = _read("tboxes_last.bin", _TLAST_SIZE)
        tlast_v2 = _read("tboxes_last_v2.bin", _TLAST_SIZE)
        tyboxes = _read("tyboxes.bin", _TABLE_SIZE)
        mbl = _read("mbl.bin", _TABLE_SIZE)
        self.xor = _read("xor.bin", _XOR_SIZE)

        self.tlast_variants: Tuple[List[List[int]], ...] = (
            [list(tlast[i * 256:(i + 1) * 256]) for i in range(16)],
            [list(tlast_v2[i * 256:(i + 1) * 256]) for i in range(16)],
        )
        self.tyboxes = self._u32_rows(tyboxes)
        self.mbl = self._u32_rows(mbl)

    @staticmethod
    def _u32_rows(raw: bytes) -> List[List[int]]:
        rows = []
        for i in range(16):
            rows.append(
                [
                    int.from_bytes(raw[(i * 256 + j) * 4:(i * 256 + j + 1) * 4], "big")
                    for j in range(256)
                ]
            )
        return rows

    # ------------------------------------------------------------- cipher
    def _mix(self, grp: int, k: int, a: int, b: int, c: int, d: int) -> int:
        t = grp * 24 + k * 6
        hi = 28 - 8 * k
        lo = 24 - 8 * k
        p1 = self.xor[(t << 8) + (((a >> hi) & 15) << 4) + ((b >> hi) & 15)]
        p2 = self.xor[((t + 1) << 8) + (((c >> hi) & 15) << 4) + ((d >> hi) & 15)]
        p3 = self.xor[((t + 2) << 8) + (((a >> lo) & 15) << 4) + ((b >> lo) & 15)]
        p4 = self.xor[((t + 3) << 8) + (((c >> lo) & 15) << 4) + ((d >> lo) & 15)]
        left = self.xor[((t + 4) << 8) + (p1 << 4) + p2]
        right = self.xor[((t + 5) << 8) + (p3 << 4) + p4]
        return (left << 4) | right

    def _apply_row(self, s: List[int], base: int, table: List[List[int]], grp: int) -> None:
        a = table[base][s[base]]
        b = table[base + 1][s[base + 1]]
        c = table[base + 2][s[base + 2]]
        d = table[base + 3][s[base + 3]]
        for k in range(4):
            s[base + k] = self._mix(grp, k, a, b, c, d)

    @staticmethod
    def _shift(s: List[int]) -> List[int]:
        return [s[SHIFT_ORDER[i]] for i in range(16)]

    def _block(self, block: List[int], tlast: List[List[int]]) -> List[int]:
        s = self._shift(block)
        for grp in range(4):
            base = grp * 4
            self._apply_row(s, base, self.tyboxes, grp)
            self._apply_row(s, base, self.mbl, grp)
        s = self._shift(s)
        return [tlast[i][s[i]] for i in range(16)]

    def ctr(self, nonce: bytes, data: bytes, variant: int = 0) -> bytes:
        """WB-CTR: XOR ``data`` with the keystream of ``variant``'s tables."""
        counter = list(nonce[:16])
        tlast = self.tlast_variants[variant]
        out = bytearray(len(data))
        for offset in range(0, len(data), 16):
            stream = self._block(counter, tlast)
            chunk = data[offset:offset + 16]
            for j, byte in enumerate(chunk):
                out[offset + j] = byte ^ stream[j]
            for p in range(15, -1, -1):
                counter[p] = (counter[p] + 1) & 0xFF
                if counter[p]:
                    break
        return bytes(out)

    # -------------------------------------------------------------- kdfs
    def custodian_kdks(self, salt: bytes) -> List[bytes]:
        """Derive the candidate custodian keys for a 16-byte app-key salt."""
        if len(salt) != 16:
            raise ValueError("app-key salt must be 16 bytes")
        material = salt + b"\x00" * 16
        keys = []
        for variant in range(len(self.tlast_variants)):
            stream = self.ctr(material[:16], material[16:], variant)
            keys.append(hashlib.sha256(KDF_PREFIX + stream).digest())
        return keys


_instance = None


def instance() -> NpvsWhitebox:
    global _instance
    if _instance is None:
        _instance = NpvsWhitebox()
    return _instance
