"""White-Box AES-CTR used by NPV Tunnel (.npvt / NPVT1) config files.

The AES key is hidden inside precomputed lookup tables (tyboxes / mbl /
xor / tboxesLast); there is no explicit key. CTR mode uses the first
16 bytes of each blob as the initial counter block, incremented as a
big-endian 128-bit integer. Ported faithfully from the reference
implementation (napsternetv.php by @NimaDark045 / @APKReverseAcademy).
"""

from __future__ import annotations

import json
from typing import Dict, List

# AES ShiftRows order used by the white-box implementation
SHIFT_ORDER = (0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11)

U32 = 0xFFFFFFFF
U8 = 0xFF


class WhiteboxTables:
    def __init__(self, tables: Dict):
        self.nr: int = int(tables["nr"])
        # tybox/mbl outputs are 32-bit values that may be stored signed
        self.tyboxes: List = self._u32_tables(tables["tyboxes"])
        self.mbl: List = self._u32_tables(tables["mbl"])
        self.xor: List = tables["xor"]
        self.tboxes_last: List = [
            [v & U8 for v in row] for row in tables["tboxesLast"]
        ]

    @staticmethod
    def _u32_tables(rounds: List) -> List:
        return [
            [[v & U32 for v in box] for box in rnd]
            for rnd in rounds
        ]

    @classmethod
    def from_file(cls, path: str) -> "WhiteboxTables":
        with open(path, "r", encoding="utf-8") as f:
            return cls(json.load(f))


class WBAESCTR:
    def __init__(self, tables: WhiteboxTables):
        self.tables = tables

    def _shift_rows(self, state: List[int]) -> List[int]:
        return [state[SHIFT_ORDER[i]] for i in range(16)]

    def _encrypt_block(self, block: List[int]) -> List[int]:
        t = self.tables
        nr = t.nr
        tyboxes, xor_table = t.tyboxes, t.xor
        mbl, tboxes_last = t.mbl, t.tboxes_last

        buf = list(block)

        for rnd in range(nr - 1):
            buf = self._shift_rows(buf)

            for col in range(4):
                base = col * 4

                # Tyi pass: consume the shifted state of this column
                c = [
                    tyboxes[rnd][base + j][buf[base + j] & U8]
                    for j in range(4)
                ]
                for j in range(4):
                    slot = col * 24 + j * 6
                    hi = 28 - j * 8
                    lo = 24 - j * 8
                    b10 = xor_table[rnd][slot][(c[0] >> hi) & 0xF][(c[1] >> hi) & 0xF]
                    b11 = xor_table[rnd][slot + 1][(c[2] >> hi) & 0xF][(c[3] >> hi) & 0xF]
                    idx2 = xor_table[rnd][slot + 2][(c[0] >> lo) & 0xF][(c[1] >> lo) & 0xF] & U8
                    idx3 = xor_table[rnd][slot + 3][(c[2] >> lo) & 0xF][(c[3] >> lo) & 0xF] & U8
                    val5 = xor_table[rnd][slot + 5][idx2][idx3]
                    val4 = xor_table[rnd][slot + 4][b10 & U8][b11 & U8]
                    buf[base + j] = (val5 | (val4 << 4)) & U8

                # Mixing-biased layer pass: consumes the Tyi output
                c = [
                    mbl[rnd][base + j][buf[base + j] & U8]
                    for j in range(4)
                ]
                for j in range(4):
                    slot = col * 24 + j * 6
                    hi = 28 - j * 8
                    lo = 24 - j * 8
                    e0 = xor_table[rnd][slot][(c[0] >> hi) & 0xF][(c[1] >> hi) & 0xF] & U8
                    e1 = xor_table[rnd][slot + 1][(c[2] >> hi) & 0xF][(c[3] >> hi) & 0xF] & U8
                    e2 = xor_table[rnd][slot + 2][(c[0] >> lo) & 0xF][(c[1] >> lo) & 0xF] & U8
                    e3 = xor_table[rnd][slot + 3][(c[2] >> lo) & 0xF][(c[3] >> lo) & 0xF] & U8
                    val4 = xor_table[rnd][slot + 4][e0][e1] & U8
                    val5 = xor_table[rnd][slot + 5][e2][e3]
                    buf[base + j] = ((val4 << 4) | val5) & U8

        buf = self._shift_rows(buf)
        return [tboxes_last[i][buf[i] & U8] for i in range(16)]

    def decrypt(self, data: bytes) -> bytes:
        """Decrypt `nonce(16 bytes) || ciphertext` in WB-AES CTR mode."""
        if len(data) < 16:
            raise ValueError("Ciphertext truncated")
        counter = list(data[:16])
        ciphertext = data[16:]
        out = bytearray(len(ciphertext))
        keystream: List[int] = []

        for i, cipher_byte in enumerate(ciphertext):
            pos = i & 15
            if pos == 0:
                keystream = self._encrypt_block(counter)
                # big-endian 128-bit counter increment with carry
                for j in range(15, -1, -1):
                    counter[j] = (counter[j] + 1) & U8
                    if counter[j]:
                        break
            out[i] = keystream[pos] ^ cipher_byte

        return bytes(out)
