"""Minimal pure-Python ChaCha20-Poly1305 (RFC 8439) for NPVS envelopes.

The NPVS container authenticates and encrypts its body and every gen-2
field with ChaCha20-Poly1305. Keeping a small self-contained AEAD here
avoids an extra runtime dependency in the packaged app; correctness is
checked against RFC 8439 test vectors in ``selftest.py``.
"""

from __future__ import annotations

import struct

_MASK32 = 0xFFFFFFFF


class ChaChaError(Exception):
    """Raised when the Poly1305 tag does not verify."""


def _rotl32(v: int, n: int) -> int:
    return ((v << n) | (v >> (32 - n))) & _MASK32


def _quarter_round(s, a, b, c, d) -> None:
    s[a] = (s[a] + s[b]) & _MASK32
    s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _MASK32
    s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & _MASK32
    s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _MASK32
    s[b] = _rotl32(s[b] ^ s[c], 7)


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    state += list(struct.unpack("<8I", key))
    state.append(counter & _MASK32)
    state += list(struct.unpack("<3I", nonce))
    work = list(state)
    for _ in range(10):
        _quarter_round(work, 0, 4, 8, 12)
        _quarter_round(work, 1, 5, 9, 13)
        _quarter_round(work, 2, 6, 10, 14)
        _quarter_round(work, 3, 7, 11, 15)
        _quarter_round(work, 0, 5, 10, 15)
        _quarter_round(work, 1, 6, 11, 12)
        _quarter_round(work, 2, 7, 8, 13)
        _quarter_round(work, 3, 4, 9, 14)
    out = [(work[i] + state[i]) & _MASK32 for i in range(16)]
    return struct.pack("<16I", *out)


def _chacha20_xor(key: bytes, nonce: bytes, data: bytes, counter: int = 0) -> bytes:
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("chacha20: bad key/nonce size")
    out = bytearray(len(data))
    for offset in range(0, len(data), 64):
        block = _chacha20_block(key, counter + offset // 64, nonce)
        chunk = data[offset:offset + 64]
        for i, byte in enumerate(chunk):
            out[offset + i] = byte ^ block[i]
    return bytes(out)


def _poly1305_tag(key: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for offset in range(0, len(msg), 16):
        chunk = msg[offset:offset + 16]
        acc = (acc + int.from_bytes(chunk + b"\x01", "little")) * r % p
    acc = (acc + s) & ((1 << 128) - 1)
    return acc.to_bytes(16, "little")


def _derive_tag_key(key: bytes, nonce: bytes) -> bytes:
    return _chacha20_block(key, 0, nonce)[:32]


def seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt-and-authenticate; returns ciphertext || 16-byte tag."""
    tag_key = _derive_tag_key(key, nonce)
    ciphertext = _chacha20_xor(key, nonce, plaintext, counter=1)
    mac_data = aad + b"\x00" * (-len(aad) % 16) + ciphertext + b"\x00" * (-len(ciphertext) % 16)
    lengths = struct.pack("<QQ", len(aad), len(ciphertext))
    return ciphertext + _poly1305_tag(tag_key, mac_data + lengths)


def open_(key: bytes, nonce: bytes, sealed: bytes, aad: bytes = b"") -> bytes:
    """Verify the Poly1305 tag and decrypt; raises ChaChaError on tamper."""
    if len(key) != 32:
        raise ValueError("chacha20poly1305: key must be 32 bytes")
    if len(nonce) != 12:
        raise ValueError("chacha20poly1305: nonce must be 12 bytes")
    if len(sealed) < 16:
        raise ChaChaError("ciphertext shorter than the tag")
    ciphertext, tag = sealed[:-16], sealed[-16:]
    tag_key = _derive_tag_key(key, nonce)
    mac_data = aad + b"\x00" * (-len(aad) % 16) + ciphertext + b"\x00" * (-len(ciphertext) % 16)
    lengths = struct.pack("<QQ", len(aad), len(ciphertext))
    expected = _poly1305_tag(tag_key, mac_data + lengths)
    if not _constant_time_equal(expected, tag):
        raise ChaChaError("authentication tag mismatch")
    return _chacha20_xor(key, nonce, ciphertext, counter=1)


def _constant_time_equal(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0
