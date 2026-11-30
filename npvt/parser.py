"""NPVT1 config file parsing and decryption."""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass
from typing import Any, List

from .wbaes import WBAESCTR

MAGIC = "NPVT1"


class NpvtError(Exception):
    """Raised for invalid or unsupported npvt files."""


def _decode_base64_field(part: str) -> bytes:
    clean = re.sub(r"\s+", "", part)
    try:
        return base64.b64decode(clean, validate=True)
    except (binascii.Error, ValueError):
        pass
    # lenient path: URL-safe alphabet, missing padding, stray characters
    normalized = clean.replace("-", "+").replace("_", "/")
    normalized = re.sub(r"[^A-Za-z0-9+/=]", "", normalized)
    normalized += "=" * (-len(normalized) % 4)
    try:
        return base64.b64decode(normalized)
    except (binascii.Error, ValueError) as e:
        raise NpvtError(f"invalid base64 section: {e}") from e


def _parse_version(text: str) -> int:
    # PHP-style leading-integer cast: "" -> 0, "12abc" -> 12
    m = re.match(r"\s*[+-]?\d+", text)
    return int(m.group()) if m else 0


@dataclass
class NpvtConfig:
    version: int
    servers: Any
    setting: Any
    raw_parts: List[str]

    @property
    def is_success(self) -> bool:
        return True


def import_config(text: str, wbaes: WBAESCTR) -> NpvtConfig:
    """Decrypt an NPVT1 file body and return the parsed config."""
    text = text.lstrip("\ufeff").strip()
    if not text.startswith(MAGIC):
        raise NpvtError("invalid config header (expected NPVT1)")

    payload = text[len(MAGIC):].strip()
    parts = re.split(r"\s*,\s*", payload)
    if len(parts) != 3:
        raise NpvtError(
            f"invalid config: expected 3 sections, found {len(parts)}"
        )

    decrypted: List[str] = []
    for i, part in enumerate(parts):
        blob = _decode_base64_field(part)
        try:
            plain = wbaes.decrypt(blob).decode("utf-8")
        except UnicodeDecodeError as e:
            raise NpvtError(
                f"section {i}: decrypted data is not valid text "
                f"(wrong tables or unsupported format)"
            ) from e
        decrypted.append(plain.strip())

    version = _parse_version(decrypted[0])
    if version > 1:
        raise NpvtError(
            f"config version {version} requires an up-to-date app"
        )

    try:
        servers = json.loads(decrypted[1])
    except json.JSONDecodeError as e:
        raise NpvtError(f"failed to parse servers JSON: {e}") from e
    try:
        setting = json.loads(decrypted[2])
    except json.JSONDecodeError as e:
        raise NpvtError(f"failed to parse setting JSON: {e}") from e

    return NpvtConfig(
        version=version,
        servers=servers,
        setting=setting,
        raw_parts=decrypted,
    )
