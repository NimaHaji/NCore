"""Sentinel encoding used inside NPV Tunnel payloads.

Some NPVO1 exports and all gen-2 (NPVS v5) field values hide strings as
``npvs1:<base64>`` tokens. The token alphabet also accepts the URL-safe
characters and stray padding; decoding is applied to whole JSON documents
(or individual values) before they are parsed.
"""

from __future__ import annotations

import base64
import binascii
from typing import Any

PREFIX = "npvs1:"
ALPHABET = set(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-"
)


def _decode_token(token: str) -> bytes:
    attempts = (
        lambda s: base64.b64decode(s, validate=True),
        lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)),
    )
    for attempt in attempts:
        try:
            return attempt(token)
        except (binascii.Error, ValueError):
            continue
    raise ValueError("invalid sentinel token")


def decode_sentinels(text: str) -> str:
    """Replace every ``npvs1:`` token in ``text`` with its decoded bytes."""
    out = []
    rest = text
    while True:
        before, sep, after = rest.partition(PREFIX)
        if not sep:
            out.append(rest)
            return "".join(out)
        out.append(before)
        rest = after
        end = 0
        while end < len(rest) and rest[end] in ALPHABET:
            end += 1
        token = rest[:end]
        rest = rest[end:]
        try:
            out.append(_decode_token(token).decode("utf-8", "replace"))
        except ValueError:
            out.append(PREFIX + token)


def decode_sentinel_value(value: str) -> str:
    """Decode one value that is exactly one sentinel token."""
    text = value.strip()
    if not text.startswith(PREFIX):
        return value
    token = text[len(PREFIX):]
    try:
        return _decode_token(token).decode("utf-8", "replace")
    except ValueError:
        return value


def decode_tree(value: Any) -> Any:
    """Recursively decode sentinel strings inside parsed JSON."""
    if isinstance(value, str):
        return decode_sentinels(value)
    if isinstance(value, list):
        return [decode_tree(item) for item in value]
    if isinstance(value, dict):
        return {key: decode_tree(item) for key, item in value.items()}
    return value
