"""NPVS container decoding: binary envelopes and text exports.

Supported inputs (auto-detected):

- ``NPVO1``  — open export: marker + plain JSON ``{"configs": [...]}``
- ``NPVT1``  — classic WB-AES text container (three comma-separated parts)
- ``NPVTSUB1`` — subscription container, same layout as NPVT1
- ``NPVS`` v1 — binary envelope: JSON header, app-key or passphrase wrap,
  ChaCha20-Poly1305 body
- ``NPVS`` v5 — "gen-2" compact envelope: binary header, white-box app-key
  or PBKDF2 passphrase wrap, per-field ChaCha20-Poly1305 records
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .chacha import ChaChaError, open_
from .flat import configs_to_servers
from .sentinel import decode_sentinels

MAGIC = b"NPVS"
OPEN_MARKER = "NPVO1"
LEGACY_MARKER = "NPVT1"
SUB_MARKER = "NPVTSUB1"

# standard subscription payloads are base64-encoded lists of share links
_SHARE_PREFIXES = (
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "ssr://",
    "socks://",
    "socks5://",
    "hysteria://",
    "hysteria2://",
    "hy2://",
    "tuic://",
    "wireguard://",
    "anytls://",
)

WRAP_SIZE = 60
SALT_SIZE = 16
KDF_APPKEY = "wbaes-ctr-sha256"
KDF_PASS = "pbkdf2-hmac-sha256"
KEY_GEN = 1
MAX_ITERS = 10_000_000

GEN2_VERSION = 5
GEN2_HEADER_FIXED = 53
GEN2_METADATA_INFO = b"NPVS-v5/metadata"
GEN2_FIELD_KEY_INFO = b"NPV-fields-v1/field/"
GEN2_RECORD_AAD_INFO = b"NPV-fields-v1/record/"
GEN2_BODY_MAGIC = b"NPF\x01"
GEN2_SENTINEL_SEQ = 0xFFFF
METHOD_RECIPIENT = 0
METHOD_PASS = 1
METHOD_APPKEY = 2
RECIPIENT_PK_SIZE = 32
RECIPIENT_WRAP_SIZE = 0x5D
PASS_BLOCK_SIZE = 80

SUBSCRIPTION_KEYS = (
    "url",
    "subscription",
    "subscriptionurl",
    "suburl",
    "sub",
    "sourceurl",
    "source",
    "link",
)

TABLES_PATH = Path(__file__).resolve().parent.parent / "tables.json"


class NpvsError(Exception):
    """Raised for invalid, unsupported or password-protected npvs payloads."""


def _b64url(value: str) -> bytes:
    text = value.strip()
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as e:
        raise NpvsError(f"invalid base64url field: {e}") from e


def _be16(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 2], "big")


def _be32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 4], "big")


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = b""
    block = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes((counter,)), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


@dataclass
class DecodedPayload:
    format: str
    servers: List[Dict[str, Any]] = field(default_factory=list)
    uris: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    subscription_urls: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    raw_configs: List[Any] = field(default_factory=list)

    @property
    def config_count(self) -> int:
        return len(self.servers) + len(self.uris)


def _text_of(data: bytes) -> Optional[str]:
    head = data.lstrip(b"\xef\xbb\xbf \t\r\n")
    try:
        return head.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _decode_base64_sublist(data: bytes) -> Optional[bytes]:
    """Decode a base64 subscription body back to its share-URI text.

    Standard subscription URLs serve a single base64 blob (not NPVS/NPVT),
    so this runs only after every native format failed. The decoded text
    must start with a known share scheme to avoid turning random base64
    noise into a bogus "subscription".
    """
    if len(data) < 16 or b"\x00" in data:
        return None
    text = _text_of(data)
    if text is None:
        return None
    cleaned = "".join(text.split())
    if len(cleaned) < 16 or not cleaned.isascii():
        return None
    if not all(c.isalnum() or c in "+/=-_" for c in cleaned):
        return None
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        raw = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        return None
    decoded = _text_of(raw)
    if not decoded:
        return None
    head = decoded.lstrip().lower()
    if not head.startswith(_SHARE_PREFIXES):
        return None
    return raw


def detect_format(data: bytes) -> str:
    """Best-effort format label for a payload."""
    text = _text_of(data)
    if text is not None:
        stripped = text.lstrip()
        if stripped.startswith(OPEN_MARKER):
            return "npvo1"
        if stripped.startswith(SUB_MARKER):
            return "npvtsub1"
        if stripped.startswith(LEGACY_MARKER):
            return "npvt1"
        if "://" in stripped and not stripped.startswith("{") and not stripped.startswith("["):
            return "uris"
        if stripped.startswith("{") or stripped.startswith("["):
            return "json"
    if data[:4] == MAGIC:
        if len(data) > 4 and data[4] == GEN2_VERSION:
            return "npvs-gen2"
        return "npvs-v1"
    return "unknown"


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def decode_payload(
    data: bytes,
    passphrase: str = "",
    wbaes: Any = None,
) -> DecodedPayload:
    """Decode any supported NPV payload into servers and/or raw URIs."""
    fmt = detect_format(data)
    if fmt == "npvo1":
        return _decode_open(data)
    if fmt in ("npvt1", "npvtsub1"):
        return _decode_legacy(data, wbaes, fmt)
    if fmt == "npvs-v1":
        return _decode_v1(data, passphrase)
    if fmt == "npvs-gen2":
        return _decode_gen2(data, passphrase)
    if fmt == "uris":
        return _decode_uris(data)
    if fmt == "json":
        return _decode_json(text=_text_of(data) or "")
    decoded = _decode_base64_sublist(data)
    if decoded is not None:
        return _decode_uris(decoded)
    raise NpvsError("unrecognized payload (not npvs/npvt/uris)")


def _decode_uris(data: bytes) -> DecodedPayload:
    uris = []
    for line in (_text_of(data) or "").splitlines():
        line = line.strip()
        if "://" in line and not line.startswith("#"):
            uris.append(line)
    if not uris:
        raise NpvsError("no share URIs found")
    return DecodedPayload(format="uris", uris=uris)


def _decode_json(text: str) -> DecodedPayload:
    try:
        parsed = json.loads(decode_sentinels(text))
    except json.JSONDecodeError as e:
        raise NpvsError(f"payload is not valid JSON: {e}") from e
    configs: Any
    if isinstance(parsed, dict):
        configs = parsed.get("configs")
        if configs is None and "servers" in parsed:
            servers = parsed["servers"]
            uris: List[str] = []
            notes: List[str] = []
            return DecodedPayload(format="json", servers=servers or [], notes=notes)
    elif isinstance(parsed, list):
        configs = parsed
    else:
        raise NpvsError("JSON payload has no config list")
    servers, uris, notes = configs_to_servers(configs)
    payload = DecodedPayload(format="json", servers=servers, uris=uris, notes=notes)
    payload.raw_configs = configs if isinstance(configs, list) else []
    payload.subscription_urls = _find_subscription_urls(parsed)
    return payload


# ---------------------------------------------------------------------------
# NPVO1 open export
# ---------------------------------------------------------------------------

def _decode_open(data: bytes) -> DecodedPayload:
    text = _text_of(data)
    if text is None:
        raise NpvsError("NPVO1 payload is not text")
    body = text.lstrip()
    body = body[len(OPEN_MARKER):].strip() if body.startswith(OPEN_MARKER) else body
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError as e:
        raise NpvsError(f"NPVO1 payload is not valid JSON: {e}") from e
    configs = parsed.get("configs") if isinstance(parsed, dict) else parsed
    if not isinstance(configs, list) or not configs:
        raise NpvsError("NPVO1 payload has no configs")
    decoded = decode_sentinels(json.dumps(configs))  # cheap sentinel pass
    try:
        configs = json.loads(decoded)
    except json.JSONDecodeError:
        pass
    servers, uris, notes = configs_to_servers(configs)
    payload = DecodedPayload(format="npvo1", servers=servers, uris=uris, notes=notes)
    payload.raw_configs = configs
    payload.subscription_urls = _find_subscription_urls(parsed)
    return payload


# ---------------------------------------------------------------------------
# NPVT1 / NPVTSUB1 (text container)
# ---------------------------------------------------------------------------

def _decode_legacy(data: bytes, wbaes: Any, fmt: str) -> DecodedPayload:
    from .parser import NpvtError, import_config

    text = _text_of(data)
    if text is None:
        raise NpvsError("legacy container payload is not text")
    if wbaes is None:
        from .wbaes import WBAESCTR, WhiteboxTables

        if not TABLES_PATH.is_file():
            raise NpvsError(f"white-box tables not found: {TABLES_PATH}")
        wbaes = WBAESCTR(WhiteboxTables.from_file(str(TABLES_PATH)))
    stripped = text.lstrip("\ufeff \t\r\n")
    if fmt == "npvtsub1":
        stripped = LEGACY_MARKER + stripped[len(SUB_MARKER):]
    try:
        config = import_config(stripped, wbaes)
    except NpvtError as e:
        raise NpvsError(str(e)) from e

    servers = config.servers if isinstance(config.servers, list) else []
    payload = DecodedPayload(
        format=fmt,
        servers=servers,
        metadata={"version": config.version, "setting": config.setting},
    )
    payload.raw_configs = servers
    payload.subscription_urls = _find_subscription_urls(config.servers)
    return payload


# ---------------------------------------------------------------------------
# Binary envelope parsing
# ---------------------------------------------------------------------------

def _parse_envelope(data: bytes) -> Tuple[dict, bytes, bytes, bytes, bytes]:
    if len(data) < 89 or data[:4] != MAGIC:
        raise NpvsError("not an NPVS envelope")
    version = data[4]
    if version > 1:
        raise NpvsError(f"unsupported NPVS envelope version {version}")
    header_len = _be32(data, 5)
    if 9 + header_len > len(data):
        raise NpvsError("invalid NPVS header length")
    header_raw = data[9:9 + header_len]
    try:
        header = json.loads(header_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise NpvsError(f"NPVS header is not valid JSON: {e}") from e
    offset = 9 + header_len
    if offset + 16 > len(data):
        raise NpvsError("truncated NPVS body header")
    nonce = data[offset:offset + 12]
    body_len = _be32(data, offset + 12)
    offset += 16
    if body_len < 16 or offset + body_len + 64 > len(data):
        raise NpvsError("invalid NPVS body length")
    body = data[offset:offset + body_len]
    signature = data[offset + body_len:offset + body_len + 64]
    return header, header_raw, nonce, body, signature


def _unwrap_dek_v1(header: dict, passphrase: str) -> Tuple[bytes, List[str]]:
    notes: List[str] = []
    app_key = header.get("appKey")
    pass_wrap = header.get("passphrase")
    if isinstance(app_key, dict):
        if app_key.get("kdf") != KDF_APPKEY:
            raise NpvsError(f"unsupported app-key KDF: {app_key.get('kdf')}")
        if int(app_key.get("keyId", 0)) != KEY_GEN:
            raise NpvsError(f"unsupported app-key generation: {app_key.get('keyId')}")
        salt = _b64url(str(app_key.get("salt", "")))
        wrap = _b64url(str(app_key.get("wrap", "")))
        if len(salt) != SALT_SIZE or len(wrap) != WRAP_SIZE:
            raise NpvsError("malformed app-key wrap")
        from .npvs_wb import instance

        for kdk in instance().custodian_kdks(salt):
            try:
                return open_(kdk, wrap[:12], wrap[12:], salt), notes
            except ChaChaError:
                continue
        raise NpvsError("no custodian key matched the app-key wrap")
    if isinstance(pass_wrap, dict):
        if pass_wrap.get("kdf") != KDF_PASS:
            raise NpvsError(f"unsupported passphrase KDF: {pass_wrap.get('kdf')}")
        iters = int(pass_wrap.get("iters", 0))
        if not 1 <= iters <= MAX_ITERS:
            raise NpvsError(f"invalid passphrase iteration count: {iters}")
        if not passphrase:
            raise NpvsError("this config is passphrase-protected; a passphrase is required")
        salt = _b64url(str(pass_wrap.get("salt", "")))
        wrap = _b64url(str(pass_wrap.get("wrap", "")))
        if len(wrap) != WRAP_SIZE:
            raise NpvsError("malformed passphrase wrap")
        derived = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iters, 32)
        try:
            return open_(derived, wrap[:12], wrap[12:], salt), notes
        except ChaChaError as e:
            raise NpvsError("wrong passphrase") from e
    if header.get("recipients"):
        raise NpvsError(
            "this envelope is sealed to recipient keys; the recipient private key is required"
        )
    raise NpvsError("envelope has no supported unlock method")


def _creator_message(header: dict) -> List[str]:
    policy = header.get("policy") or {}
    parts = []
    for key in ("displayMessage", "customServerMessage"):
        value = str(policy.get(key) or "").strip()
        if value:
            parts.append(value)
    return parts


def _decode_v1(data: bytes, passphrase: str) -> DecodedPayload:
    header, header_raw, nonce, body, _signature = _parse_envelope(data)
    dek, notes = _unwrap_dek_v1(header, passphrase)
    try:
        plain = open_(dek, nonce, body, header_raw)
    except ChaChaError as e:
        raise NpvsError(f"payload decryption failed: {e}") from e
    try:
        text = decode_sentinels(plain.decode("utf-8"))
    except UnicodeDecodeError as e:
        raise NpvsError("decrypted payload is not valid UTF-8") from e
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as e:
        raise NpvsError(f"decrypted payload is not valid JSON: {e}") from e
    configs = parsed.get("configs") if isinstance(parsed, dict) else parsed
    servers, uris, extra_notes = configs_to_servers(configs)
    payload = DecodedPayload(
        format="npvs-v1",
        servers=servers,
        uris=uris,
        notes=notes + extra_notes + _creator_message(header),
        metadata={"configId": header.get("configId", "")},
    )
    payload.raw_configs = configs if isinstance(configs, list) else []
    payload.subscription_urls = _find_subscription_urls(parsed)
    return payload


# ---------------------------------------------------------------------------
# Gen-2 (v5) envelope
# ---------------------------------------------------------------------------

@dataclass
class _Gen2Envelope:
    header: bytes
    prefix: bytes
    config_id: bytes
    creator: bytes
    method: int
    recipients: int
    salt: bytes
    wrap: bytes
    meta_blob: bytes
    nonce: bytes
    body: bytes
    signature: bytes
    iters: int = 0


def _parse_gen2(data: bytes) -> _Gen2Envelope:
    if len(data) < 9 or data[:4] != MAGIC or data[4] != GEN2_VERSION:
        raise NpvsError("not an NPVS gen-2 envelope")
    header_len = _be32(data, 5)
    if header_len < GEN2_HEADER_FIXED or 9 + header_len > len(data):
        raise NpvsError("bad gen-2 header length")
    header = data[9:9 + header_len]
    if header[0] != 1:
        raise NpvsError(f"unsupported gen-2 header version {header[0]}")
    method = header[50]
    if method not in (METHOD_RECIPIENT, METHOD_PASS, METHOD_APPKEY):
        raise NpvsError(f"unknown gen-2 unlock method {method}")
    recipients = _be16(header, 51)
    if recipients > 0x400:
        raise NpvsError("too many gen-2 recipients")
    if method == METHOD_RECIPIENT and recipients == 0:
        raise NpvsError("invalid gen-2 envelope header")

    env = _Gen2Envelope(
        header=header,
        prefix=b"",
        config_id=header[1:17],
        creator=header[17:50],
        method=method,
        recipients=recipients,
        salt=b"",
        wrap=b"",
        meta_blob=b"",
        nonce=b"",
        body=b"",
        signature=b"",
    )
    offset = GEN2_HEADER_FIXED + recipients * (RECIPIENT_PK_SIZE + RECIPIENT_WRAP_SIZE)
    if method == METHOD_PASS:
        if offset + PASS_BLOCK_SIZE + 4 > len(header):
            raise NpvsError("truncated gen-2 passphrase block")
        env.iters = _be32(header, offset)
        if not 1 <= env.iters <= MAX_ITERS:
            raise NpvsError(f"invalid gen-2 iteration count {env.iters}")
        env.salt = header[offset + 4:offset + 20]
        env.wrap = header[offset + 20:offset + PASS_BLOCK_SIZE]
        offset += PASS_BLOCK_SIZE
    elif method == METHOD_APPKEY:
        if offset + 78 > len(header):
            raise NpvsError("truncated gen-2 app-key block")
        if _be16(header, offset) != METHOD_APPKEY:
            raise NpvsError("missing gen-2 app-key block")
        env.salt = header[offset + 2:offset + 18]
        env.wrap = header[offset + 18:offset + 78]
        offset += 78

    if offset + 4 > len(header):
        raise NpvsError("truncated gen-2 metadata length")
    meta_len = _be32(header, offset)
    if meta_len < 16 or offset + 4 + meta_len > len(header):
        raise NpvsError("bad gen-2 metadata length")
    env.prefix = header[:offset]
    env.meta_blob = header[offset + 4:offset + 4 + meta_len]

    offset = 9 + header_len
    if offset + 16 > len(data):
        raise NpvsError("truncated gen-2 body header")
    env.nonce = data[offset:offset + 12]
    body_len = _be32(data, offset + 12)
    offset += 16
    if body_len < 32 or offset + body_len + 64 > len(data):
        raise NpvsError("bad gen-2 body length")
    env.body = data[offset:offset + body_len]
    env.signature = data[offset + body_len:offset + body_len + 64]
    return env


def _gen2_unlock(env: _Gen2Envelope, passphrase: str) -> Tuple[bytes, List[str]]:
    notes: List[str] = []
    if env.method == METHOD_APPKEY:
        from .npvs_gen2_wb import app_key_a16, app_key_kdk

        a16 = app_key_a16(env.salt)
        kdk = app_key_kdk(a16, env.config_id)
    elif env.method == METHOD_PASS:
        if not passphrase:
            raise NpvsError(
                "this config is passphrase-protected; a passphrase is required"
            )
        kdk = hashlib.pbkdf2_hmac(
            "sha256", passphrase.encode("utf-8"), env.salt, env.iters, 32
        )
        notes.append(f"kdf: pbkdf2-hmac-sha256 iterations={env.iters}")
    else:
        raise NpvsError(
            f"this envelope is sealed to {env.recipients} recipient key(s); "
            "the recipient private key is required"
        )
    try:
        dek = open_(kdk, env.wrap[:12], env.wrap[12:], env.salt)
    except ChaChaError as e:
        if env.method == METHOD_PASS:
            raise NpvsError("wrong passphrase") from e
        raise NpvsError(f"app-key wrap did not open: {e}") from e
    return dek, notes


def _parse_gen2_body(body: bytes) -> Tuple[bytes, List[Tuple[int, int, bytes]]]:
    if len(body) < 38 or body[:4] != GEN2_BODY_MAGIC:
        raise NpvsError("bad gen-2 NPF body")
    content_id = body[4:36]
    count = _be16(body, 36)
    offset = 38
    rows: List[Tuple[int, int, bytes]] = []
    for _ in range(count):
        if offset + 6 > len(body):
            raise NpvsError("truncated gen-2 field header")
        seq = _be16(body, offset)
        flags = _be16(body, offset + 2)
        blob_len = _be16(body, offset + 4)
        if offset + 6 + blob_len > len(body):
            raise NpvsError("truncated gen-2 field blob")
        rows.append((seq, flags, body[offset + 6:offset + 6 + blob_len]))
        offset += 6 + blob_len
    return content_id, rows


def _gen2_field_text(raw: bytes) -> str:
    text = raw.decode("utf-8", "replace").strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text[1:-1]
    return text


def _gen2_substitute(value: Any, fields: Dict[int, bytes]) -> Any:
    if isinstance(value, float):
        seq = int(value)
        return decode_sentinels(_gen2_field_text(fields.get(seq, b"")))
    if isinstance(value, int):
        return decode_sentinels(_gen2_field_text(fields.get(value, b"")))
    if isinstance(value, list):
        return [_gen2_substitute(item, fields) for item in value]
    if isinstance(value, dict):
        return {key: _gen2_substitute(item, fields) for key, item in value.items()}
    return value


def _gen2_metadata_message(metadata: bytes) -> List[str]:
    try:
        parsed = json.loads(metadata.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return []
    policy = parsed.get("policy") or {}
    parts = []
    for key in ("displayMessage", "customServerMessage"):
        value = str(policy.get(key) or "").strip()
        if value:
            parts.append(value)
    return parts


def _decode_gen2(data: bytes, passphrase: str) -> DecodedPayload:
    env = _parse_gen2(data)
    dek, notes = _gen2_unlock(env, passphrase)

    meta_key = hkdf_sha256(dek, env.nonce, GEN2_METADATA_INFO)
    try:
        metadata = open_(meta_key, env.nonce, env.meta_blob, env.prefix)
    except ChaChaError as e:
        raise NpvsError(f"sealed metadata did not open: {e}") from e

    content_id, rows = _parse_gen2_body(env.body)
    fields: Dict[int, bytes] = {}
    for seq, _flags, blob in rows:
        if len(blob) < 16:
            continue
        key = hkdf_sha256(dek, content_id, GEN2_FIELD_KEY_INFO + seq.to_bytes(2, "big"))
        plain_len = len(blob) - 16
        aad = (
            GEN2_RECORD_AAD_INFO
            + content_id
            + seq.to_bytes(2, "big")
            + plain_len.to_bytes(4, "big")
        )
        try:
            fields[seq] = open_(key, b"\x00" * 12, blob, aad)
        except ChaChaError:
            continue

    table = fields.get(GEN2_SENTINEL_SEQ)
    if table is None:
        raise NpvsError("gen-2 payload has no config table")
    try:
        spec = json.loads(decode_sentinels(table.decode("utf-8")))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise NpvsError(f"gen-2 config table is malformed: {e}") from e

    configs = _gen2_substitute(spec.get("configs") if isinstance(spec, dict) else spec, fields)
    servers, uris, extra_notes = configs_to_servers(configs)
    payload = DecodedPayload(
        format="npvs-gen2",
        servers=servers,
        uris=uris,
        notes=notes + extra_notes + _gen2_metadata_message(metadata),
        metadata={"configId": env.config_id.hex()},
    )
    payload.raw_configs = configs if isinstance(configs, list) else []
    payload.subscription_urls = _find_subscription_urls(configs)
    return payload


# ---------------------------------------------------------------------------
# Subscription URL discovery (hybrid .npvs "sub" exports)
# ---------------------------------------------------------------------------

def _iter_urls(value: Any, key: str = "") -> List[str]:
    found: List[str] = []
    if isinstance(value, dict):
        for child_key, child in value.items():
            found.extend(_iter_urls(child, child_key))
    elif isinstance(value, list):
        for child in value:
            found.extend(_iter_urls(child, key))
    elif isinstance(value, str):
        text = value.strip()
        lowered = key.lower()
        if text.lower().startswith(("http://", "https://")):
            if lowered in SUBSCRIPTION_KEYS:
                found.append(text)
            elif lowered not in ("remarks", "name", "message", "displaymessage", "customservermessage"):
                found.append(text)
    return found


def _find_subscription_urls(value: Any) -> List[str]:
    urls: List[str] = []
    for url in _iter_urls(value):
        if "t.me/" in url or "telegram." in url:
            continue
        if url not in urls:
            urls.append(url)
    return urls
