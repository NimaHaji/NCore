"""Flat ``v2rayProfile`` entries -> standard Xray server records.

NPVO1 exports and gen-2 (NPVS v5) payloads store each server as a flat
profile (``configType``, ``server``, ``serverPort``, ``password`` ...)
instead of the full ``v2rayJson`` used by NPVT1. Rebuilding an equivalent
Xray JSON keeps every downstream consumer — the URI converter, the ping
list, the connect engine — working on one uniform shape.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

CONFIG_TYPES = {1: "vmess", 3: "shadowsocks", 5: "vless", 6: "trojan"}

_NETWORKS = {"tcp", "raw", "ws", "h2", "http", "grpc", "kcp", "quic", "httpupgrade", "xhttp"}


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value).strip()


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return _text(value).lower() in ("true", "1", "yes")


def _split_address(address: str) -> Tuple[str, int]:
    address = address.strip()
    if address.startswith("["):
        host, _, rest = address[1:].partition("]")
        port = _as_int(rest.lstrip(":"))
        return host, port
    if address.count(":") == 1:
        host, _, port = address.rpartition(":")
        return host, _as_int(port)
    return address, 0


def _alpn_list(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(item) for item in value if str(item)]
    text = _text(value)
    return [part.strip() for part in text.split(",") if part.strip()]


def _stream_settings(profile: Dict[str, Any]) -> Dict[str, Any]:
    network = _text(profile.get("network") or "tcp").lower()
    if network == "raw":
        network = "tcp"
    if network not in _NETWORKS:
        network = "tcp"
    security = _text(profile.get("security") or "none").lower()
    if security not in ("tls", "reality"):
        security = ""

    stream: Dict[str, Any] = {"network": network}
    if security:
        stream["security"] = security

    host = _text(profile.get("host"))
    path = _text(profile.get("path"))
    header_type = _text(profile.get("headerType"))

    if network == "ws":
        ws: Dict[str, Any] = {}
        if path:
            ws["path"] = path
        if host:
            ws["headers"] = {"Host": host}
        stream["wsSettings"] = ws
    elif network == "grpc":
        grpc: Dict[str, Any] = {}
        if _text(profile.get("serviceName")):
            grpc["serviceName"] = _text(profile.get("serviceName"))
        mode = _text(profile.get("mode") or profile.get("xhttpMode"))
        if mode in ("multi", "gun"):
            grpc["multiMode"] = mode == "multi"
        if _text(profile.get("authority")):
            grpc["authority"] = _text(profile.get("authority"))
        stream["grpcSettings"] = grpc
    elif network == "kcp":
        kcp: Dict[str, Any] = {}
        if header_type and header_type != "none":
            kcp["header"] = {"type": header_type}
        if _text(profile.get("seed")):
            kcp["seed"] = _text(profile.get("seed"))
        stream["kcpSettings"] = kcp
    elif network == "quic":
        quic: Dict[str, Any] = {}
        if _text(profile.get("quicSecurity")):
            quic["security"] = _text(profile.get("quicSecurity"))
        if _text(profile.get("key")):
            quic["key"] = _text(profile.get("key"))
        if header_type and header_type != "none":
            quic["header"] = {"type": header_type}
        stream["quicSettings"] = quic
    elif network in ("h2", "http"):
        h2: Dict[str, Any] = {}
        if host:
            h2["host"] = [part for part in host.split(",") if part]
        if path:
            h2["path"] = path
        stream["network"] = "h2"
        stream["httpSettings"] = h2
    elif network == "httpupgrade":
        upgrade: Dict[str, Any] = {}
        if path:
            upgrade["path"] = path
        if host:
            upgrade["host"] = host
        stream["httpupgradeSettings"] = upgrade
    elif network == "xhttp":
        xhttp: Dict[str, Any] = {}
        if path:
            xhttp["path"] = path
        if host:
            xhttp["host"] = host
        mode = _text(profile.get("xhttpMode") or profile.get("mode"))
        if mode:
            xhttp["mode"] = mode
        extra = profile.get("xhttpExtra")
        if isinstance(extra, str) and extra.strip():
            try:
                xhttp["extra"] = json.loads(extra)
            except json.JSONDecodeError:
                pass
        elif isinstance(extra, dict):
            xhttp["extra"] = extra
        stream["xhttpSettings"] = xhttp
    else:  # tcp
        tcp: Dict[str, Any] = {}
        if header_type and header_type != "none":
            tcp["header"] = {"type": header_type}
            request: Dict[str, Any] = {}
            if path:
                request["path"] = [path]
            if host:
                request["headers"] = {"Host": host}
            if request:
                tcp["header"]["request"] = request
        stream["tcpSettings"] = tcp

    if security == "tls":
        tls: Dict[str, Any] = {}
        if _text(profile.get("sni")):
            tls["serverName"] = _text(profile.get("sni"))
        fingerprint = _text(profile.get("fingerPrint") or profile.get("fingerprint"))
        if fingerprint:
            tls["fingerprint"] = fingerprint
        alpn = _alpn_list(profile.get("alpn"))
        if alpn:
            tls["alpn"] = alpn
        if _truthy(profile.get("tlsAllowInsecure") or profile.get("insecure")):
            tls["allowInsecure"] = True
        stream["tlsSettings"] = tls
    elif security == "reality":
        reality: Dict[str, Any] = {}
        if _text(profile.get("sni")):
            reality["serverName"] = _text(profile.get("sni"))
        fingerprint = _text(profile.get("fingerPrint") or profile.get("fingerprint"))
        if fingerprint:
            reality["fingerprint"] = fingerprint
        if _text(profile.get("publicKey")):
            reality["publicKey"] = _text(profile.get("publicKey"))
        if "shortId" in profile:
            reality["shortId"] = _text(profile.get("shortId"))
        if _text(profile.get("spiderX")):
            reality["spiderX"] = _text(profile.get("spiderX"))
        mldsa = _text(profile.get("mldsa65Verify") or profile.get("pqv"))
        if mldsa:
            reality["mldsa65Verify"] = mldsa
        stream["realitySettings"] = reality

    return stream


def flat_to_outbound(profile: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Build the Xray outbound object for one flat profile, or None."""
    kind = CONFIG_TYPES.get(_as_int(profile.get("configType")))
    if kind is None:
        return None

    address = _text(profile.get("server"))
    port = _as_int(profile.get("serverPort") or profile.get("port"))
    if not address:
        address, fallback_port = _split_address(_text(profile.get("address")))
        port = port or fallback_port
    if not address or port <= 0:
        return None

    password = _text(profile.get("password"))
    method = _text(profile.get("method"))
    flow = _text(profile.get("flow"))
    stream = _stream_settings(profile)

    outbound: Dict[str, Any] = {"tag": "proxy", "protocol": kind}
    if kind == "vless":
        user: Dict[str, Any] = {"id": password, "encryption": method or "none"}
        if flow:
            user["flow"] = flow
        outbound["settings"] = {"vnext": [{"address": address, "port": port, "users": [user]}]}
    elif kind == "vmess":
        user = {
            "id": password,
            "alterId": _as_int(profile.get("alterId")),
            "security": method or "auto",
        }
        outbound["settings"] = {"vnext": [{"address": address, "port": port, "users": [user]}]}
    elif kind == "trojan":
        server: Dict[str, Any] = {"address": address, "port": port, "password": password}
        if flow:
            server["flow"] = flow
        outbound["settings"] = {"servers": [server]}
    else:  # shadowsocks
        outbound["settings"] = {
            "servers": [
                {"address": address, "port": port, "method": method, "password": password}
            ]
        }
        stream = {"network": "tcp", "tcpSettings": {}}
    outbound["streamSettings"] = stream
    outbound["mux"] = {"enabled": False}
    return outbound


def flat_to_xray(profile: Dict[str, Any], remarks: str = "") -> Optional[Dict[str, Any]]:
    """Full runnable Xray config JSON for one flat profile (inbounds added later)."""
    outbound = flat_to_outbound(profile)
    if outbound is None:
        return None
    config: Dict[str, Any] = {
        "remarks": remarks,
        "log": {"loglevel": "warning"},
        "outbounds": [outbound],
    }
    return config


def profile_to_server(
    profile: Dict[str, Any],
    name: str = "",
    address: str = "",
) -> Optional[Dict[str, Any]]:
    """Wrap a flat profile in the standard npvt server record shape."""
    enriched = dict(profile)
    if address and not _text(enriched.get("server")):
        enriched["server"], port = _split_address(address)
        if port and not enriched.get("serverPort"):
            enriched["serverPort"] = port
    remarks = name or _text(profile.get("remarks")) or _text(profile.get("name"))
    config = flat_to_xray(enriched, remarks)
    if config is None:
        return None
    return {
        "name": remarks,
        "address": address or _text(profile.get("address")),
        "type": "V2RAY",
        "v2rayProfile": {
            "configType": _as_int(profile.get("configType")),
            "remarks": remarks,
            "server": _text(enriched.get("server")),
            "serverPort": _as_int(enriched.get("serverPort") or enriched.get("port")),
            "v2rayJson": json.dumps(config, ensure_ascii=False),
        },
    }


def configs_to_servers(configs: Any) -> Tuple[List[Dict[str, Any]], List[str], List[str]]:
    """Split a decoded config list into server records, raw URIs, and notes."""
    servers: List[Dict[str, Any]] = []
    uris: List[str] = []
    notes: List[str] = []
    if not isinstance(configs, list):
        return servers, uris, notes

    for item in configs:
        if isinstance(item, str):
            text = item.strip()
            if text and "://" in text:
                uris.append(text)
            continue
        if not isinstance(item, dict):
            continue

        if isinstance(item.get("v2rayProfile"), dict):
            profile = item["v2rayProfile"]
            remarks = _text(item.get("name")) or _text(profile.get("remarks"))
            address = _text(item.get("address"))
            if isinstance(profile.get("v2rayJson"), str) and profile["v2rayJson"].strip():
                entry = dict(item)
                entry.setdefault("name", remarks)
                servers.append(entry)
                continue
            server = profile_to_server(profile, remarks, address)
            if server:
                servers.append(server)
            else:
                notes.append(f"unsupported profile: {remarks or 'unnamed'}")
            continue

        if "outbounds" in item:
            servers.append(
                {
                    "name": _text(item.get("remarks")) or "config",
                    "v2rayProfile": {"v2rayJson": json.dumps(item, ensure_ascii=False)},
                }
            )
            continue

        if "configType" in item:
            remarks = _text(item.get("remarks")) or _text(item.get("name"))
            server = profile_to_server(item, remarks)
            if server:
                servers.append(server)
            else:
                notes.append(f"unsupported profile: {remarks or 'unnamed'}")
            continue

        if "sshConfig" in item:
            notes.append(f"SSH config skipped: {_text(item.get('name')) or 'unnamed'}")
            continue

    return servers, uris, notes
