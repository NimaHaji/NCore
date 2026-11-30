"""Convert decrypted NPV Tunnel server entries to standard share URIs.

Reads each server's embedded v2ray config (`v2rayJson`), locates the
proxy outbound, and emits v2rayNG-compatible URIs:
vless://, vmess://, trojan:// and ss:// (SIP002).
"""

from __future__ import annotations

import base64
import json
from typing import Any, Dict, List, Optional
from urllib.parse import quote

PROXY_PROTOCOLS = ("vless", "vmess", "trojan", "shadowsocks", "socks", "http")

REMARK_FALLBACK_KEYS = ("remarks", "name", "address")


def _b64(data: str) -> str:
    return base64.b64encode(data.encode("utf-8")).decode("ascii")


def _host_port(address: str, port: Any) -> str:
    """authority host:port with IPv6 bracketing"""
    port = int(port)
    addr = address.strip()
    if addr.startswith("["):
        return f"{addr}:{port}"  # already bracketed
    if ":" in addr:
        return f"[{addr}]:{port}"
    return f"{addr}:{port}"


def _find_proxy_outbound(config: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    outbounds = config.get("outbounds") or []
    for outbound in outbounds:
        if outbound.get("tag") == "proxy":
            return outbound
    for outbound in outbounds:
        if outbound.get("protocol") in PROXY_PROTOCOLS:
            return outbound
    return None


def _ws_host(ws: Dict[str, Any]) -> str:
    host = ws.get("host")
    if host:
        return str(host)
    headers = ws.get("headers") or {}
    for key in ("Host", "host"):
        if headers.get(key):
            return str(headers[key])
    return ""


def _stream_params(stream: Dict[str, Any]) -> Dict[str, str]:
    """Build the shared query parameters from streamSettings."""
    params: Dict[str, str] = {}
    if not stream:
        return params

    network = str(stream.get("network") or "tcp")
    params["type"] = network

    security = str(stream.get("security") or "").strip()
    if security and security != "none":
        params["security"] = security
    elif network in ("ws", "grpc", "httpupgrade"):
        params["security"] = "none"

    if security == "tls":
        tls = stream.get("tlsSettings") or {}
        if tls.get("serverName"):
            params["sni"] = str(tls["serverName"])
        if tls.get("fingerprint"):
            params["fp"] = str(tls["fingerprint"])
        if tls.get("alpn"):
            params["alpn"] = ",".join(str(a) for a in tls["alpn"])
        if tls.get("allowInsecure"):
            params["allowInsecure"] = "1"
    elif security == "reality":
        reality = stream.get("realitySettings") or {}
        if reality.get("serverName"):
            params["sni"] = str(reality["serverName"])
        if reality.get("fingerprint"):
            params["fp"] = str(reality["fingerprint"])
        if reality.get("publicKey"):
            params["pbk"] = str(reality["publicKey"])
        if reality.get("shortId"):
            params["sid"] = str(reality["shortId"])
        if reality.get("spiderX"):
            params["spx"] = str(reality["spiderX"])

    if network == "ws":
        ws = stream.get("wsSettings") or {}
        if ws.get("path"):
            params["path"] = str(ws["path"])
        host = _ws_host(ws)
        if host:
            params["host"] = host
    elif network == "grpc":
        grpc = stream.get("grpcSettings") or {}
        if grpc.get("serviceName"):
            params["serviceName"] = str(grpc["serviceName"])
        if grpc.get("multiMode"):
            params["mode"] = "multi"
    elif network == "kcp":
        kcp = stream.get("kcpSettings") or {}
        header_type = (kcp.get("header") or {}).get("type")
        if header_type and header_type != "none":
            params["headerType"] = str(header_type)
        if kcp.get("seed"):
            params["seed"] = str(kcp["seed"])
    elif network == "httpupgrade":
        up = stream.get("httpupgradeSettings") or {}
        if up.get("path"):
            params["path"] = str(up["path"])
        host = up.get("host")
        if host:
            params["host"] = str(host)
    elif network in ("h2", "h3"):
        h2 = stream.get("httpSettings") or {}
        if h2.get("path"):
            params["path"] = str(h2["path"])
        if h2.get("host"):
            host = h2["host"]
            params["host"] = ",".join(host) if isinstance(host, list) else str(host)
    elif network == "tcp":
        tcp = stream.get("tcpSettings") or {}
        header_type = (tcp.get("header") or {}).get("type")
        if header_type and header_type != "none":
            params["headerType"] = str(header_type)

    return params


def _query_string(params: Dict[str, str]) -> str:
    return "&".join(
        f"{quote(str(k), safe='')}={quote(v, safe='')}" for k, v in params.items() if v != ""
    )


def _fragment(remarks: str) -> str:
    return quote(remarks or "npv-config", safe="")


def _vless_uri(outbound: Dict[str, Any], stream: Dict[str, Any], remarks: str) -> Optional[str]:
    vnext = (outbound.get("settings") or {}).get("vnext") or []
    if not vnext:
        return None
    entry = vnext[0]
    user = (entry.get("users") or [{}])[0]
    params: Dict[str, str] = {"encryption": str(user.get("encryption") or "none")}
    if user.get("flow"):
        params["flow"] = str(user["flow"])
    params.update(_stream_params(stream))
    query = _query_string(params)
    authority = _host_port(str(entry.get("address")), entry.get("port"))
    return f"vless://{user.get('id', '')}@{authority}" + (f"?{query}" if query else "") + f"#{_fragment(remarks)}"


def _vmess_uri(outbound: Dict[str, Any], stream: Dict[str, Any], remarks: str) -> Optional[str]:
    vnext = (outbound.get("settings") or {}).get("vnext") or []
    if not vnext:
        return None
    entry = vnext[0]
    user = (entry.get("users") or [{}])[0]
    params = _stream_params(stream)
    security = str(stream.get("security") or "")
    payload = {
        "v": "2",
        "ps": remarks,
        "add": str(entry.get("address", "")),
        "port": str(entry.get("port", "")),
        "id": str(user.get("id", "")),
        "aid": str(user.get("alterId", 0)),
        "scy": str(user.get("security") or "auto"),
        "net": params.get("type", "tcp"),
        "type": params.get("headerType", ""),
        "host": params.get("host", ""),
        "path": params.get("path", ""),
        "tls": security if security in ("tls", "reality") else "",
        "sni": params.get("sni", ""),
        "fp": params.get("fp", ""),
        "alpn": params.get("alpn", ""),
    }
    return "vmess://" + _b64(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))


def _trojan_uri(outbound: Dict[str, Any], stream: Dict[str, Any], remarks: str) -> Optional[str]:
    servers = (outbound.get("settings") or {}).get("servers") or []
    if not servers:
        return None
    entry = servers[0]
    params: Dict[str, str] = {}
    if entry.get("flow"):
        params["flow"] = str(entry["flow"])
    params.update(_stream_params(stream))
    query = _query_string(params)
    authority = _host_port(str(entry.get("address")), entry.get("port"))
    password = quote(str(entry.get("password", "")), safe="")
    return f"trojan://{password}@{authority}" + (f"?{query}" if query else "") + f"#{_fragment(remarks)}"


def _shadowsocks_uri(outbound: Dict[str, Any], remarks: str) -> Optional[str]:
    servers = (outbound.get("settings") or {}).get("servers") or []
    if not servers:
        return None
    entry = servers[0]
    method = str(entry.get("method", ""))
    password = str(entry.get("password", ""))
    userinfo = base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
    authority = _host_port(str(entry.get("address")), entry.get("port"))
    return f"ss://{userinfo}@{authority}#{_fragment(remarks)}"


def _socks_http_uri(outbound: Dict[str, Any], remarks: str) -> Optional[str]:
    servers = (outbound.get("settings") or {}).get("servers") or []
    if not servers:
        return None
    entry = servers[0]
    scheme = outbound.get("protocol")
    authority = _host_port(str(entry.get("address")), entry.get("port"))
    user = entry.get("users") or [{}]
    userinfo = ""
    if user and user[0].get("user"):
        userinfo = quote(str(user[0]["user"]), safe="")
        if user[0].get("pass"):
            userinfo += f":{quote(str(user[0]['pass']), safe='')}"
        userinfo += "@"
    return f"{scheme}://{userinfo}{authority}#{_fragment(remarks)}"


def _extract_config(server: Any) -> Optional[Dict[str, Any]]:
    """Pull the v2ray config dict out of a server entry."""
    if not isinstance(server, dict):
        return None
    profile = server.get("v2rayProfile")
    if isinstance(profile, dict):
        raw = profile.get("v2rayJson")
        if isinstance(raw, str) and raw.strip():
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                pass
    if "outbounds" in server:
        return server
    if isinstance(server.get("v2rayJson"), str):
        try:
            parsed = json.loads(server["v2rayJson"])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    return None


def _remarks_for(server: Dict[str, Any], config: Optional[Dict[str, Any]]) -> str:
    profile = server.get("v2rayProfile") if isinstance(server, dict) else None
    if isinstance(profile, dict) and profile.get("remarks"):
        return str(profile["remarks"])
    if config and config.get("remarks"):
        return str(config["remarks"])
    if isinstance(server, dict):
        for key in REMARK_FALLBACK_KEYS:
            if server.get(key):
                return str(server[key])
    return ""


def server_to_uri(server: Any) -> Optional[str]:
    """Convert one decrypted server entry to a share URI, or None if unsupported."""
    config = _extract_config(server)
    if config is None:
        return None
    outbound = _find_proxy_outbound(config)
    if outbound is None:
        return None
    protocol = str(outbound.get("protocol") or "").lower()
    stream = outbound.get("streamSettings") or {}
    remarks = _remarks_for(server if isinstance(server, dict) else {}, config)

    if protocol == "vless":
        return _vless_uri(outbound, stream, remarks)
    if protocol == "vmess":
        return _vmess_uri(outbound, stream, remarks)
    if protocol == "trojan":
        return _trojan_uri(outbound, stream, remarks)
    if protocol == "shadowsocks":
        return _shadowsocks_uri(outbound, remarks)
    if protocol in ("socks", "http"):
        return _socks_http_uri(outbound, remarks)
    return None


def servers_to_uris(servers: Any) -> List[str]:
    """Convert the decrypted servers list to a list of URIs (skipping unsupported)."""
    uris: List[str] = []
    if not isinstance(servers, list):
        return uris
    for server in servers:
        uri = server_to_uri(server)
        if uri:
            uris.append(uri)
    return uris
