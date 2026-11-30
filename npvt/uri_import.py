"""Import share URIs (vless/vmess/trojan/ss) into Xray server records.

Subscription links usually carry plain share URIs. The rest of the app
(connect engine, ping, speed) works on server records with an embedded
``v2rayJson``, so this module rebuilds an equivalent Xray outbound for
each URI.
"""

from __future__ import annotations

import base64
import binascii
import json
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlsplit

_NETWORKS = {"tcp", "raw", "ws", "h2", "http", "grpc", "kcp", "quic", "httpupgrade", "xhttp"}


class UriImportError(ValueError):
    """Raised when a share URI cannot be converted into a server record."""


def _b64(text: str) -> bytes:
    cleaned = "".join(text.split())
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        return base64.b64decode(padded, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as e:
        raise UriImportError("bad base64") from e


def _q(params: Dict[str, List[str]], *names: str) -> str:
    for name in names:
        values = params.get(name)
        if values and values[0].strip():
            return values[0].strip()
    return ""


def _port(value: Any, default: int = 443) -> int:
    text = str(value or "").strip()
    if not text:
        return default
    try:
        port = int(text)
    except ValueError as e:
        raise UriImportError("bad port") from e
    if not 0 < port < 65536:
        raise UriImportError("bad port")
    return port


def _alpn(value: str) -> List[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes")


def _extra_json(value: str) -> Optional[Dict[str, Any]]:
    if not value:
        return None
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _stream_settings(
    network: str,
    security: str,
    *,
    sni: str = "",
    fp: str = "",
    alpn: str = "",
    pbk: str = "",
    sid: str = "",
    spx: str = "",
    host: str = "",
    path: str = "",
    service_name: str = "",
    mode: str = "",
    header_type: str = "",
    seed: str = "",
    quic_security: str = "",
    quic_key: str = "",
    allow_insecure: bool = False,
    early_data: str = "",
    early_header: str = "",
    extra: str = "",
) -> Dict[str, Any]:
    net = (network or "tcp").lower()
    if net == "raw":
        net = "tcp"
    if net not in _NETWORKS:
        net = "tcp"
    if net in ("h2", "http"):
        net = "h2"

    stream: Dict[str, Any] = {"network": net}
    sec = (security or "").lower()

    if sec == "tls":
        tls: Dict[str, Any] = {}
        if sni:
            tls["serverName"] = sni
        if fp:
            tls["fingerprint"] = fp
        if alpn:
            tls["alpn"] = _alpn(alpn)
        if allow_insecure:
            tls["allowInsecure"] = True
        stream["security"] = "tls"
        if tls:
            stream["tlsSettings"] = tls
    elif sec == "reality":
        reality: Dict[str, Any] = {}
        if sni:
            reality["serverName"] = sni
        if fp:
            reality["fingerprint"] = fp
        if pbk:
            reality["publicKey"] = pbk
        if sid:
            reality["shortId"] = sid
        if spx:
            reality["spiderX"] = spx
        stream["security"] = "reality"
        if reality:
            stream["realitySettings"] = reality
    elif sec == "none":
        stream["security"] = "none"

    if net == "ws":
        ws: Dict[str, Any] = {}
        if path:
            ws["path"] = path
        if host:
            ws["headers"] = {"Host": host}
        if early_data:
            try:
                ws["maxEarlyData"] = int(early_data)
            except ValueError:
                pass
        if early_header:
            ws["earlyDataHeaderName"] = early_header
        stream["wsSettings"] = ws
    elif net == "grpc":
        grpc: Dict[str, Any] = {}
        if service_name:
            grpc["serviceName"] = service_name
        mode_l = (mode or "").lower()
        if mode_l in ("multi", "gun"):
            grpc["multiMode"] = mode_l == "multi"
        stream["grpcSettings"] = grpc
    elif net == "h2":
        h2: Dict[str, Any] = {}
        if host:
            h2["host"] = [part.strip() for part in host.split(",") if part.strip()]
        if path:
            h2["path"] = path
        stream["httpSettings"] = h2
    elif net == "httpupgrade":
        upgrade: Dict[str, Any] = {}
        if path:
            upgrade["path"] = path
        if host:
            upgrade["host"] = host
        stream["httpupgradeSettings"] = upgrade
    elif net == "xhttp":
        xhttp: Dict[str, Any] = {}
        if path:
            xhttp["path"] = path
        if host:
            xhttp["host"] = host
        if mode:
            xhttp["mode"] = mode
        parsed_extra = _extra_json(extra)
        if parsed_extra:
            xhttp["extra"] = parsed_extra
        stream["xhttpSettings"] = xhttp
    elif net == "kcp":
        kcp: Dict[str, Any] = {}
        if header_type and header_type != "none":
            kcp["header"] = {"type": header_type}
        if seed:
            kcp["seed"] = seed
        stream["kcpSettings"] = kcp
    elif net == "quic":
        quic: Dict[str, Any] = {}
        if quic_security:
            quic["security"] = quic_security
        if quic_key:
            quic["key"] = quic_key
        if header_type and header_type != "none":
            quic["header"] = {"type": header_type}
        stream["quicSettings"] = quic
    elif header_type and header_type != "none":
        tcp: Dict[str, Any] = {"header": {"type": header_type}}
        if header_type == "http":
            request: Dict[str, Any] = {"path": [path or "/"]}
            if host:
                request["headers"] = {"Host": [part.strip() for part in host.split(",") if part.strip()]}
            tcp["header"]["request"] = request
        stream["tcpSettings"] = tcp

    return stream


def _server(remark: str, host: str, port: int, config: Dict[str, Any]) -> Dict[str, Any]:
    name = (remark or "").strip() or f"{host}:{port}"
    config = {"remarks": name, **config}
    return {
        "name": name,
        "address": host,
        "port": port,
        "v2rayProfile": {
            "remarks": name,
            "v2rayJson": json.dumps(config, ensure_ascii=False),
        },
    }


def _outbounds(outbound: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        outbound,
        {"tag": "direct", "protocol": "freedom"},
        {"tag": "block", "protocol": "blackhole"},
    ]


def _host_port(uri: str) -> Tuple[str, int, str]:
    try:
        parts = urlsplit(uri)
        host = parts.hostname or ""
        port = _port(parts.port, 443)
    except ValueError as e:
        raise UriImportError("bad address") from e
    if not host:
        raise UriImportError("missing address")
    return host, port, unquote(parts.fragment or "")


def _convert_vless(uri: str) -> Dict[str, Any]:
    parts = urlsplit(uri)
    uid = unquote(parts.username or "")
    if not uid:
        raise UriImportError("missing id")
    host, port, remark = _host_port(uri)
    q = parse_qs(parts.query)
    security = _q(q, "security").lower()
    user: Dict[str, Any] = {"id": uid, "encryption": _q(q, "encryption") or "none"}
    flow = _q(q, "flow")
    if flow:
        user["flow"] = flow
    stream = _stream_settings(
        _q(q, "type") or "tcp",
        security,
        sni=_q(q, "sni", "serverName"),
        fp=_q(q, "fp", "fingerprint"),
        alpn=_q(q, "alpn"),
        pbk=_q(q, "pbk", "publicKey"),
        sid=_q(q, "sid", "shortId"),
        spx=_q(q, "spx", "spiderX"),
        host=_q(q, "host"),
        path=_q(q, "path"),
        service_name=_q(q, "serviceName"),
        mode=_q(q, "mode"),
        header_type=_q(q, "headerType"),
        seed=_q(q, "seed"),
        quic_security=_q(q, "quicSecurity"),
        quic_key=_q(q, "key"),
        allow_insecure=_q(q, "allowInsecure").lower() in ("1", "true", "yes"),
        early_data=_q(q, "ed"),
        early_header=_q(q, "eh"),
        extra=_q(q, "extra"),
    )
    outbound = {
        "tag": "proxy",
        "protocol": "vless",
        "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
        "streamSettings": stream,
    }
    return _server(remark, host, port, {"outbounds": _outbounds(outbound)})


def _convert_trojan(uri: str) -> Dict[str, Any]:
    parts = urlsplit(uri)
    raw_user = parts.netloc.rpartition("@")[0]
    password = unquote(raw_user)
    if not password:
        raise UriImportError("missing password")
    host, port, remark = _host_port(uri)
    q = parse_qs(parts.query)
    security = (_q(q, "security") or "tls").lower()
    stream = _stream_settings(
        _q(q, "type") or "tcp",
        security,
        sni=_q(q, "sni", "peer", "serverName"),
        fp=_q(q, "fp", "fingerprint"),
        alpn=_q(q, "alpn"),
        host=_q(q, "host"),
        path=_q(q, "path"),
        service_name=_q(q, "serviceName"),
        mode=_q(q, "mode"),
        header_type=_q(q, "headerType"),
        seed=_q(q, "seed"),
        allow_insecure=_q(q, "allowInsecure").lower() in ("1", "true", "yes"),
    )
    outbound = {
        "tag": "proxy",
        "protocol": "trojan",
        "settings": {"servers": [{"address": host, "port": port, "password": password}]},
        "streamSettings": stream,
    }
    return _server(remark, host, port, {"outbounds": _outbounds(outbound)})


def _convert_vmess(uri: str) -> Dict[str, Any]:
    body = uri[len("vmess://"):].split("#", 1)[0].strip()
    try:
        obj = json.loads(_b64(body).decode("utf-8"))
    except (UriImportError, UnicodeDecodeError, json.JSONDecodeError):
        return _convert_vmess_url(uri)
    if not isinstance(obj, dict):
        raise UriImportError("bad vmess payload")
    host = str(obj.get("add") or "").strip()
    if not host:
        raise UriImportError("missing address")
    port = _port(obj.get("port"), 443)
    uid = str(obj.get("id") or "").strip()
    if not uid:
        raise UriImportError("missing id")
    try:
        alter_id = int(str(obj.get("aid") or 0).strip() or 0)
    except ValueError:
        alter_id = 0
    scy = str(obj.get("scy") or "auto").strip() or "auto"
    remark = str(obj.get("ps") or "").strip()
    stream = _stream_settings(
        str(obj.get("net") or "tcp"),
        str(obj.get("tls") or "").lower(),
        sni=str(obj.get("sni") or ""),
        fp=str(obj.get("fp") or ""),
        alpn=str(obj.get("alpn") or ""),
        host=str(obj.get("host") or ""),
        path=str(obj.get("path") or ""),
        header_type=str(obj.get("type") or ""),
        allow_insecure=_truthy(obj.get("allowInsecure")),
    )
    outbound = {
        "tag": "proxy",
        "protocol": "vmess",
        "settings": {
            "vnext": [
                {
                    "address": host,
                    "port": port,
                    "users": [{"id": uid, "alterId": alter_id, "security": scy}],
                }
            ]
        },
        "streamSettings": stream,
    }
    return _server(remark, host, port, {"outbounds": _outbounds(outbound)})


def _convert_vmess_url(uri: str) -> Dict[str, Any]:
    parts = urlsplit(uri)
    uid = unquote(parts.username or "")
    if not uid:
        raise UriImportError("bad vmess payload")
    host, port, remark = _host_port(uri)
    q = parse_qs(parts.query)
    stream = _stream_settings(
        _q(q, "type") or "tcp",
        _q(q, "security").lower(),
        sni=_q(q, "sni"),
        fp=_q(q, "fp"),
        alpn=_q(q, "alpn"),
        host=_q(q, "host"),
        path=_q(q, "path"),
        service_name=_q(q, "serviceName"),
        mode=_q(q, "mode"),
        header_type=_q(q, "headerType"),
        allow_insecure=_q(q, "allowInsecure").lower() in ("1", "true", "yes"),
    )
    outbound = {
        "tag": "proxy",
        "protocol": "vmess",
        "settings": {
            "vnext": [
                {
                    "address": host,
                    "port": port,
                    "users": [{"id": uid, "alterId": 0, "security": _q(q, "encryption") or "auto"}],
                }
            ]
        },
        "streamSettings": stream,
    }
    return _server(remark, host, port, {"outbounds": _outbounds(outbound)})


def _convert_ss(uri: str) -> Dict[str, Any]:
    body = uri[len("ss://"):]
    body, _, fragment = body.partition("#")
    remark = unquote(fragment)
    body, _, query = body.partition("?")
    q = parse_qs(query)
    if _q(q, "plugin"):
        raise UriImportError("shadowsocks plugin is not supported")

    method = password = host = ""
    port = 0
    if "@" in body:
        userinfo, _, hostport = body.rpartition("@")
        userinfo = unquote(userinfo)
        if ":" in userinfo:
            method, _, password = userinfo.partition(":")
        else:
            try:
                method, _, password = _b64(userinfo).decode("utf-8").partition(":")
            except UnicodeDecodeError as e:
                raise UriImportError("bad ss userinfo") from e
        try:
            hp = urlsplit("//" + hostport)
            host = hp.hostname or ""
            port = _port(hp.port, 0)
        except ValueError as e:
            raise UriImportError("bad address") from e
    else:
        try:
            decoded = _b64(body).decode("utf-8")
        except UnicodeDecodeError as e:
            raise UriImportError("bad ss payload") from e
        userinfo, _, hostport = decoded.rpartition("@")
        method, _, password = userinfo.partition(":")
        try:
            hp = urlsplit("//" + hostport)
            host = hp.hostname or ""
            port = _port(hp.port, 0)
        except ValueError as e:
            raise UriImportError("bad address") from e

    if not host or not port:
        raise UriImportError("missing address")
    if not method or not password:
        raise UriImportError("missing ss credentials")

    outbound = {
        "tag": "proxy",
        "protocol": "shadowsocks",
        "settings": {
            "servers": [
                {"address": host, "port": port, "method": method, "password": password}
            ]
        },
    }
    return _server(remark, host, port, {"outbounds": _outbounds(outbound)})


def convert_uri(uri: str) -> Dict[str, Any]:
    """Convert one share URI into a connectable server record."""
    text = (uri or "").strip()
    scheme = text.split("://", 1)[0].lower() if "://" in text else ""
    if scheme == "vless":
        return _convert_vless(text)
    if scheme == "vmess":
        return _convert_vmess(text)
    if scheme == "trojan":
        return _convert_trojan(text)
    if scheme == "ss":
        return _convert_ss(text)
    raise UriImportError(f"unsupported scheme: {scheme or '?'}")


def uris_to_servers(uris: List[str]) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Convert share URIs, returning (servers, per-URI errors)."""
    servers: List[Dict[str, Any]] = []
    errors: List[str] = []
    for uri in uris:
        try:
            server = convert_uri(uri)
            server["_source_uri"] = uri
            servers.append(server)
        except (UriImportError, ValueError) as e:
            errors.append(f"{str(uri)[:48]}: {e}")
    return servers, errors
