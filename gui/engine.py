"""Connection engine: Xray core management + Windows system proxy.

XrayRunner downloads/locates xray.exe, builds a runtime v2ray config
(with local socks/http inbounds injected) from a decrypted npvt server
entry, and manages the xray process. WindowsProxy toggles the WinINET
system proxy and restores the previous state on disconnect.
"""

from __future__ import annotations

import ctypes
import json
import socket
import subprocess
import sys
import time
import urllib.request
import zipfile
from collections import deque
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Optional, Tuple

from npvt.settings import user_data_dir  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CORE_DIR = PROJECT_ROOT / "core"
USER_CORE_DIR = user_data_dir() / "core"
XRAY_EXE = CORE_DIR / "xray.exe"
RUNTIME_CONFIG = user_data_dir() / "runtime.json"

SOCKS_PORT = 10808
HTTP_PORT = 10809
SOCKS_ADDR = f"127.0.0.1:{SOCKS_PORT}"
HTTP_ADDR = f"127.0.0.1:{HTTP_PORT}"

# local xray stats API (live up/down traffic for the connected outbound)
STATS_TAG = "api"
STATS_SERVICES = ["StatsService"]
_POLICY_FLAGS = (
    "statsInboundUplink",
    "statsInboundDownlink",
    "statsOutboundUplink",
    "statsOutboundDownlink",
)

_GITHUB_API_TAG = "https://api.github.com/repos/XTLS/Xray-core/releases/tags/{tag}"
_CORE_ASSET = "Xray-windows-64.zip"

# per-config download-speed test endpoints (reached THROUGH the tunnel)
_SPEED_URL = "https://speed.cloudflare.com/__down?bytes={n}"
_SPEED_URL_FALLBACK = "http://cachefly.cachefly.net/2mb.test"

# latency probes reached THROUGH the tunnel (the real ping users expect)
_HEALTH_URLS = (
    "http://www.gstatic.com/generate_204",
    "http://cp.cloudflare.com/generate_204",
)

# npvt configs rely on `allowInsecure`, which Xray removed on 2026-01-31
# (commit 2c92339f, shipped in v26.1.31). Pin the newest release that
# still accepts it, matching what NPV Tunnel itself bundles.
_PINNED_TAG = "v26.1.23"
_PINNED_URL = f"https://github.com/XTLS/Xray-core/releases/download/{_PINNED_TAG}/{_CORE_ASSET}"


class ConnectCancelled(Exception):
    """Raised when the user cancels an in-progress connection attempt."""


def tcp_ping(host: str, port, samples: int = 3, timeout: float = 3.0) -> Optional[float]:
    """Best-of-N TCP connect time to host:port in milliseconds.

    None means unreachable (DNS failure, refused, timeout). This measures
    plain reachability/latency of the server — not the tunneled latency.
    """
    best: Optional[float] = None
    for _ in range(samples):
        start = time.monotonic()
        try:
            sock = socket.create_connection((host, int(port)), timeout=timeout)
            sock.close()
        except OSError:
            return None
        ms = (time.monotonic() - start) * 1000
        best = ms if best is None else min(best, ms)
    return best


# ---------------------------------------------------------------------------
# Windows system proxy
# ---------------------------------------------------------------------------

class WindowsProxy:
    """Enable/disable the WinINET system proxy (HKCU, no admin needed)."""

    _KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    _INTERNET_OPTION_SETTINGS_CHANGED = 39
    _INTERNET_OPTION_REFRESH = 37

    def __init__(self) -> None:
        self._snapshot: Optional[tuple] = None

    # -- registry helpers ---------------------------------------------------
    @classmethod
    def _read(cls) -> tuple:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, cls._KEY) as key:
            try:
                enable, _ = winreg.QueryValueEx(key, "ProxyEnable")
            except OSError:
                enable = 0
            try:
                server, _ = winreg.QueryValueEx(key, "ProxyServer")
            except OSError:
                server = ""
        return int(enable), str(server)

    @classmethod
    def _write(cls, enable: int, server: str) -> None:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, cls._KEY, 0, winreg.KEY_SET_VALUE
        ) as key:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, enable)
            if server:
                winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, server)
            else:
                try:
                    winreg.DeleteValue(key, "ProxyServer")
                except OSError:
                    pass
        cls._refresh()

    @classmethod
    def _refresh(cls) -> None:
        """Tell WinINET the settings changed so they apply immediately.

        Best-effort: on some Windows builds wininet.dll only exports the
        W/A-suffixed names, and a failure here must never break the toggle.
        """
        try:
            wininet = ctypes.windll.wininet
            setter = getattr(wininet, "InternetSetOptionW", None) or getattr(
                wininet, "InternetSetOptionA", None
            )
            if setter is None:
                return
            setter(None, cls._INTERNET_OPTION_SETTINGS_CHANGED, None, 0)
            setter(None, cls._INTERNET_OPTION_REFRESH, None, 0)
        except Exception:
            pass

    # -- public API ----------------------------------------------------------
    @classmethod
    def current(cls) -> tuple:
        return cls._read()

    @classmethod
    def is_ours(cls) -> bool:
        """True if the system proxy currently points at our local ports."""
        _, server = cls._read()
        return HTTP_ADDR in server

    @classmethod
    def clean_stale(cls) -> bool:
        """Disable a proxy left enabled by a crashed previous run of ours."""
        if cls.is_ours():
            cls._write(0, "")
            return True
        return False

    def enable(self, proxy_server: str = HTTP_ADDR) -> None:
        if self._snapshot is None:
            self._snapshot = self._read()
        self._write(1, proxy_server)

    def disable(self, restore: bool = True) -> None:
        if restore and self._snapshot is not None:
            enable, server = self._snapshot
            self._snapshot = None
            self._write(enable, server)
            return
        # no snapshot: touch only what is ours, never wipe user settings
        enable, server = self._read()
        if self.is_ours():
            self._write(0, "")
        elif enable:
            self._write(enable, server)  # re-write unchanged → just refresh
        else:
            self._refresh()


# ---------------------------------------------------------------------------
# Xray core
# ---------------------------------------------------------------------------

class XrayRunner:
    """Download, configure and run xray.exe for one npvt server entry."""

    def __init__(self) -> None:
        self._proc: Optional[subprocess.Popen] = None
        self._log: Deque[str] = deque(maxlen=30)
        self._reader: Optional[Any] = None
        self._stats_port: Optional[int] = None

    # -- core binary ----------------------------------------------------------
    @staticmethod
    def core_path() -> Path:
        """Bundled core first, then a user-writable download location."""
        return XRAY_EXE if XRAY_EXE.is_file() else USER_CORE_DIR / "xray.exe"

    @staticmethod
    def core_ready() -> bool:
        return XrayRunner.core_path().is_file()

    def download_core(self, progress: Optional[Callable[[float, str], None]] = None) -> None:
        """Fetch the official Xray-windows-64 release zip and extract it."""
        if self.core_ready():
            return
        CORE_DIR.mkdir(parents=True, exist_ok=True)
        USER_CORE_DIR.mkdir(parents=True, exist_ok=True)
        zip_path = USER_CORE_DIR / _CORE_ASSET

        def report(frac: float, msg: str) -> None:
            if progress:
                progress(frac, msg)

        try:
            url = self._resolve_download_url()
        except Exception:
            url = _PINNED_URL

        report(0.0, f"دانلود هسته از {url}")
        last_err: Optional[Exception] = None
        for attempt, source in enumerate((url, _PINNED_URL)):
            try:
                req = urllib.request.Request(source, headers={"User-Agent": "npv2vless/1.0"})
                with urllib.request.urlopen(req, timeout=30) as resp:
                    total = int(resp.headers.get("Content-Length") or 0)
                    done = 0
                    with open(zip_path, "wb") as f:
                        while True:
                            chunk = resp.read(65536)
                            if not chunk:
                                break
                            f.write(chunk)
                            done += len(chunk)
                            if total:
                                report(done / total, f"دانلود {done // 1024} KB از {total // 1024} KB")
                report(0.85, "استخراج xray.exe ...")
                with zipfile.ZipFile(zip_path) as zf:
                    for name in ("xray.exe", "geoip.dat", "geosite.dat"):
                        try:
                            zf.extract(name, USER_CORE_DIR)
                        except KeyError:
                            pass
                zip_path.unlink(missing_ok=True)
                if not self.core_ready():
                    raise ValueError("فایل zip هسته معتبر نبود (xray.exe پیدا نشد)")
                self.verify_core()
                report(1.0, "هسته آماده شد")
                return
            except ConnectCancelled:
                zip_path.unlink(missing_ok=True)
                raise
            except Exception as e:  # noqa: BLE001 — report to UI, try next source
                last_err = e
                report(0.0, f"تلاش {attempt + 1} ناموفق بود: {e}")
        raise ValueError(
            "دانلود xray.exe ممکن نشد. اتصال اینترنت (یا دسترسی به GitHub) را بررسی کنید، "
            f"یا فایل xray.exe نسخه {_PINNED_TAG} را دستی در پوشه core بگذارید.\nآخرین خطا: {last_err}"
        )

    @staticmethod
    def _resolve_download_url() -> str:
        req = urllib.request.Request(
            _GITHUB_API_TAG.format(tag=_PINNED_TAG),
            headers={"User-Agent": "npv2vless/1.0"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.load(resp)
        for asset in data.get("assets", []):
            if asset.get("name") == _CORE_ASSET:
                return asset["browser_download_url"]
        return _PINNED_URL

    def verify_core(self) -> None:
        """Fail early if the core binary rejects the allowInsecure field.

        The probe config loads a vless+tls outbound with allowInsecure;
        a compatible core keeps running until the timeout, an
        incompatible one exits immediately with a config error.
        """
        probe = user_data_dir() / "probe.json"
        probe.parent.mkdir(parents=True, exist_ok=True)
        probe.write_text(
            json.dumps(
                {
                    "inbounds": [
                        {
                            "tag": "socks",
                            "listen": "127.0.0.1",
                            "port": 19999,
                            "protocol": "socks",
                            "settings": {"auth": "noauth"},
                        }
                    ],
                    "outbounds": [
                        {
                            "tag": "proxy",
                            "protocol": "vless",
                            "settings": {
                                "vnext": [
                                    {
                                        "address": "127.0.0.1",
                                        "port": 1,
                                        "users": [
                                            {
                                                "id": "7dee06cc-4bc8-43ca-a6c2-59f81107f2e3",
                                                "encryption": "none",
                                            }
                                        ],
                                    }
                                ]
                            },
                            "streamSettings": {
                                "network": "tcp",
                                "security": "tls",
                                "tlsSettings": {
                                    "allowInsecure": True,
                                    "serverName": "probe.local",
                                },
                            },
                        }
                    ],
                }
            )
        )
        flags = 0x08000000 if sys.platform == "win32" else 0
        output = ""
        try:
            proc = subprocess.run(
                [str(self.core_path()), "run", "-c", str(probe)],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=4,
                creationflags=flags,
            )
            output = (proc.stdout or "") + (proc.stderr or "")
        except subprocess.TimeoutExpired as e:
            stdout = e.stdout or ""
            stderr = e.stderr or ""
            if isinstance(stdout, bytes):
                stdout = stdout.decode("utf-8", "replace")
            if isinstance(stderr, bytes):
                stderr = stderr.decode("utf-8", "replace")
            output = stdout + stderr
        finally:
            probe.unlink(missing_ok=True)
        if "failed to start" in output.lower():
            raise ValueError(
                f"هسته xray نصب‌شده با کانفیگ‌های npvt ناسازگار است (allowInsecure حذف شده). "
                f"نسخه {_PINNED_TAG} را در پوشه core بگذارید."
            )

    # -- runtime config ---------------------------------------------------------
    @staticmethod
    def _free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            return int(probe.getsockname()[1])

    @staticmethod
    def build_runtime_config(
        server: Dict[str, Any],
        out_path: Path,
        stats_port: Optional[int] = None,
    ) -> Path:
        """Write a runnable xray config: the server's v2rayJson + local inbounds."""
        profile = server.get("v2rayProfile") if isinstance(server, dict) else None
        raw = (profile or {}).get("v2rayJson")
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError("این کانفیگ «v2rayJson» ندارد و قابل اتصال مستقیم نیست")
        config = json.loads(raw)

        config["inbounds"] = [
            {
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": SOCKS_PORT,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
            },
            {
                "tag": "http",
                "listen": "127.0.0.1",
                "port": HTTP_PORT,
                "protocol": "http",
                "settings": {},
            },
        ]
        config.setdefault("log", {"loglevel": "warning"})

        if stats_port:
            XrayRunner._inject_stats(config, stats_port)

        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
        return out_path

    @staticmethod
    def _inject_stats(config: Dict[str, Any], stats_port: int) -> None:
        """Add the local stats API so live traffic can be queried."""
        config.setdefault("stats", {})
        api = config.setdefault("api", {})
        api["tag"] = STATS_TAG
        services = api.setdefault("services", [])
        for service in STATS_SERVICES:
            if service not in services:
                services.append(service)

        policy = config.setdefault("policy", {})
        system = policy.setdefault("system", {})
        for flag in _POLICY_FLAGS:
            system.setdefault(flag, True)

        routing = config.setdefault("routing", {})
        rules = routing.setdefault("rules", [])
        api_rule = {"type": "field", "inboundTag": [STATS_TAG], "outboundTag": STATS_TAG}
        rules.insert(0, api_rule)

        config["inbounds"].append(
            {
                "tag": STATS_TAG,
                "listen": "127.0.0.1",
                "port": stats_port,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"},
            }
        )

    # -- process management -------------------------------------------------------
    def start(self, server: Dict[str, Any]) -> None:
        if self.is_alive():
            raise ValueError("اتصال قبلاً برقرار است")
        if not self.core_ready():
            raise ValueError("xray.exe پیدا نشد")
        self._wait_ports_free()
        self._stats_port = self._free_port()
        cfg = self.build_runtime_config(server, RUNTIME_CONFIG, stats_port=self._stats_port)
        self._log.clear()
        flags = 0x08000000 if sys.platform == "win32" else 0  # CREATE_NO_WINDOW
        exe = self.core_path()
        self._proc = subprocess.Popen(
            [str(exe), "run", "-c", str(cfg)],
            cwd=str(exe.parent),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            creationflags=flags,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self._reader = threading_read_lines(self._proc.stdout, self._log)

    def stop(self) -> None:
        proc, self._proc = self._proc, None
        self._stats_port = None
        if proc is None:
            return
        try:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
        except Exception:
            pass

    @staticmethod
    def _pids_listening_on(port: int) -> set:
        try:
            out = subprocess.run(
                ["netstat", "-ano", "-p", "TCP"],
                capture_output=True,
                text=True,
                timeout=10,
                creationflags=0x08000000 if sys.platform == "win32" else 0,
            ).stdout
        except Exception:
            return set()
        pids = set()
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[1].endswith(f":{port}") and parts[3] == "LISTENING":
                pids.add(parts[4])
        return pids

    @staticmethod
    def _kill_orphan_xray() -> bool:
        """Kill leftover xray.exe instances holding our local ports.

        These are from a previous crashed/closed run; without this the new
        xray dies on bind while the stale one keeps serving the OLD config.
        """
        pids = XrayRunner._pids_listening_on(SOCKS_PORT) | XrayRunner._pids_listening_on(HTTP_PORT)
        killed = False
        for pid in pids:
            try:
                info = subprocess.run(
                    ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    creationflags=0x08000000 if sys.platform == "win32" else 0,
                ).stdout
                if "xray.exe" in info.lower():
                    subprocess.run(
                        ["taskkill", "/F", "/PID", pid],
                        capture_output=True,
                        timeout=10,
                        creationflags=0x08000000 if sys.platform == "win32" else 0,
                    )
                    killed = True
            except Exception:
                pass
        return killed

    @staticmethod
    def _wait_ports_free(timeout: float = 5.0) -> None:
        """Block until our local listen ports are actually free.

        After a disconnect the old xray may linger for a moment; starting a
        new instance before the ports are released makes it exit instantly
        with a bind error while the OLD tunnel keeps answering — which looks
        like the new config silently failing.
        """
        deadline = time.monotonic() + timeout
        tried_kill = False
        while True:
            busy: list = []
            for port in (SOCKS_PORT, HTTP_PORT):
                probe = socket.socket()
                try:
                    probe.bind(("127.0.0.1", port))
                except OSError:
                    busy.append(port)
                finally:
                    probe.close()
            if not busy:
                return
            if not tried_kill:
                tried_kill = True
                if XrayRunner._kill_orphan_xray():
                    time.sleep(0.5)
                    continue
            if time.monotonic() >= deadline:
                raise ValueError(
                    f"پورت‌های {', '.join(map(str, busy))} اشغال هستند — "
                    "یک برنامه دیگر (غیر از xray) روی آن‌ها شنود می‌کند. "
                    "آن برنامه را ببندید یا پورت‌ها را در تنظیمات عوض کنید."
                )
            time.sleep(0.2)

    def is_alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def last_log(self, n: int = 5) -> str:
        return "\n".join(list(self._log)[-n:])

    # -- live traffic -----------------------------------------------------------
    def traffic_stats(self) -> Optional[Tuple[int, int]]:
        """Cumulative (uplink, downlink) bytes of the tunnel, via the stats API."""
        if not self._stats_port or not self.is_alive():
            return None
        flags = 0x08000000 if sys.platform == "win32" else 0
        try:
            proc = subprocess.run(
                [
                    str(self.core_path()),
                    "api",
                    "statsquery",
                    f"--server=127.0.0.1:{self._stats_port}",
                    "-pattern",
                    "outbound>>>",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                creationflags=flags,
            )
        except Exception:
            return None
        if proc.returncode != 0:
            return None
        try:
            data = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            return None
        by_tag: Dict[str, list] = {}
        for item in data.get("stat") or []:
            parts = str(item.get("name") or "").split(">>>")
            if len(parts) != 4 or parts[0] != "outbound":
                continue
            try:
                value = int(item.get("value") or 0)
            except (TypeError, ValueError):
                continue
            totals = by_tag.setdefault(parts[1], [0, 0])
            if parts[3] == "uplink":
                totals[0] = value
            elif parts[3] == "downlink":
                totals[1] = value
        if "proxy" in by_tag:
            return int(by_tag["proxy"][0]), int(by_tag["proxy"][1])
        uplink = downlink = 0
        for tag, (up, down) in by_tag.items():
            if tag in ("direct", "block", STATS_TAG):
                continue
            uplink += up
            downlink += down
        return uplink, downlink

    # -- health check ----------------------------------------------------------
    @staticmethod
    def _proxied_opener():
        proxy_handler = urllib.request.ProxyHandler(
            {"http": f"http://127.0.0.1:{HTTP_PORT}", "https": f"http://127.0.0.1:{HTTP_PORT}"}
        )
        return urllib.request.build_opener(proxy_handler)

    @classmethod
    def health_check(cls, timeout: float = 8.0) -> Optional[int]:
        """Request generate_204 through the local HTTP proxy.

        Returns round-trip milliseconds, or None if the tunnel is not usable.
        This is the *real* delay: the request must traverse the configured
        outbound, so it reflects the proxy's end-to-end latency rather than
        TCP reachability of the server address.
        """
        opener = cls._proxied_opener()
        deadline = time.monotonic() + timeout
        for url in _HEALTH_URLS:
            remaining = deadline - time.monotonic()
            if remaining <= 0.3:
                break
            start = time.monotonic()
            try:
                with opener.open(url, timeout=remaining) as resp:
                    if resp.status == 204:
                        return max(1, int((time.monotonic() - start) * 1000))
            except Exception:
                continue
        return None

    @staticmethod
    def download_speed(
        duration: float = 4.0,
        cancel: Optional[Any] = None,
        progress: Optional[Callable[[float, str], None]] = None,
    ) -> Optional[float]:
        """Download a test file THROUGH the local tunnel and measure Mbps.

        Streams for at most `duration` seconds from Cloudflare's speed
        endpoint (fallback: cachefly), counting bytes received. Returns None
        when the tunnel is unusable. `cancel` is a threading.Event checked
        between chunks.
        """
        opener = XrayRunner._proxied_opener()
        chunk_size = 65536
        total = 0
        start = time.monotonic()
        deadline = start + duration
        url = _SPEED_URL.format(n=50_000_000)  # ask for 50MB, we stop early
        for attempt in range(2):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "npv2vless/1.0"})
                resp = opener.open(req, timeout=10)
                try:
                    while True:
                        if cancel is not None and cancel.is_set():
                            raise ConnectCancelled()
                        chunk = resp.read(chunk_size)
                        if not chunk:
                            break
                        total += len(chunk)
                        if progress and int(time.monotonic() - start) != int(
                            time.monotonic() - start - 0.001
                        ):
                            pass
                        now = time.monotonic()
                        if now >= deadline:
                            break
                finally:
                    resp.close()
                break
            except ConnectCancelled:
                raise
            except Exception:
                if attempt == 0:
                    url = _SPEED_URL_FALLBACK  # http fallback, next attempt
                    continue
                return None
        elapsed = time.monotonic() - start
        if elapsed <= 0 or total == 0:
            return None
        return total * 8 / elapsed / 1_000_000  # Mbps


def threading_read_lines(stream, log: Deque[str]):
    """Background reader: keep the last xray output lines for error display."""
    import threading

    def run() -> None:
        try:
            for line in stream:
                log.append(line.rstrip())
        except Exception:
            pass

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


# ---------------------------------------------------------------------------
# Server description (for the UI list)
# ---------------------------------------------------------------------------

def describe_server(server: Dict[str, Any]) -> Dict[str, Any]:
    """Flat summary of one npvt server entry for list rendering."""
    from npvt.converter import _extract_config, _find_proxy_outbound, _remarks_for

    config = _extract_config(server)
    name = ""
    if isinstance(server, dict):
        profile = server.get("v2rayProfile")
        if isinstance(profile, dict) and profile.get("remarks"):
            name = str(profile["remarks"])
        elif server.get("name"):
            name = str(server["name"])
    info: Dict[str, Any] = {"name": name, "protocol": "?", "address": "", "port": "",
                            "network": "-", "security": "-", "connectable": False}
    if config is None:
        return info
    outbound = _find_proxy_outbound(config)
    if outbound is None:
        return info
    info["protocol"] = str(outbound.get("protocol") or "?").lower()
    stream = outbound.get("streamSettings") or {}
    info["network"] = str(stream.get("network") or "tcp")
    info["security"] = str(stream.get("security") or "none").lower()
    settings = outbound.get("settings") or {}
    entry = (settings.get("vnext") or settings.get("servers") or [{}])[0]
    info["address"] = str(entry.get("address") or "")
    info["port"] = str(entry.get("port") or "")
    info["connectable"] = True
    return info
