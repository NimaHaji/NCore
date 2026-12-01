"""Local JSON API for the React/Electron frontend.

Mirrors the state and engine logic that used to live in gui/main.py, but is
Flet-free so the desktop UI can talk to it over http://127.0.0.1.
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gui.engine import (  # noqa: E402
    HTTP_PORT,
    SOCKS_PORT,
    ConnectCancelled,
    WindowsProxy,
    XrayRunner,
    describe_server,
)
from npvt import (  # noqa: E402
    NpvsError,
    SettingsStore,
    SubscriptionStore,
    decode_payload,
    servers_to_uris,
    uris_to_servers,
)

STEPS = (
    "بررسی / دانلود هسته xray",
    "آمادهسازی کانفیگ",
    "اجرای هسته",
    "تست تونل",
    "تنظیم پروکسی سیستم",
)


def fmt_rate(num: float) -> str:
    if num >= 1024 * 1024:
        return f"{num / 1024 / 1024:.1f} MB/s"
    if num >= 1024:
        return f"{num / 1024:.0f} KB/s"
    return f"{num:.0f} B/s"


class AppState:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.runner = XrayRunner()
        self.winproxy = WindowsProxy()
        self.store = SubscriptionStore()
        self.settings_store = SettingsStore()
        self.settings = self.settings_store.settings

        self.servers: list = []
        self.selected: Optional[int] = None
        self.loaded_name = ""
        self.group_title: Optional[str] = None
        self.group_sub_id: Optional[str] = None
        self.uris: list = []
        self.ping_ms: Dict[int, Optional[float]] = {}
        self.sub_ping_data: Dict[str, Dict[int, Optional[float]]] = {}
        self.speed_mbps: Dict[int, Optional[float]] = {}
        self.connected = False
        self.connecting = False
        self.ping_running = False
        self.speed_running = False
        self.cancel_connect: Optional[threading.Event] = None
        self.cancel_ping: Optional[threading.Event] = None
        self.cancel_speed: Optional[threading.Event] = None
        self.status_kind = "idle"
        self.status_text = "برای شروع یک فایل انتخاب کنید"
        self.steps: list = []  # 0=pending 1=active 2=done 3=failed
        self.down_rate = "0 KB/s"
        self.up_rate = "0 KB/s"
        self._last_stats: Optional[Tuple[int, int]] = None
        self._traffic_stop: Optional[threading.Event] = None

    # -------------------------------------------------------------- helpers
    def status(self, kind: str, text: str) -> None:
        with self.lock:
            self.status_kind = kind
            self.status_text = text

    def server_rows(self) -> list:
        rows = []
        for index, server in enumerate(self.servers):
            info = describe_server(server)
            rows.append(
                {
                    "index": index,
                    "name": info.get("name") or "بدون نام",
                    "protocol": info.get("protocol") or "?",
                    "address": info.get("address") or "",
                    "port": info.get("port") or "",
                    "network": info.get("network") or "-",
                    "security": info.get("security") or "-",
                    "connectable": bool(info.get("connectable")),
                    "ping": self.ping_ms.get(index),
                    "speed": self.speed_mbps.get(index),
                }
            )
        return rows

    def snapshot(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "connected": self.connected,
                "connecting": self.connecting,
                "pingRunning": self.ping_running,
                "speedRunning": self.speed_running,
                "selected": self.selected,
                "loadedName": self.loaded_name,
                "groupTitle": self.group_title,
                "groupSubId": self.group_sub_id,
                "servers": self.server_rows(),
                "uris": list(self.uris),
                "ping": dict(self.ping_ms),
                "subPing": {key: dict(value) for key, value in self.sub_ping_data.items()},
                "speed": dict(self.speed_mbps),
                "statusKind": self.status_kind,
                "statusText": self.status_text,
                "steps": list(self.steps),
                "downRate": self.down_rate,
                "upRate": self.up_rate,
                "sortKey": self.settings.sort_key,
                "subs": [
                    {
                        "id": sub.id,
                        "name": sub.name or "ساب",
                        "kind": sub.kind,
                        "format": sub.format or "",
                        "total": sub.total,
                        "error": sub.error or "",
                    }
                    for sub in self.store.subs
                ],
                "socks": f"127.0.0.1:{SOCKS_PORT}",
                "http": f"127.0.0.1:{HTTP_PORT}",
            }

    # ---------------------------------------------------------------- loading
    def load_file(self, path_str: str, passphrase: str = "") -> None:
        path = Path(path_str)
        self.status("busy", "در حال رمزگشایی فایل ...")
        payload = decode_payload(path.read_bytes(), passphrase)
        if not payload.servers and not payload.uris:
            raise NpvsError("هیچ کانفیگی داخل فایل پیدا نشد")
        with self.lock:
            self.servers = payload.servers
            self.selected = None
            self.loaded_name = path.name
            self.group_title = None
            self.group_sub_id = None
            self.uris = list(payload.uris) + servers_to_uris(payload.servers)
            self.ping_ms = {}
            self.speed_mbps = {}
        self.settings.passphrase = passphrase
        self.settings.last_kind = "file"
        self.settings.last_source = str(path)
        self.settings.last_name = path.name
        self.settings_store.save()
        if self.servers:
            self.status("idle", "فایل لود شد — یک کانفیگ انتخاب و اتصال بزنید")
        else:
            self.status("idle", "فایل فقط شامل لینک است — در تب تبدیل قابل ذخیره است")

    def load_text(self, text: str) -> None:
        """Load config text pasted from the clipboard."""
        self.status("busy", "در حال رمزگشایی متن کپی شده ...")
        payload = decode_payload(text.encode("utf-8"), "")
        if not payload.servers and not payload.uris:
            raise NpvsError("هیچ کانفیگی در متن کپی شده پیدا نشد")
        servers = list(payload.servers)
        uris = list(payload.uris)
        if not servers and uris:
            servers, _ = uris_to_servers(uris)
        with self.lock:
            self.servers = servers
            self.selected = None
            self.loaded_name = "کلیپ بورد"
            self.group_title = None
            self.group_sub_id = None
            self.uris = uris if payload.uris else servers_to_uris(servers)
            self.ping_ms = {}
            self.speed_mbps = {}
        self.settings.last_kind = "text"
        self.settings.last_source = ""
        self.settings.last_name = "کلیپ بورد"
        self.settings_store.save()
        if servers:
            self.status("idle", f"متن کپی شده لود شد — {len(servers)} کانفیگ")
        else:
            self.status("idle", "متن فقط شامل لینک است — در تب تبدیل قابل ذخیره است")

    def load_sub(self, sub_id: str) -> None:
        sub = self.store.get(sub_id)
        if sub is None:
            raise NpvsError("ساب پیدا نشد")
        servers, uris = self.store.outputs(sub)
        if not servers and uris:
            servers, _ = uris_to_servers(uris)
            uris_out = list(uris)
        else:
            uris_out = list(uris) + servers_to_uris(servers)
        with self.lock:
            self.servers = servers
            self.selected = None
            self.loaded_name = sub.name or "ساب"
            self.group_title = sub.name or "ساب"
            self.group_sub_id = sub.id
            self.uris = uris_out
            self.ping_ms = dict(self.sub_ping_data.get(sub.id, {}))
            self.speed_mbps = {}
        self.settings.last_kind = "sub"
        self.settings.last_source = sub.id
        self.settings.last_name = sub.name
        self.settings_store.save()
        if servers:
            self.status("idle", f"«{sub.name}» بارگذاری شد — {len(servers)} کانفیگ")
        else:
            self.status("idle", "این ساب فقط لینک دارد — در تب تبدیل ذخیره کنید")

    # -------------------------------------------------------------- selection
    def select(self, index: Optional[int]) -> None:
        with self.lock:
            if index is not None and not (0 <= index < len(self.servers)):
                return
            self.selected = index

    # ------------------------------------------------------------ connection
    def _start_traffic(self) -> None:
        stop = threading.Event()
        self._traffic_stop = stop

        def work() -> None:
            while not stop.is_set():
                time.sleep(0.7)
                stats = self.runner.traffic_stats()
                if stats is None:
                    continue
                with self.lock:
                    if self._last_stats:
                        dt = 0.7
                        down = max(0, stats[1] - self._last_stats[1]) / dt
                        up = max(0, stats[0] - self._last_stats[0]) / dt
                        self.down_rate = fmt_rate(down)
                        self.up_rate = fmt_rate(up)
                    self._last_stats = stats

        threading.Thread(target=work, daemon=True).start()

    def _stop_traffic(self) -> None:
        if self._traffic_stop:
            self._traffic_stop.set()
            self._traffic_stop = None
        with self.lock:
            self._last_stats = None
            self.down_rate = "0 KB/s"
            self.up_rate = "0 KB/s"

    def toggle_connect(self) -> None:
        with self.lock:
            if self.connecting:
                if self.cancel_connect:
                    self.cancel_connect.set()
                self.status("busy", "در حال لغو ...")
                return
            if self.connected:
                self.disconnect()
                return
            if self.ping_running or self.speed_running:
                self.status("error", "اول تست پینگ/سرعت را لغو کنید")
                return
            if self.selected is None:
                self.status("error", "یک کانفیگ از لیست انتخاب کنید")
                return
            server = self.servers[self.selected]
        self.connecting = True
        cancel = threading.Event()
        self.cancel_connect = cancel
        threading.Thread(target=self._connect_flow, args=(server, cancel), daemon=True).start()

    def _connect_flow(self, server: Dict[str, Any], cancel: threading.Event) -> None:
        try:
            with self.lock:
                self.steps = [0] * len(STEPS)
            self.status("busy", "در حال اتصال ...")
            try:
                self.runner.stop()
            except Exception:
                pass

            with self.lock:
                self.steps[0] = 1
            if not self.runner.core_ready():
                self.status("busy", "دانلود هسته xray (فقط بار اول) ...")
                self.runner.download_core(
                    progress=lambda frac, msg: (_ for _ in ()).throw(ConnectCancelled())
                    if cancel.is_set()
                    else None
                )
            with self.lock:
                self.steps[0] = 2
            if cancel.is_set():
                raise ConnectCancelled()
            with self.lock:
                self.steps[1] = 1
                self.status("busy", "آمادهسازی کانفیگ ...")
                self.steps[1] = 2
                self.steps[2] = 1
                self.status("busy", "اجرای هسته ...")
            self.runner.start(server)
            with self.lock:
                self.steps[2] = 2
            with self.lock:
                self.steps[3] = 1
            ping = None
            for attempt in range(8):
                if cancel.is_set():
                    raise ConnectCancelled()
                self.status("busy", f"تست تونل — تلاش {attempt + 1} از ۸ ...")
                ping = self.runner.health_check(timeout=2.5)
                if ping is not None or not self.runner.is_alive():
                    break
                time.sleep(0.5)
            if ping is None:
                log = self.runner.last_log(6)
                raise ValueError("سرور جواب نداد" + (f"\n{log}" if log else ""))
            with self.lock:
                self.steps[3] = 2
                self.steps[4] = 1
            self.status("busy", "تنظیم پروکسی سیستم ...")
            self.winproxy.enable()
            with self.lock:
                self.steps[4] = 2
                self.connected = True
            info = describe_server(server)
            self.status(
                "connected",
                f"متصل ✓\u200e — {ping} ms · {info['protocol']} {info['address']}:{info['port']}",
            )
            self._start_traffic()
        except ConnectCancelled:
            self.runner.stop()
            self.status("idle", "اتصال لغو شد")
        except Exception as err:  # noqa: BLE001
            self.runner.stop()
            try:
                self.winproxy.disable()
            except Exception:
                pass
            with self.lock:
                for i, value in enumerate(self.steps):
                    if value == 1:
                        self.steps[i] = 3
            self.status("error", f"خطا در اتصال: {err}")
        finally:
            with self.lock:
                self.connecting = False
                self.cancel_connect = None
                self.steps = []

    def disconnect(self) -> None:
        self.runner.stop()
        try:
            self.winproxy.disable()
        except Exception:
            pass
        self._stop_traffic()
        with self.lock:
            self.connected = False
        self.status("idle", "اتصال قطع شد")

    # ------------------------------------------------------------ ping/speed
    def toggle_ping(self) -> None:
        with self.lock:
            if self.ping_running:
                if self.cancel_ping:
                    self.cancel_ping.set()
                return
            if self.connected or self.connecting or self.speed_running or not self.servers:
                return
        cancel = threading.Event()
        self.cancel_ping = cancel
        self.ping_running = True
        with self.lock:
            self.ping_ms = {}
        threading.Thread(target=self._ping_flow, args=(cancel,), daemon=True).start()

    def _ping_flow(self, cancel: threading.Event) -> None:
        snapshot = list(self.servers)
        try:
            if not self.runner.core_ready():
                self.status("busy", "دانلود هسته xray برای پینگ واقعی ...")
                self.runner.download_core()
            total = len(snapshot)
            for index, server in enumerate(snapshot):
                if cancel.is_set():
                    break
                info = describe_server(server)
                self.status("busy", f"پینگ واقعی {index + 1}/{total} — {(info['name'] or 'بدون نام')[:40]}")
                ms: Optional[float] = None
                if info["connectable"]:
                    try:
                        self.runner.stop()
                        self.runner.start(server)
                        samples = []
                        for _ in range(3):
                            if cancel.is_set():
                                break
                            value = self.runner.health_check(timeout=4.0)
                            if value is not None:
                                samples.append(float(value))
                                break
                            if not self.runner.is_alive():
                                break
                            time.sleep(0.25)
                        if samples and not cancel.is_set():
                            again = self.runner.health_check(timeout=4.0)
                            if again is not None:
                                samples.append(float(again))
                        if samples:
                            ms = min(samples)
                    except Exception:
                        ms = None
                    finally:
                        self.runner.stop()
                with self.lock:
                    self.ping_ms[index] = ms
            tested = [v for v in self.ping_ms.values() if v is not None]
            if cancel.is_set():
                self.status("idle", "تست پینگ لغو شد")
            elif tested:
                self.status("idle", f"پینگ واقعی — {len(tested)} از {len(snapshot)} کانفیگ پاسخ داد")
            else:
                self.status("error", "هیچ کانفیگی در تست پینگ واقعی پاسخ نداد")
        except Exception as err:  # noqa: BLE001
            self.status("error", f"خطا در پینگ: {err}")
        finally:
            self.runner.stop()
            with self.lock:
                self.ping_running = False
                self.cancel_ping = None

    def toggle_speed(self) -> None:
        with self.lock:
            if self.speed_running:
                if self.cancel_speed:
                    self.cancel_speed.set()
                return
            if self.connected or self.connecting or self.ping_running or not self.servers:
                return
        cancel = threading.Event()
        self.cancel_speed = cancel
        self.speed_running = True
        with self.lock:
            self.speed_mbps = {}
        threading.Thread(target=self._speed_flow, args=(cancel,), daemon=True).start()

    def _speed_flow(self, cancel: threading.Event) -> None:
        snapshot = list(self.servers)
        try:
            if not self.runner.core_ready():
                self.status("busy", "دانلود هسته xray برای تست سرعت ...")
                self.runner.download_core()
            total = len(snapshot)
            for index, server in enumerate(snapshot):
                if cancel.is_set():
                    break
                info = describe_server(server)
                self.status("busy", f"تست سرعت {index + 1}/{total} — {(info['name'] or 'بدون نام')[:40]}")
                mbps = None
                if info["connectable"]:
                    try:
                        self.runner.stop()
                        self.runner.start(server)
                        mbps = self.runner.download_speed(duration=3.0, cancel=cancel)
                    except Exception:
                        mbps = None
                    finally:
                        self.runner.stop()
                with self.lock:
                    self.speed_mbps[index] = mbps
            tested = [v for v in self.speed_mbps.values() if v is not None]
            if cancel.is_set():
                self.status("idle", "تست سرعت لغو شد")
            elif tested:
                self.status("idle", f"تست سرعت تمام شد — {len(tested)} کانفیگ سرعت داد")
            else:
                self.status("idle", "تست سرعت تمام شد — هیچ کانفیگی سرعت نداد")
        except Exception as err:  # noqa: BLE001
            self.status("error", f"خطا در تست سرعت: {err}")
        finally:
            self.runner.stop()
            with self.lock:
                self.speed_running = False
                self.cancel_speed = None

    # -------------------------------------------------------------- sub ping
    def sub_ping(self, sub_id: str) -> None:
        with self.lock:
            if self.ping_running or self.connected or self.connecting or self.speed_running:
                self.status("error", "اول اتصال یا تست جاری را متوقف کنید")
                return
        sub = self.store.get(sub_id)
        if sub is None:
            raise NpvsError("ساب پیدا نشد")
        servers, uris = self.store.outputs(sub)
        if not servers and uris:
            servers, _ = uris_to_servers(uris)
        if not servers:
            self.status("error", "کش این ساب خالی است — اول رفرش کنید")
            return
        cancel = threading.Event()
        with self.lock:
            self.ping_running = True
            self.sub_ping_data[sub.id] = {}
        threading.Thread(
            target=self._sub_ping_flow, args=(sub.id, servers, cancel), daemon=True
        ).start()

    def _sub_ping_flow(self, sub_id: str, servers: list, cancel: threading.Event) -> None:
        try:
            if not self.runner.core_ready():
                self.status("busy", "دانلود هسته xray برای پینگ ساب ...")
                self.runner.download_core()
            total = len(servers)
            for index, server in enumerate(servers):
                if cancel.is_set():
                    break
                info = describe_server(server)
                label = (info["name"] or "بدون نام")[:40]
                self.status("busy", f"پینگ ساب {index + 1}/{total} — {label}")
                ms: Optional[float] = None
                if info["connectable"]:
                    try:
                        self.runner.stop()
                        self.runner.start(server)
                        samples = []
                        for _ in range(3):
                            if cancel.is_set():
                                break
                            value = self.runner.health_check(timeout=4.0)
                            if value is not None:
                                samples.append(float(value))
                                break
                            if not self.runner.is_alive():
                                break
                            time.sleep(0.25)
                        if samples and not cancel.is_set():
                            again = self.runner.health_check(timeout=4.0)
                            if again is not None:
                                samples.append(float(again))
                        if samples:
                            ms = min(samples)
                    except Exception:
                        ms = None
                    finally:
                        self.runner.stop()
                with self.lock:
                    self.sub_ping_data[sub_id][index] = ms
            tested = [v for v in self.sub_ping_data[sub_id].values() if v is not None]
            if cancel.is_set():
                self.status("idle", "تست پینگ لغو شد")
            elif tested:
                self.status("idle", f"پینگ ساب — {len(tested)} از {total} کانفیگ پاسخ داد")
            else:
                self.status("error", "هیچ کانفیگ ساب پاسخ نداد")
        except Exception as err:  # noqa: BLE001
            self.status("error", f"خطا در پینگ ساب: {err}")
        finally:
            self.runner.stop()
            with self.lock:
                self.ping_running = False

    # ------------------------------------------------------------------- subs
    def sub_add(self, source: str, name: str, passphrase: str) -> str:
        self.status("busy", "در حال افزودن ساب ...")
        sub = self.store.add(source, name, passphrase)
        self.store.save()
        self.status("idle", f"ساب «{sub.name}» اضافه شد — {sub.total} کانفیگ")
        return sub.id

    def set_group(self, sub_id: str) -> None:
        """Show a subscription bar in configs without loading its configs yet."""
        sub = self.store.get(sub_id)
        if sub is None:
            raise NpvsError("ساب پیدا نشد")
        name = sub.name or "ساب"
        with self.lock:
            self.group_title = name
            self.group_sub_id = sub.id
            self.servers = []
            self.selected = None
            self.uris = []
            self.ping_ms = {}
            self.speed_mbps = {}
            self.sub_ping_data.pop(sub.id, None)
        self.status("idle", f"ساب «{name}» اضافه شد — با رفرش کانفیگها را بیاورید")

    def sub_refresh(self, target: str) -> None:
        self.status("busy", "در حال رفرش ساب ...")
        if target == "all":
            ok, problems = self.store.refresh_all()
            self.store.save()
            self.status("idle", f"رفرش {ok}/{len(self.store.subs)} ساب" + (f" — {problems[0]}" if problems else ""))
            return
        sub = self.store.get(target)
        if sub is None:
            raise NpvsError("ساب پیدا نشد")
        self.store.refresh(sub)
        self.store.save()
        self.status("idle", f"«{sub.name}» رفرش شد — {sub.total} کانفیگ")

    def sub_remove(self, target: str) -> None:
        if not self.store.remove(target):
            raise NpvsError("ساب پیدا نشد")
        self.store.save()
        self.status("idle", "ساب حذف شد")

    def set_sort(self, key: str) -> None:
        if key not in ("default", "speed", "ping", "name"):
            return
        self.settings.sort_key = key
        self.settings_store.save()

    def export(self, path_str: str) -> None:
        path = Path(path_str)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(self.uris) + ("\n" if self.uris else ""), encoding="utf-8")
        self.status("idle", f"{len(self.uris)} کانفیگ ذخیره شد: {path.name}")


STATE = AppState()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def _cors(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def _json(self, payload: Any, code: int = 200) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self._cors()
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self._cors()
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        try:
            if self.path.startswith("/api/state"):
                self._json(STATE.snapshot())
            elif self.path.startswith("/api/uris"):
                self._json({"uris": STATE.uris})
            elif self.path.startswith("/api/health"):
                self._json({"ok": True})
            else:
                self._json({"error": "not found"}, 404)
        except Exception as err:  # noqa: BLE001
            self._json({"error": str(err), "trace": traceback.format_exc()}, 500)

    def do_POST(self) -> None:  # noqa: N802
        try:
            body = self._body()
            path = self.path.split("?", 1)[0]
            result: Dict[str, Any] = {"ok": True}
            if path == "/api/file/load":
                STATE.load_file(body.get("path", ""), body.get("passphrase", ""))
            elif path == "/api/config/load-text":
                STATE.load_text(body.get("text", ""))
            elif path == "/api/select":
                STATE.select(body.get("index"))
            elif path == "/api/connect":
                STATE.toggle_connect()
            elif path == "/api/disconnect":
                STATE.disconnect()
            elif path == "/api/ping":
                STATE.toggle_ping()
            elif path == "/api/speed":
                STATE.toggle_speed()
            elif path == "/api/subs/add":
                result["id"] = STATE.sub_add(
                    body.get("source", ""), body.get("name", ""), body.get("passphrase", "")
                )
            elif path == "/api/subs/refresh":
                STATE.sub_refresh(body.get("id", "all"))
            elif path == "/api/subs/remove":
                STATE.sub_remove(body.get("id", ""))
            elif path == "/api/subs/load":
                STATE.load_sub(body.get("id", ""))
            elif path == "/api/subs/group":
                STATE.set_group(body.get("id", ""))
            elif path == "/api/subs/ping":
                STATE.sub_ping(body.get("id", ""))
            elif path == "/api/settings/sort":
                STATE.set_sort(body.get("key", "default"))
            elif path == "/api/export":
                STATE.export(body.get("path", ""))
            else:
                self._json({"error": "not found"}, 404)
                return
            self._json(result)
        except Exception as err:  # noqa: BLE001
            self._json({"error": str(err)}, 500)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"API_PORT={server.server_address[1]}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        STATE.runner.stop()
        try:
            STATE.winproxy.disable()
        except Exception:
            pass


if __name__ == "__main__":
    main()
