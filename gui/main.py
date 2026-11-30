"""NPV to VLESS — Flet dark-mode desktop app (Windows).

Four tabs:
  - اتصال: the power dial with live download/upload rates and connection status.
  - کانفیگ‌ها: load an .npvt/.npvs file or subscription config, pick a server,
    ping/speed-test servers, and sort the list.
  - تبدیل: extract standard share URIs to a text file with a copyable preview.
  - ساب‌ها: keep URL/file subscriptions, refresh them, and load their configs.

Run:  python npv_app.py          (desktop window)
      python npv_app.py --web    (browser, for debugging)
      python npv_app.py --file path/to/config.npvt
"""

from __future__ import annotations

import asyncio
import sys
import threading
import time
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import flet as ft

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from npvt import (  # noqa: E402
    NpvtError,
    NpvsError,
    SettingsStore,
    Subscription,
    SubscriptionError,
    SubscriptionStore,
    decode_payload,
    servers_to_uris,
    uris_to_servers,
)

from gui.engine import (  # noqa: E402
    HTTP_ADDR,
    SOCKS_ADDR,
    ConnectCancelled,
    WindowsProxy,
    XrayRunner,
    describe_server,
)

# dark palette
BG_CARD = "#1c1f26"
BG_CARD_SELECTED = "#1d3a35"
BG_HERO_PILL = "#15181f"
ACCENT = "#26c6a6"
MUTED = "#8b93a1"
DOWNLOAD_COLOR = "#4ade80"
UPLOAD_COLOR = "#ff5c5c"

# fonts (bundled under assets/fonts, registered in _build_ui)
PROJECT_ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = PROJECT_ROOT / "assets"
FONT_UI = "IRANSans"
FONT_UI_BOLD = "IRANSansBold"
FONT_EN = "Inter"
FONT_FILES = {
    FONT_UI: "fonts/IRANSansWeb-Regular.ttf",
    FONT_UI_BOLD: "fonts/IRANSansWeb-Bold.ttf",
    FONT_EN: "fonts/Inter-Regular.ttf",
}

STATUS_COLORS = {
    "idle": ft.Colors.BLUE_GREY_400,
    "busy": ft.Colors.AMBER_400,
    "connected": ft.Colors.GREEN_400,
    "error": ft.Colors.RED_400,
}

PROTOCOL_ICONS = {
    "vless": ft.Icons.BOLT,
    "vmess": ft.Icons.SWAP_HORIZ,
    "trojan": ft.Icons.SHIELD,
    "shadowsocks": ft.Icons.LOCK,
    "socks": ft.Icons.LAN,
    "http": ft.Icons.LAN,
}


class App:
    def __init__(self, page: ft.Page, preload_file: Optional[Path] = None) -> None:
        self.page = page
        self.runner = XrayRunner()
        self.winproxy = WindowsProxy()
        self.store = SubscriptionStore()
        self.settings_store = SettingsStore()
        self.settings = self.settings_store.settings

        self.loaded_text: Optional[str] = None
        self.loaded_name: Optional[str] = None
        self.servers: List[Dict[str, Any]] = []
        self.selected_index: Optional[int] = None
        self.connected = False
        self.connecting = False
        self.uris: List[str] = []
        self.ping_ms: Dict[int, Optional[float]] = {}
        self.speed_mbps: Dict[int, Optional[float]] = {}
        self.group_title: Optional[str] = None
        self.group_sub_id: Optional[str] = None
        self.group_collapsed = False
        self._sort_key = "default"
        self._cancel_event: Optional[threading.Event] = None
        self._ping_running = False
        self._ping_cancel: Optional[threading.Event] = None
        self._speed_running = False
        self._speed_cancel: Optional[threading.Event] = None
        self._traffic_stop: Optional[threading.Event] = None
        self._current_step = -1
        self._pending_select: Optional[Tuple[Optional[str], Optional[int]]] = None
        self._restoring = False

        # FilePicker is a Service in Flet 1.0: it registers itself with the
        # page on construction — it must NOT go into page.overlay.
        self.file_picker = ft.FilePicker()
        self.save_picker = ft.FilePicker()

        self._build_ui()
        self._apply_saved_sort()
        if preload_file:
            self._load_file_threaded(preload_file)
            self.tabs.selected_index = 1
        else:
            self._restore_last_session()

        # clean a stale system proxy left by a previous crashed run
        WindowsProxy.clean_stale()

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        page = self.page
        page.title = "NPV → VLESS"
        page.padding = 0
        page.theme_mode = ft.ThemeMode.DARK
        page.fonts = {
            family: rel
            for family, rel in FONT_FILES.items()
            if (ASSETS_DIR / rel).is_file()
        }
        page.theme = ft.Theme(color_scheme_seed=ACCENT, font_family=FONT_UI)
        page.window.on_event = self._on_window_event
        page.on_disconnect = self._on_disconnect

        self.status_dot = ft.Icon(ft.Icons.CIRCLE, size=12, color=STATUS_COLORS["idle"])
        self.status_chip = ft.Container(
            content=ft.Row(
                [self.status_dot, ft.Text("آماده", size=13, color=MUTED)],
                spacing=6,
                tight=True,
            ),
            padding=ft.Padding.symmetric(horizontal=10, vertical=5),
            bgcolor=BG_CARD,
            border_radius=20,
        )

        page.appbar = ft.AppBar(
            title=ft.Text("NPV → VLESS", weight=ft.FontWeight.BOLD),
            bgcolor=ft.Colors.with_opacity(0.35, BG_CARD),
            actions=[self.status_chip, ft.Container(width=12)],
        )

        # ---- connect tab ---------------------------------------------------
        self.file_button = ft.FilledTonalButton(
            "انتخاب فایل",
            icon=ft.Icons.FOLDER_OPEN,
            on_click=self._pick_file,
        )
        self.file_label = ft.Text(
            "هنوز فایلی انتخاب نشده", color=MUTED, size=13, expand=True,
            overflow=ft.TextOverflow.ELLIPSIS,
        )
        self.pass_field = ft.TextField(
            hint_text="رمز فایل (اختیاری)",
            password=True,
            can_reveal_password=True,
            width=190,
            text_size=12,
        )

        self.servers_view = ft.ListView(expand=True, spacing=8, padding=4)
        self.servers_count = ft.Text("کانفیگ‌ها", size=15, weight=ft.FontWeight.BOLD)

        self.ping_button = ft.FilledTonalButton(
            "پینگ واقعی",
            icon=ft.Icons.NETWORK_PING,
            disabled=True,
            tooltip="تأخیر واقعی از طریق تونل (نه TCP)",
            on_click=self._on_ping_all,
        )
        self.speed_button = ft.FilledTonalButton(
            "تست سرعت",
            icon=ft.Icons.DOWNLOAD,
            disabled=True,
            on_click=self._on_speed_all,
        )
        self.sort_dropdown = ft.Dropdown(
            width=155,
            value="default",
            options=[
                ft.DropdownOption(key="default", text="پیش‌فرض"),
                ft.DropdownOption(key="speed", text="سریع‌ترین دانلود"),
                ft.DropdownOption(key="ping", text="کم‌ترین پینگ واقعی"),
                ft.DropdownOption(key="name", text="نام"),
            ],
            text_size=12,
            on_select=self._on_sort_change,
        )

        # --- connect hero: big power dial + live rates, separate from the list ---
        self.hero_name = ft.Text(
            "کانفیگی انتخاب نشده", size=16, weight=ft.FontWeight.W_600,
            font_family=FONT_UI_BOLD,
            max_lines=1, overflow=ft.TextOverflow.ELLIPSIS,
        )
        self.hero_desc = ft.Text("", size=11.5, color=MUTED, text_align=ft.TextAlign.CENTER)
        self.power_icon = ft.Icon(ft.Icons.POWER_SETTINGS_NEW, size=44, color=MUTED)
        self.power_ring = ft.ProgressRing(
            width=124, height=124, stroke_width=2.5, color=ACCENT, visible=False
        )
        self.power_circle = ft.Container(
            width=112,
            height=112,
            border_radius=56,
            bgcolor=BG_HERO_PILL,
            border=ft.Border.all(2, ft.Colors.with_opacity(0.45, MUTED)),
            alignment=ft.Alignment.CENTER,
            content=self.power_icon,
            on_click=self._on_connect_click,
            tooltip="اتصال / قطع اتصال",
            animate=ft.Animation(250, ft.AnimationCurve.EASE_OUT),
            shadow=ft.BoxShadow(blur_radius=0, spread_radius=0, color=ft.Colors.TRANSPARENT),
        )
        self.power_stack = ft.Stack(
            [
                ft.Container(
                    content=self.power_ring, width=124, height=124,
                    alignment=ft.Alignment.CENTER,
                ),
                ft.Container(
                    content=self.power_circle, width=124, height=124,
                    alignment=ft.Alignment.CENTER,
                ),
            ],
            width=124,
            height=124,
        )
        self.down_rate = ft.Text(
            "0 KB/s", size=14, weight=ft.FontWeight.W_700,
            font_family=FONT_EN, color=DOWNLOAD_COLOR,
        )
        self.up_rate = ft.Text(
            "0 KB/s", size=14, weight=ft.FontWeight.W_700,
            font_family=FONT_EN, color=UPLOAD_COLOR,
        )

        def rate_tile(icon, title, value_text):
            return ft.Container(
                content=ft.Row(
                    [
                        ft.Icon(icon, size=18, color=value_text.color),
                        ft.Column(
                            [
                                ft.Text(title, size=10, color=MUTED),
                                value_text,
                            ],
                            spacing=0,
                        ),
                    ],
                    spacing=8,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    tight=True,
                ),
                bgcolor=BG_HERO_PILL,
                border_radius=12,
                padding=ft.Padding.symmetric(horizontal=12, vertical=5),
                width=140,
            )

        self.status_text = ft.Text(
            "برای شروع یک فایل انتخاب کنید", size=12.5, color=MUTED,
            text_align=ft.TextAlign.CENTER,
        )
        self.steps_view = ft.Column(spacing=3, visible=False)
        self._step_controls: List[ft.Text] = []
        self._step_states: List[int] = []  # 0=pending 1=active 2=done 3=failed
        self.proxy_caption = ft.Text(
            f"پروکسی محلی هنگام اتصال:  SOCKS {SOCKS_ADDR}  ·  HTTP {HTTP_ADDR}",
            size=11.5, color=MUTED,
        )

        self.hero_card = ft.Container(
            content=ft.Column(
                [
                    self.hero_name,
                    self.hero_desc,
                    self.power_stack,
                    ft.Row(
                        [
                            rate_tile(ft.Icons.ARROW_DOWNWARD, "دانلود", self.down_rate),
                            rate_tile(ft.Icons.ARROW_UPWARD, "آپلود", self.up_rate),
                        ],
                        spacing=12,
                        alignment=ft.MainAxisAlignment.CENTER,
                    ),
                    self.status_text,
                    self.steps_view,
                ],
                spacing=8,
                horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            ),
            bgcolor=BG_CARD,
            border_radius=18,
            padding=ft.Padding.symmetric(horizontal=18, vertical=12),
            border=ft.Border.all(1, ft.Colors.with_opacity(0.22, MUTED)),
            animate=ft.Animation(250, ft.AnimationCurve.EASE_OUT),
        )

        # ---- connect tab: just the dial + live rates ---------------------------
        connect_tab = ft.Container(
            content=ft.Column(
                [
                    self.hero_card,
                    self.proxy_caption,
                ],
                spacing=12,
                expand=True,
                alignment=ft.MainAxisAlignment.CENTER,
                horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            ),
            padding=20,
            expand=True,
        )

        # ---- configs tab -------------------------------------------------------
        configs_tab = ft.Container(
            content=ft.Column(
                [
                    ft.Row([self.file_button, self.file_label, self.pass_field]),
                    ft.Row(
                        [
                            self.servers_count,
                            ft.Container(expand=True),
                            self.ping_button,
                            self.speed_button,
                            self.sort_dropdown,
                        ],
                        spacing=8,
                    ),
                    self.servers_view,
                ],
                spacing=10,
                expand=True,
            ),
            padding=20,
            expand=True,
        )

        # ---- convert tab ------------------------------------------------------
        self.extract_button = ft.FilledButton(
            "استخراج و ذخیره",
            icon=ft.Icons.IOS_SHARE,
            disabled=True,
            style=ft.ButtonStyle(shape=ft.RoundedRectangleBorder(radius=12)),
            on_click=self._on_extract,
        )
        self.copy_all_button = ft.OutlinedButton(
            "کپی همه",
            icon=ft.Icons.CONTENT_COPY,
            action=None,
            disabled=True,
        )
        self.convert_summary = ft.Text("", size=13, color=MUTED)
        self.uris_view = ft.ListView(expand=True, spacing=6, padding=4, visible=False)

        convert_tab = ft.Container(
            content=ft.Column(
                [
                    ft.Row([self.extract_button, self.copy_all_button], spacing=10),
                    self.convert_summary,
                    self.uris_view,
                ],
                spacing=10,
                expand=True,
            ),
            padding=20,
            expand=True,
        )

        # ---- subscriptions tab -------------------------------------------------
        self.sub_url = ft.TextField(
            hint_text="لینک ساب یا مسیر فایل (.npvs / .npvt / txt)",
            expand=True,
            text_size=12,
        )
        self.sub_pass = ft.TextField(
            hint_text="رمز (اختیاری)",
            password=True,
            can_reveal_password=True,
            width=160,
            text_size=12,
        )
        self.sub_add_button = ft.FilledButton(
            "افزودن لینک",
            icon=ft.Icons.ADD_LINK,
            on_click=self._on_sub_add,
        )
        self.sub_file_button = ft.FilledTonalButton(
            "افزودن فایل",
            icon=ft.Icons.FOLDER_OPEN,
            on_click=self._pick_sub_file,
        )
        self.sub_refresh_all_button = ft.FilledTonalButton(
            "رفرش همه",
            icon=ft.Icons.REFRESH,
            on_click=self._on_sub_refresh_all,
        )
        self.sub_status = ft.Text("", size=12, color=MUTED)
        self.subs_view = ft.ListView(expand=True, spacing=8, padding=4)
        self.sub_file_picker = ft.FilePicker()

        subs_tab = ft.Container(
            content=ft.Column(
                [
                    ft.Row([self.sub_url, self.sub_pass]),
                    ft.Row(
                        [self.sub_add_button, self.sub_file_button, self.sub_refresh_all_button],
                        spacing=10,
                    ),
                    self.sub_status,
                    ft.Divider(height=4, color=ft.Colors.with_opacity(0.35, MUTED)),
                    self.subs_view,
                ],
                spacing=10,
                expand=True,
            ),
            padding=20,
            expand=True,
        )

        self.tabs = ft.Tabs(
            length=4,
            expand=True,
            animation_duration=200,
            content=ft.Column(
                expand=True,
                controls=[
                    ft.TabBar(
                        tabs=[
                            ft.Tab(label="اتصال", icon=ft.Icons.POWER_SETTINGS_NEW),
                            ft.Tab(label="کانفیگ‌ها", icon=ft.Icons.LIST),
                            ft.Tab(label="تبدیل", icon=ft.Icons.SWAP_HORIZ),
                            ft.Tab(label="ساب‌ها", icon=ft.Icons.RSS_FEED),
                        ]
                    ),
                    ft.TabBarView(
                        expand=True,
                        controls=[connect_tab, configs_tab, convert_tab, subs_tab],
                    ),
                ],
            ),
        )

        page.add(self.tabs)

        self._render_subs()

    # ----------------------------------------------------------- persistence
    def _apply_saved_sort(self) -> None:
        key = self.settings.sort_key
        if key not in ("default", "speed", "ping", "name"):
            key = "default"
        self._sort_key = key
        self.sort_dropdown.value = key

    def _restore_last_session(self) -> None:
        s = self.settings
        if s.last_kind == "file" and s.last_source:
            path = Path(s.last_source)
            if not path.is_file():
                self.settings_store.clear_last()
                return
            self.pass_field.value = s.passphrase
            self._pending_select = (s.selected_name or None, s.selected_index)
            self._restoring = True
            self._load_file_threaded(path)
        elif s.last_kind == "sub" and s.last_source:
            sub = self.store.get(s.last_source)
            if sub is not None and sub.total:
                self._pending_select = (s.selected_name or None, s.selected_index)
                self._restoring = True
                self._on_sub_load(sub)
            else:
                self.settings_store.clear_last()

    def _apply_pending_selection(self) -> None:
        pending = self._pending_select
        self._pending_select = None
        if not pending or not self.servers:
            return
        name, index = pending
        target: Optional[int] = None
        if name:
            for i, server in enumerate(self.servers):
                if str(server.get("name") or "") == name:
                    target = i
                    break
        if target is None and index is not None and 0 <= index < len(self.servers):
            target = index
        if target is not None:
            self._select_server(target)

    def _remember_source(self, kind: str, source: str, name: str) -> None:
        s = self.settings
        s.last_kind = kind
        s.last_source = source
        s.last_name = name
        s.selected_index = None
        s.selected_name = ""
        self.settings_store.save()

    # -------------------------------------------------------------- helpers
    def _snack(self, message: str, error: bool = False) -> None:
        self.page.show_dialog(
            ft.SnackBar(
                content=ft.Text(message, size=13),
                bgcolor="#7f1d1d" if error else None,
                duration=ft.Duration(seconds=4),
            )
        )

    # --------------------------------------------------------------- steps
    CONNECT_STEPS = (
        "بررسی / دانلود هسته xray",
        "آماده‌سازی کانفیگ",
        "اجرای هسته",
        "تست تونل",
        "تنظیم پروکسی سیستم",
    )

    def _show_steps(self) -> None:
        self._step_states = [0] * len(self.CONNECT_STEPS)
        self._step_controls = [ft.Text(size=11.5, color=MUTED) for _ in self.CONNECT_STEPS]
        self.steps_view.controls = self._step_controls
        self.steps_view.visible = True
        self._render_steps()

    def _render_steps(self) -> None:
        for i, control in enumerate(self._step_controls):
            state = self._step_states[i]
            mark, color = {
                0: ("○", MUTED),        # pending
                1: ("●", STATUS_COLORS["busy"]),    # active
                2: ("✓", STATUS_COLORS["connected"]),  # done
                3: ("✗", STATUS_COLORS["error"]),   # failed
            }[state]
            control.value = f"{mark}  {self.CONNECT_STEPS[i]}"
            control.color = color if state else MUTED
            control.weight = ft.FontWeight.W_600 if state == 1 else ft.FontWeight.NORMAL
        self.page.update()

    def _set_step(self, index: int, state: int) -> None:
        self._step_states[index] = state
        if state == 1:
            self._current_step = index
        self._render_steps()

    def _hide_steps(self) -> None:
        self.steps_view.visible = False
        self.page.update()

    def _set_status(self, key: str, text: str) -> None:
        self.status_dot.color = STATUS_COLORS[key]
        self.status_text.value = text
        self.status_text.color = MUTED if key in ("idle", "busy") else (
            STATUS_COLORS[key]
        )
        self.page.update()

    # ------------------------------------------------------------ file load
    async def _pick_file(self, e=None) -> None:
        files = await self.file_picker.pick_files(
            dialog_title="انتخاب فایل کانفیگ",
            file_type=ft.FilePickerFileType.CUSTOM,
            allowed_extensions=["npvt", "npvs", "txt", "json"],
            allow_multiple=False,
        )
        if files:
            self._load_file_threaded(Path(files[0].path))

    def _load_file_threaded(self, path: Path) -> None:
        passphrase = (self.pass_field.value or "").strip() if hasattr(self, "pass_field") else ""

        def work() -> None:
            try:
                self._load_file(path, passphrase)
            except (NpvtError, NpvsError, OSError, ValueError) as err:
                self._restoring = False
                self._pending_select = None
                self._set_status("error", f"خطا: {err}")

        self.page.run_thread(work)

    def _load_file(self, path: Path, passphrase: str = "") -> None:
        self._set_status("busy", "در حال رمزگشایی فایل ...")
        self._cancel_speed_test()
        self._cancel_ping_test()
        payload = decode_payload(path.read_bytes(), passphrase)
        if not payload.servers and not payload.uris:
            raise NpvsError("هیچ کانفیگی داخل فایل پیدا نشد")
        self.loaded_text = None
        self.loaded_name = path.name
        self.group_title = None
        self.group_sub_id = None
        self.group_collapsed = False
        self.servers = payload.servers
        self.selected_index = None
        self.uris = list(payload.uris)
        self.ping_ms = {}
        self.speed_mbps = {}
        self.file_label.value = f"{path.name}  ·  {len(self.servers)} کانفیگ"
        self.file_label.color = None
        self.extract_button.disabled = not self.servers
        self.ping_button.disabled = not self.servers
        self.speed_button.disabled = not self.servers
        self._render_servers()
        if self.servers:
            self._set_status("idle", "فایل لود شد — یک کانفیگ انتخاب و اتصال بزنید")
        else:
            self._render_uris()
            self._set_status("idle", "فایل فقط شامل لینک است — در تب تبدیل قابل ذخیره است")
        self.settings.passphrase = passphrase
        self._remember_source("file", str(path), path.name)
        if self._restoring:
            self._restoring = False
            if self.servers:
                self.tabs.selected_index = 0
            self._apply_pending_selection()
        else:
            self._pending_select = None

    # -------------------------------------------------------------- hero
    @staticmethod
    def _fmt_rate(bps: float) -> str:
        if bps >= 1024 * 1024:
            return f"{bps / 1024 / 1024:.2f} MB/s"
        if bps >= 1024:
            return f"{bps / 1024:.1f} KB/s"
        return f"{max(0.0, bps):.0f} B/s"

    def _set_rates(self, up_bps: float, down_bps: float) -> None:
        self.up_rate.value = self._fmt_rate(up_bps)
        self.down_rate.value = self._fmt_rate(down_bps)
        self.page.update()

    def _reset_rates(self) -> None:
        self.up_rate.value = "0 KB/s"
        self.down_rate.value = "0 KB/s"

    def _update_hero(self) -> None:
        if self.selected_index is not None and 0 <= self.selected_index < len(self.servers):
            info = describe_server(self.servers[self.selected_index])
            self.hero_name.value = info["name"] or "بدون نام"
            subtitle = f"{info['protocol']} · {info['address']}:{info['port']}"
            if info["network"] not in ("-", ""):
                subtitle += f" · {info['network']}"
            if info["security"] not in ("none", "-", ""):
                subtitle += f"/{info['security']}"
            self.hero_desc.value = subtitle
        elif self.servers:
            self.hero_name.value = "یک کانفیگ انتخاب کنید"
            self.hero_desc.value = f"{len(self.servers)} کانفیگ — از تب «کانفیگ‌ها» انتخاب کنید"
        else:
            self.hero_name.value = "فایلی لود نشده"
            self.hero_desc.value = "از تب «کانفیگ‌ها» یک فایل یا ساب اضافه کنید"
        self.page.update()

    def _start_traffic_monitor(self) -> None:
        self._stop_traffic_monitor()
        stop = threading.Event()
        self._traffic_stop = stop
        runner = self.runner

        def loop() -> None:
            previous = None
            while not stop.is_set():
                stats = runner.traffic_stats()
                now = time.monotonic()
                if stats is not None:
                    up, down = stats
                    if previous is not None:
                        dt = now - previous[0]
                        if dt > 0.2:
                            self._set_rates(
                                (up - previous[1]) / dt,
                                (down - previous[2]) / dt,
                            )
                    previous = (now, up, down)
                stop.wait(1.0)

        threading.Thread(target=loop, daemon=True).start()

    def _stop_traffic_monitor(self) -> None:
        if self._traffic_stop is not None:
            self._traffic_stop.set()
            self._traffic_stop = None
        self._reset_rates()

    # --------------------------------------------------------- servers list
    def _display_order(self) -> List[int]:
        indices = list(range(len(self.servers)))
        if self._sort_key == "speed":
            def rank(i: int):
                if i not in self.speed_mbps:
                    return (1, i)          # untested → original order
                value = self.speed_mbps[i]
                if value is None:
                    return (2, i)          # unreachable → last
                return (0, -value)         # fastest first
            indices.sort(key=rank)
        elif self._sort_key == "ping":
            def rank(i: int):
                if i not in self.ping_ms:
                    return (1, i)          # untested → original order
                value = self.ping_ms[i]
                if value is None:
                    return (2, i)          # unreachable → last
                return (0, value)          # tested → by latency
            indices.sort(key=rank)
        elif self._sort_key == "name":
            indices.sort(key=lambda i: describe_server(self.servers[i])["name"].casefold())
        return indices

    def _ping_badge(self, index: int) -> ft.Control:
        if index not in self.ping_ms:
            return ft.Container()
        value = self.ping_ms[index]
        if value is None:
            return ft.Container(
                content=ft.Text("×", size=12, color=STATUS_COLORS["error"], weight=ft.FontWeight.BOLD),
                padding=ft.Padding.symmetric(horizontal=8, vertical=3),
            )
        color = (
            STATUS_COLORS["connected"] if value < 350
            else STATUS_COLORS["busy"] if value < 900
            else STATUS_COLORS["error"]
        )
        return ft.Container(
            content=ft.Text(
                f"{int(value)}ms",
                size=11,
                color=color,
                font_family=FONT_EN,
                weight=ft.FontWeight.W_600,
            ),
            bgcolor=ft.Colors.with_opacity(0.12, color),
            border_radius=8,
            padding=ft.Padding.symmetric(horizontal=8, vertical=3),
        )

    def _speed_badge(self, index: int) -> ft.Control:
        if index not in self.speed_mbps:
            return ft.Container()
        value = self.speed_mbps[index]
        if value is None:
            return ft.Container(
                content=ft.Text(
                    "↓ ×", size=11, color=STATUS_COLORS["error"],
                    font_family=FONT_EN, weight=ft.FontWeight.BOLD
                ),
                padding=ft.Padding.symmetric(horizontal=8, vertical=3),
            )
        color = (
            DOWNLOAD_COLOR if value >= 4
            else STATUS_COLORS["busy"] if value >= 1
            else STATUS_COLORS["error"]
        )
        return ft.Container(
            content=ft.Text(
                f"↓ {value:.1f}",
                size=11,
                color=color,
                font_family=FONT_EN,
                weight=ft.FontWeight.W_600,
            ),
            bgcolor=ft.Colors.with_opacity(0.12, color),
            border_radius=8,
            padding=ft.Padding.symmetric(horizontal=8, vertical=3),
        )

    def _group_header(self) -> ft.Control:
        collapsed = self.group_collapsed
        sub = self.store.get(self.group_sub_id) if self.group_sub_id else None
        excluded = (
            len(sub.extra.get("excluded") or [])
            if sub is not None and isinstance(sub.extra, dict)
            else 0
        )
        controls = [
            ft.Icon(ft.Icons.FOLDER_ROUNDED, color=ACCENT, size=18),
            ft.Text(
                self.group_title or "",
                size=13,
                weight=ft.FontWeight.W_700,
                max_lines=1,
                overflow=ft.TextOverflow.ELLIPSIS,
                expand=True,
            ),
        ]
        if excluded:
            controls.append(
                ft.IconButton(
                    ft.Icons.RESTORE,
                    icon_size=16,
                    tooltip=f"بازگردانی {excluded} حذف‌شده",
                    on_click=self._restore_excluded,
                )
            )
        controls.append(ft.Text(f"{len(self.servers)} کانفیگ", size=11, color=MUTED))
        controls.append(
            ft.Icon(
                ft.Icons.EXPAND_MORE if collapsed else ft.Icons.EXPAND_LESS,
                color=MUTED,
                size=18,
            )
        )
        return ft.Container(
            content=ft.Row(controls, spacing=8),
            on_click=self._toggle_group,
            bgcolor=BG_HERO_PILL,
            border_radius=12,
            padding=ft.Padding.symmetric(horizontal=12, vertical=8),
        )

    def _toggle_group(self, e=None) -> None:
        self.group_collapsed = not self.group_collapsed
        self._render_servers()

    def _restore_excluded(self, e=None) -> None:
        sub = self.store.get(self.group_sub_id) if self.group_sub_id else None
        if sub is None:
            return
        sub.extra["excluded"] = []
        self.store.save()
        self._apply_sub_outputs(sub)
        self._set_status("idle", "کانفیگ‌های حذف‌شده بازگردانی شدند")

    def _render_servers(self) -> None:
        self.servers_count.value = f"کانفیگ‌ها ({len(self.servers)})"
        self.servers_view.controls.clear()
        if self.group_title:
            self.servers_view.controls.append(self._group_header())
        order = [] if self.group_collapsed else self._display_order()
        for i in order:
            server = self.servers[i]
            info = describe_server(server)
            selected = self.selected_index == i
            proto = info["protocol"]
            subtitle = f"{proto} · {info['address']}:{info['port']} · {info['network']}"
            if info["security"] not in ("none", "-"):
                subtitle += f"+{info['security']}"
            self.servers_view.controls.append(
                ft.Container(
                    content=ft.Row(
                        [
                            ft.Icon(
                                PROTOCOL_ICONS.get(proto, ft.Icons.QUESTION_MARK),
                                color=ACCENT if selected else MUTED,
                                size=20,
                            ),
                            ft.Column(
                                [
                                    ft.Text(
                                        info["name"] or "بدون نام",
                                        size=14,
                                        weight=ft.FontWeight.W_600,
                                        max_lines=1,
                                        overflow=ft.TextOverflow.ELLIPSIS,
                                    ),
                                    ft.Text(subtitle, size=12, color=MUTED),
                                ],
                                spacing=2,
                                expand=True,
                            ),
                            self._speed_badge(i),
                            self._ping_badge(i),
                            ft.Chip(
                                label=ft.Text(proto.upper(), size=10),
                                bgcolor=ft.Colors.with_opacity(0.18, ACCENT),
                                visible=info["connectable"],
                                padding=ft.Padding.symmetric(horizontal=4),
                            ),
                            ft.IconButton(
                                ft.Icons.DELETE_OUTLINE,
                                icon_size=16,
                                tooltip="حذف کانفیگ",
                                on_click=lambda e, idx=i: self._delete_server(idx),
                            ),
                        ],
                        spacing=10,
                    ),
                    on_click=lambda e, idx=i: self._select_server(idx),
                    bgcolor=BG_CARD_SELECTED if selected else BG_CARD,
                    border_radius=12,
                    padding=ft.Padding.symmetric(horizontal=14, vertical=10),
                )
            )
        self._update_hero()
        self.page.update()

    def _select_server(self, index: int) -> None:
        self.selected_index = index
        self._render_servers()
        if 0 <= index < len(self.servers):
            self.settings.selected_index = index
            self.settings.selected_name = str(self.servers[index].get("name") or "")
            self.settings_store.save()

    def _delete_server(self, index: int) -> None:
        if not 0 <= index < len(self.servers):
            return
        self._cancel_speed_test()
        self._cancel_ping_test()
        server = self.servers[index]
        info = describe_server(server)
        label = info["name"] or "بدون نام"

        self.servers = self.servers[:index] + self.servers[index + 1:]
        self.ping_ms = self._drop_index(self.ping_ms, index)
        self.speed_mbps = self._drop_index(self.speed_mbps, index)
        if self.selected_index == index:
            self.selected_index = None
        elif self.selected_index is not None and self.selected_index > index:
            self.selected_index -= 1

        persisted = False
        key = server.get("_source_uri") or server.get("_source_key")
        if key and self.group_sub_id:
            sub = self.store.get(self.group_sub_id)
            if sub is not None:
                excluded = (
                    list(sub.extra.get("excluded") or [])
                    if isinstance(sub.extra, dict)
                    else []
                )
                if key not in excluded:
                    excluded.append(key)
                sub.extra["excluded"] = excluded
                self.store.save()
                persisted = True
                if server.get("_source_uri"):
                    self.uris = [uri for uri in self.uris if uri != server["_source_uri"]]

        self.extract_button.disabled = not self.servers
        self.ping_button.disabled = not self.servers
        self.speed_button.disabled = not self.servers
        self.settings.selected_index = self.selected_index
        self.settings.selected_name = (
            str(self.servers[self.selected_index].get("name") or "")
            if self.selected_index is not None and self.selected_index < len(self.servers)
            else ""
        )
        self.settings_store.save()
        self._render_servers()
        self._render_uris()
        suffix = " — از هدر ساب قابل بازگردانی است" if persisted else " — فقط از این لیست"
        self._set_status("idle", f"«{label}» حذف شد{suffix}")

    # ----------------------------------------------------------- real ping
    def _cancel_ping_test(self) -> None:
        if self._ping_cancel is not None:
            self._ping_cancel.set()

    def _on_ping_all(self, e=None) -> None:
        if self._ping_running:
            self._cancel_ping_test()
            self._set_status("busy", "در حال لغو تست پینگ ...")
            return
        if not self.servers:
            return
        if self._speed_running:
            self._snack("تست سرعت در حال اجراست — اول آن را لغو کنید", error=True)
            return
        if self.connected or self.connecting:
            self._snack("برای پینگ واقعی، اول اتصال را قطع کنید", error=True)
            return
        self.page.run_thread(self._ping_all_flow)

    def _ping_all_flow(self) -> None:
        cancel = threading.Event()
        self._ping_cancel = cancel
        self._ping_running = True
        self.ping_ms = {}
        self.ping_button.content = "لغو تست"
        self.speed_button.disabled = True
        self.page.update()
        servers_snapshot = self.servers
        try:
            if not self.runner.core_ready():
                self._set_status("busy", "دانلود هسته xray برای پینگ واقعی ...")
                self.runner.download_core(progress=self._core_progress)
            total = len(self.servers)
            for index, server in enumerate(self.servers):
                if cancel.is_set() or self.servers is not servers_snapshot:
                    break
                info = describe_server(server)
                label = (info["name"] or "بدون نام")[:40]
                self._set_status("busy", f"پینگ واقعی {index + 1}/{total} — {label}")
                ms: Optional[float] = None
                if info["connectable"]:
                    try:
                        self.runner.stop()
                        self.runner.start(server)
                        samples: List[float] = []
                        for _ in range(3):
                            if cancel.is_set():
                                raise ConnectCancelled()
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
                    except ConnectCancelled:
                        pass
                    except Exception:  # noqa: BLE001 — a dead config is just "no ping"
                        ms = None
                    finally:
                        self.runner.stop()
                if self.servers is not servers_snapshot:
                    break
                self.ping_ms[index] = ms
                self._render_servers()
        finally:
            self.runner.stop()
            self._ping_running = False
            self._ping_cancel = None
            self.ping_button.content = "پینگ واقعی"
            self.ping_button.disabled = not self.servers
            self.speed_button.disabled = not self.servers
            if cancel.is_set():
                self._set_status("idle", "تست پینگ لغو شد")
            else:
                tested = [v for v in self.ping_ms.values() if v is not None]
                if tested:
                    self._set_status(
                        "idle",
                        f"پینگ واقعی — {len(tested)} از {len(self.servers)} کانفیگ پاسخ داد",
                    )
                else:
                    self._set_status("error", "هیچ کانفیگی در تست پینگ واقعی پاسخ نداد")
            self._render_servers()

    # ---------------------------------------------------------- speed test
    def _cancel_speed_test(self) -> None:
        if self._speed_cancel is not None:
            self._speed_cancel.set()

    def _on_speed_all(self, e=None) -> None:
        if self._speed_running:
            self._cancel_speed_test()
            self._set_status("busy", "در حال لغو تست سرعت ...")
            return
        if not self.servers or self._ping_running:
            if self._ping_running:
                self._snack("تست پینگ در حال اجراست — اول آن را لغو کنید", error=True)
            return
        if self.connected or self.connecting:
            self._snack("برای تست سرعت، اول اتصال را قطع کنید", error=True)
            return
        self.page.run_thread(self._speed_all_flow)

    def _speed_all_flow(self) -> None:
        cancel = threading.Event()
        self._speed_cancel = cancel
        self._speed_running = True
        self.speed_mbps = {}
        self.speed_button.content = "لغو تست"
        self.ping_button.disabled = True
        self.page.update()
        servers_snapshot = self.servers
        try:
            if not self.runner.core_ready():
                self._set_status("busy", "دانلود هسته xray برای تست سرعت ...")
                self.runner.download_core(progress=self._core_progress)
            total = len(self.servers)
            for index, server in enumerate(self.servers):
                if cancel.is_set() or self.servers is not servers_snapshot:
                    break
                info = describe_server(server)
                label = (info["name"] or "بدون نام")[:40]
                self._set_status("busy", f"تست سرعت {index + 1}/{total} — {label}")
                mbps: Optional[float] = None
                if info["connectable"]:
                    try:
                        self.runner.stop()
                        self.runner.start(server)
                        reached = False
                        for _ in range(2):
                            if cancel.is_set():
                                raise ConnectCancelled()
                            if self.runner.health_check(timeout=3.0) is not None:
                                reached = True
                                break
                            if not self.runner.is_alive():
                                break
                            time.sleep(0.25)
                        if reached:
                            mbps = XrayRunner.download_speed(duration=2.5, cancel=cancel)
                    except ConnectCancelled:
                        pass
                    except Exception:  # noqa: BLE001 — a dead config is just "no speed"
                        mbps = None
                    finally:
                        self.runner.stop()
                if self.servers is not servers_snapshot:
                    break
                self.speed_mbps[index] = mbps
                self._render_servers()
        finally:
            self.runner.stop()
            self._speed_running = False
            self._speed_cancel = None
            self.speed_button.content = "تست سرعت"
            self.speed_button.disabled = not self.servers
            self.ping_button.disabled = not self.servers
            if cancel.is_set():
                self._set_status("idle", "تست سرعت لغو شد")
            else:
                tested = [v for v in self.speed_mbps.values() if v]
                if tested:
                    self._set_status(
                        "idle", f"تست سرعت تمام شد — بهترین: {max(tested):.1f} Mb/s"
                    )
                else:
                    self._set_status("idle", "تست سرعت تمام شد — هیچ کانفیگی سرعت نداد")
            self.page.update()

    def _on_sort_change(self, e=None) -> None:
        self._sort_key = self.sort_dropdown.value or "default"
        self.settings.sort_key = self._sort_key
        self.settings_store.save()
        self._render_servers()

    # ------------------------------------------------------------ connect
    def _apply_button_state(self) -> None:
        if self.connecting:
            self.power_icon.name = ft.Icons.CLOSE
            self.power_icon.color = STATUS_COLORS["busy"]
            self.power_circle.border = ft.Border.all(2, STATUS_COLORS["busy"])
            self.power_circle.shadow = ft.BoxShadow(
                blur_radius=18, spread_radius=1,
                color=ft.Colors.with_opacity(0.25, STATUS_COLORS["busy"]),
            )
            self.power_ring.visible = True
            self.hero_card.border = ft.Border.all(1, ft.Colors.with_opacity(0.35, STATUS_COLORS["busy"]))
        elif self.connected:
            self.power_icon.name = ft.Icons.POWER_SETTINGS_NEW
            self.power_icon.color = ACCENT
            self.power_circle.border = ft.Border.all(2, ACCENT)
            self.power_circle.shadow = ft.BoxShadow(
                blur_radius=26, spread_radius=2,
                color=ft.Colors.with_opacity(0.35, ACCENT),
            )
            self.power_ring.visible = False
            self.hero_card.border = ft.Border.all(1, ft.Colors.with_opacity(0.4, ACCENT))
        else:
            self.power_icon.name = ft.Icons.POWER_SETTINGS_NEW
            self.power_icon.color = MUTED
            self.power_circle.border = ft.Border.all(2, ft.Colors.with_opacity(0.45, MUTED))
            self.power_circle.shadow = ft.BoxShadow(
                blur_radius=0, spread_radius=0, color=ft.Colors.TRANSPARENT
            )
            self.power_ring.visible = False
            self.hero_card.border = ft.Border.all(1, ft.Colors.with_opacity(0.22, MUTED))

    def _on_connect_click(self, e=None) -> None:
        if self.connecting:
            # the dial doubles as the cancel button while connecting
            if self._cancel_event is not None:
                self._cancel_event.set()
                self._set_status("busy", "در حال لغو ...")
            return
        if self.connected:
            self._disconnect("اتصال قطع شد")
            return
        if self._speed_running:
            self._snack("تست سرعت در حال اجراست — اول آن را لغو کنید", error=True)
            return
        if self._ping_running:
            self._snack("تست پینگ در حال اجراست — اول آن را لغو کنید", error=True)
            return
        if not self.servers:
            self._snack("اول یک فایل npvt یا npvs انتخاب کنید", error=True)
            return
        if self.selected_index is None:
            self._snack("یک کانفیگ از لیست انتخاب کنید", error=True)
            return
        self.page.run_thread(self._connect_flow)

    def _connect_flow(self) -> None:
        server = self.servers[self.selected_index]
        cancel = threading.Event()
        self._cancel_event = cancel
        self.connecting = True
        try:
            self._apply_button_state()
            self._show_steps()
            self._set_status("busy", "در حال اتصال ...")

            def core_progress(frac: float, msg: str) -> None:
                if cancel.is_set():
                    raise ConnectCancelled()
                self._core_progress(frac, msg)

            try:
                self.runner.stop()
            except Exception:
                pass

            # step 0: core
            self._set_step(0, 1)
            if not self.runner.core_ready():
                self._set_status("busy", "دانلود هسته xray (فقط بار اول) ...")
                self.runner.download_core(progress=core_progress)
            self._set_step(0, 2)

            if cancel.is_set():
                raise ConnectCancelled()
            # step 1: config + launch
            self._set_step(1, 1)
            self._set_status("busy", "آماده‌سازی کانفیگ ...")
            self._set_step(1, 2)
            self._set_step(2, 1)
            self._set_status("busy", "اجرای هسته ...")
            self.runner.start(server)
            self._set_step(2, 2)

            # step 3: tunnel test
            self._set_step(3, 1)
            ping = None
            for attempt in range(8):
                if cancel.is_set():
                    raise ConnectCancelled()
                self._set_status(
                    "busy", f"تست تونل — تلاش {attempt + 1} از ۸ ..."
                )
                ping = self.runner.health_check(timeout=2.5)
                if ping is not None:
                    break
                if not self.runner.is_alive():
                    break
                time.sleep(0.5)

            if ping is None:
                log = self.runner.last_log(6)
                self.runner.stop()
                if "failed to start" in log.lower():
                    raise ValueError(f"اجرای xray شکست خورد:\n{log}")
                raise ValueError(
                    "سرور جواب نداد (کانفیگ ممکن است مرده یا فیلتر شده باشد).\n"
                    + (f"log:\n{log}" if log else "جزئیات بیشتری موجود نیست.")
                )
            self._set_step(3, 2)

            # step 4: system proxy
            self._set_step(4, 1)
            self._set_status("busy", "تنظیم پروکسی سیستم ...")
            self.winproxy.enable()
            self._set_step(4, 2)
            self.connected = True
            info = describe_server(server)
            # LRM keeps the mixed Persian/numeric status from bidi-scrambling
            self._set_status(
                "connected",
                f"متصل ✓\u200e — {ping} ms · {info['protocol']} {info['address']}:{info['port']}",
            )
            self._hide_steps()
            self._start_traffic_monitor()
        except ConnectCancelled:
            self.runner.stop()
            self._stop_traffic_monitor()
            self.connected = False
            self._hide_steps()
            self._set_status("idle", "اتصال لغو شد")
        except Exception as err:  # noqa: BLE001 — surfaced in the status bar
            self.runner.stop()
            self._stop_traffic_monitor()
            self.winproxy.disable()
            self.connected = False
            if self._current_step >= 0:
                self._set_step(self._current_step, 3)
            self._set_status("error", f"خطا در اتصال: {err}")
        finally:
            self.connecting = False
            self._cancel_event = None
            self._apply_button_state()
            self.page.update()

    def _core_progress(self, frac: float, msg: str) -> None:
        self._set_status("busy", f"هسته xray · {msg} ({int(frac * 100)}%)")

    def _disconnect(self, message: str) -> None:
        self._stop_traffic_monitor()
        self.runner.stop()
        self.winproxy.disable()
        self.connected = False
        self._apply_button_state()
        self._set_status("idle", message)
        self.page.update()

    # ------------------------------------------------------------ convert
    async def _on_extract(self, e=None) -> None:
        if not self.servers:
            return

        def compute() -> List[str]:
            return servers_to_uris(self.servers)

        self.uris = await asyncio.to_thread(compute)
        if not self.uris:
            self._snack("کانفیگ قابل تبدیلی پیدا نشد", error=True)
            return
        self._render_uris()
        saved_path = await self.save_picker.save_file(
            dialog_title="ذخیره کانفیگ‌ها",
            file_name=(Path(self.loaded_name).stem if self.loaded_name else "configs") + ".txt",
            src_bytes=("\n".join(self.uris) + "\n").encode("utf-8"),
        )
        if saved_path:
            self._snack(f"{len(self.uris)} کانفیگ ذخیره شد: {Path(saved_path).name}")

    def _render_uris(self) -> None:
        counts: Dict[str, int] = {}
        for uri in self.uris:
            scheme = uri.split("://", 1)[0]
            counts[scheme] = counts.get(scheme, 0) + 1
        summary = "  ·  ".join(f"{n}× {s}://" for s, n in counts.items())
        self.convert_summary.value = (
            f"{len(self.uris)} کانفیگ قابل تبدیل — {summary}"
            if self.uris else ""
        )
        self.copy_all_button.disabled = not self.uris
        self.copy_all_button.action = (
            ft.CopyToClipboard("\n".join(self.uris)) if self.uris else None
        )
        self.uris_view.visible = bool(self.uris)
        self.uris_view.controls = [
            ft.Container(
                content=ft.Row(
                    [
                        ft.Icon(
                            PROTOCOL_ICONS.get(uri.split("://")[0], ft.Icons.LINK),
                            size=16,
                            color=ACCENT,
                        ),
                        ft.Text(
                            uri,
                            size=11.5,
                            font_family="Consolas",
                            color=MUTED,
                            max_lines=1,
                            overflow=ft.TextOverflow.ELLIPSIS,
                            expand=True,
                        ),
                        ft.IconButton(
                            icon=ft.Icons.CONTENT_COPY,
                            icon_size=16,
                            tooltip="کپی",
                            action=ft.CopyToClipboard(uri),
                        ),
                    ],
                    spacing=8,
                ),
                bgcolor=BG_CARD,
                border_radius=10,
                padding=ft.Padding.symmetric(horizontal=12, vertical=4),
            )
            for uri in self.uris[:100]
        ]
        self.page.update()

    # --------------------------------------------------------- subscriptions
    def _run_sub_task(self, start_msg: str, job) -> None:
        self.sub_status.value = start_msg
        self.sub_status.color = MUTED
        self.page.update()

        def work() -> None:
            try:
                message = job()
            except (SubscriptionError, NpvsError) as err:
                self._restoring = False
                self._pending_select = None
                self.sub_status.value = f"خطا: {err}"
                self.sub_status.color = STATUS_COLORS["error"]
            except Exception as err:  # noqa: BLE001 — surfaced in the status line
                self._restoring = False
                self._pending_select = None
                self.sub_status.value = f"خطا: {err}"
                self.sub_status.color = STATUS_COLORS["error"]
            else:
                self.sub_status.value = message or ""
                self.sub_status.color = MUTED
            finally:
                self._render_subs()

        self.page.run_thread(work)

    def _sub_card(self, sub: Subscription) -> ft.Control:
        stamp = (
            time.strftime("%Y-%m-%d %H:%M", time.localtime(sub.refreshed_at))
            if sub.refreshed_at else "—"
        )
        meta = f"{sub.format or '?'}  ·  {sub.total} کانفیگ  ·  {stamp}"
        meta += "  ·  لینک" if sub.kind == "url" else "  ·  فایل"
        lines = [
            ft.Text(
                sub.name or "ساب",
                size=14,
                weight=ft.FontWeight.W_600,
                max_lines=1,
                overflow=ft.TextOverflow.ELLIPSIS,
            ),
            ft.Text(meta, size=12, color=MUTED),
        ]
        if sub.error:
            lines.append(
                ft.Text(
                    sub.error,
                    size=11.5,
                    color=STATUS_COLORS["error"],
                    max_lines=2,
                    overflow=ft.TextOverflow.ELLIPSIS,
                )
            )
        return ft.Container(
            content=ft.Row(
                [
                    ft.Icon(
                        ft.Icons.RSS_FEED if sub.ok else ft.Icons.ERROR_OUTLINE,
                        size=20,
                        color=ACCENT if sub.ok else STATUS_COLORS["error"],
                    ),
                    ft.Column(lines, spacing=2, expand=True),
                    ft.IconButton(
                        ft.Icons.REFRESH,
                        icon_size=18,
                        tooltip="رفرش",
                        on_click=lambda e, s=sub: self._on_sub_refresh(s),
                    ),
                    ft.IconButton(
                        ft.Icons.VPN_KEY,
                        icon_size=18,
                        tooltip="بارگذاری در اتصال",
                        disabled=not sub.total,
                        on_click=lambda e, s=sub: self._on_sub_load(s),
                    ),
                    ft.IconButton(
                        ft.Icons.DELETE_OUTLINE,
                        icon_size=18,
                        tooltip="حذف",
                        on_click=lambda e, s=sub: self._on_sub_remove(s),
                    ),
                ],
                spacing=10,
            ),
            bgcolor=BG_CARD,
            border_radius=12,
            padding=ft.Padding.symmetric(horizontal=14, vertical=8),
        )

    def _render_subs(self) -> None:
        self.subs_view.controls.clear()
        if not self.store.subs:
            self.subs_view.controls.append(
                ft.Container(
                    content=ft.Text(
                        "هنوز سابی اضافه نشده — یک لینک یا فایل .npvs اضافه کنید",
                        color=MUTED,
                        size=13,
                    ),
                    padding=12,
                )
            )
        else:
            for sub in self.store.subs:
                self.subs_view.controls.append(self._sub_card(sub))
        self.page.update()

    def _add_sub_source(self, source: str) -> None:
        passphrase = (self.sub_pass.value or "").strip()

        def job() -> str:
            sub = self.store.add(source, passphrase=passphrase)
            self.sub_url.value = ""
            return f"ساب «{sub.name}» اضافه شد — {sub.total} کانفیگ"

        self._run_sub_task("در حال افزودن ساب ...", job)

    def _on_sub_add(self, e=None) -> None:
        source = (self.sub_url.value or "").strip()
        if not source:
            self._snack("آدرس ساب یا مسیر فایل را وارد کنید", error=True)
            return
        self._add_sub_source(source)

    async def _pick_sub_file(self, e=None) -> None:
        files = await self.sub_file_picker.pick_files(
            dialog_title="انتخاب فایل ساب",
            file_type=ft.FilePickerFileType.CUSTOM,
            allowed_extensions=["npvt", "npvs", "txt", "json"],
            allow_multiple=False,
        )
        if files:
            self._add_sub_source(files[0].path)

    def _on_sub_refresh(self, sub: Subscription) -> None:
        self._cancel_speed_test()
        self._cancel_ping_test()

        def job() -> str:
            self.store.refresh(sub)
            self.store.save()
            if self.group_sub_id == sub.id:
                combined, uris, errors = self._apply_sub_outputs(sub)
                if combined:
                    self.tabs.selected_index = 1
                    return f"«{sub.name}» رفرش شد — {len(combined)} کانفیگ"
                if uris:
                    return f"«{sub.name}» رفرش شد — {len(uris)} لینک (تبدیل‌نشده)"
            return f"«{sub.name}» رفرش شد — {sub.total} کانفیگ"

        self._run_sub_task(f"در حال رفرش «{sub.name}» ...", job)

    def _on_sub_refresh_all(self, e=None) -> None:
        if not self.store.subs:
            return
        self._cancel_speed_test()
        self._cancel_ping_test()

        def job() -> str:
            ok, problems = self.store.refresh_all()
            if self.group_sub_id:
                active = self.store.get(self.group_sub_id)
                if active is not None and not active.error:
                    combined, uris, errors = self._apply_sub_outputs(active)
                    if combined:
                        self.tabs.selected_index = 1
            text = f"رفرش {ok}/{len(self.store.subs)} ساب"
            if problems:
                text += f" — {problems[0]}"
            return text

        self._run_sub_task("در حال رفرش همه ساب‌ها ...", job)

    def _on_sub_remove(self, sub: Subscription) -> None:
        self.store.remove(sub.id)
        self.sub_status.value = f"«{sub.name}» حذف شد"
        self.sub_status.color = MUTED
        self._render_subs()

    @staticmethod
    def _server_key(server: Dict[str, Any]) -> str:
        info = describe_server(server)
        return "|".join(
            [
                str(server.get("name") or info["name"]),
                str(info["address"]),
                str(info["port"]),
                str(info["protocol"]),
            ]
        )

    @staticmethod
    def _drop_index(
        mapping: Dict[int, Any], index: int
    ) -> Dict[int, Any]:
        return {
            (i if i < index else i - 1): value
            for i, value in mapping.items()
            if i != index
        }

    def _apply_sub_outputs(
        self, sub: Subscription
    ) -> Tuple[List[Dict[str, Any]], List[str], List[str]]:
        servers, uris = self.store.outputs(sub)
        excluded = set(sub.extra.get("excluded") or []) if isinstance(sub.extra, dict) else set()

        kept_servers: List[Dict[str, Any]] = []
        for item in servers:
            key = self._server_key(item)
            if key in excluded:
                continue
            entry = dict(item)
            entry["_source_key"] = key
            kept_servers.append(entry)

        kept_uris = [uri for uri in uris if uri not in excluded]
        converted, errors = uris_to_servers(kept_uris)
        combined = kept_servers + converted

        previous_name = ""
        if self.selected_index is not None and 0 <= self.selected_index < len(self.servers):
            previous_name = str(self.servers[self.selected_index].get("name") or "")

        self.servers = combined
        self.uris = kept_uris
        self.ping_ms = {}
        self.speed_mbps = {}
        self.selected_index = None
        if previous_name:
            for index, item in enumerate(combined):
                if str(item.get("name") or "") == previous_name:
                    self.selected_index = index
                    break

        self.group_title = sub.name if combined else None
        self.group_sub_id = sub.id
        self.group_collapsed = False
        self.loaded_name = sub.name
        self.file_label.value = (
            f"{sub.name}  ·  {len(combined)} کانفیگ"
            if combined
            else f"{sub.name}  ·  فقط لینک"
        )
        self.file_label.color = None
        self.extract_button.disabled = not combined
        self.ping_button.disabled = not combined
        self.speed_button.disabled = not combined
        self._render_servers()
        self._render_uris()
        return combined, uris, errors

    def _on_sub_load(self, sub: Subscription) -> None:
        self._cancel_speed_test()
        self._cancel_ping_test()

        def job() -> str:
            combined, uris, errors = self._apply_sub_outputs(sub)
            skipped = f" — {len(errors)} لینک پشتیبانی نشد" if errors else ""
            if combined:
                self.tabs.selected_index = 1
                self._set_status("idle", "ساب بارگذاری شد — یک کانفیگ انتخاب کنید")
                self.settings.passphrase = ""
                self._remember_source("sub", sub.id, sub.name)
                if self._restoring:
                    self._restoring = False
                    self.tabs.selected_index = 0
                    self._apply_pending_selection()
                else:
                    self._pending_select = None
                return f"«{sub.name}» بارگذاری شد — {len(combined)} کانفیگ{skipped}"
            if uris:
                self.tabs.selected_index = 2
                self._set_status("idle", "این ساب فقط لینک دارد — در تب تبدیل ذخیره کنید")
                self.settings.passphrase = ""
                self._remember_source("sub", sub.id, sub.name)
                if self._restoring:
                    self._restoring = False
                    self._pending_select = None
                return f"{len(uris)} لینک بارگذاری شد{skipped}"
            return "کانفیگی در کش این ساب نیست — اول رفرش کنید"

        self._run_sub_task("در حال بارگذاری ساب ...", job)

    # ------------------------------------------------------------- cleanup
    def _on_window_event(self, e) -> None:
        if getattr(e, "type", None) == ft.WindowEventType.CLOSE:
            self._cleanup()
            self.page.window.destroy()

    def _on_disconnect(self, e=None) -> None:
        self._cleanup()

    def _cleanup(self) -> None:
        self._cancel_speed_test()
        self._cancel_ping_test()
        self._stop_traffic_monitor()
        try:
            self.settings_store.save()
        except Exception:
            pass
        try:
            self.runner.stop()
        except Exception:
            pass
        try:
            self.winproxy.disable()
        except Exception:
            pass


def run(web: bool = False, preload: Optional[Path] = None, port: int = 8555) -> None:
    async def main(page: ft.Page) -> None:
        page.title = "NPV → VLESS"
        try:
            App(page, preload_file=preload)
        except Exception:
            # never leave the desktop window hanging on the "Working" splash
            traceback.print_exc()
            page.add(
                ft.Container(
                    content=ft.Column(
                        [
                            ft.Icon(ft.Icons.ERROR, color=ft.Colors.RED_400, size=40),
                            ft.Text(
                                "خطا در اجرای برنامه — جزئیات در کنسول",
                                size=15,
                                weight=ft.FontWeight.BOLD,
                            ),
                            ft.Text(
                                traceback.format_exc(limit=3),
                                size=10,
                                font_family="Consolas",
                                color=MUTED,
                            ),
                        ],
                        spacing=12,
                    ),
                    padding=30,
                )
            )

    if preload is not None and not preload.is_file():
        print(f"error: preload file not found: {preload}", sys.stderr)
        sys.exit(1)

    ft.run(
        main,
        view=ft.AppView.WEB_BROWSER if web else ft.AppView.FLET_APP,
        assets_dir=str(ASSETS_DIR),
        # desktop mode must pick a random free port — a hardcoded port collides
        # with other instances (or the debug web server) and hangs the window
        port=port if web else 0,
    )

