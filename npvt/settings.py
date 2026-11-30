"""User-scoped persistence for the GUI.

Settings live in ``%APPDATA%\\NPV2VLESS`` on Windows (override with the
``NPV2VLESS_HOME`` environment variable) so they survive app restarts,
reinstalls and PyInstaller rebuilds.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Optional

APP_NAME = "NPV2VLESS"
SETTINGS_NAME = "settings.json"
SORT_KEYS = ("default", "speed", "ping", "name")


def user_data_dir() -> Path:
    """Directory that holds mutable user data (settings, subscriptions)."""

    override = os.environ.get("NPV2VLESS_HOME")
    if override:
        return Path(override)
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / APP_NAME
    return Path.home() / f".{APP_NAME.lower()}"


@dataclass
class AppSettings:
    last_kind: str = ""  # "file" | "sub" | ""
    last_source: str = ""  # file path or subscription id
    last_name: str = ""
    passphrase: str = ""
    selected_index: Optional[int] = None
    selected_name: str = ""
    sort_key: str = "default"


class SettingsStore:
    """JSON-backed app settings rooted in the user data directory."""

    def __init__(self, root: Optional[Path] = None) -> None:
        self.root = Path(root) if root else user_data_dir()
        self.path = self.root / SETTINGS_NAME
        self.settings = AppSettings()
        self.load()

    def load(self) -> None:
        self.settings = AppSettings()
        if not self.path.is_file():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(raw, dict):
            return
        known = {f.name for f in fields(AppSettings)}
        data = {k: v for k, v in raw.items() if k in known}
        index = data.get("selected_index")
        if not (isinstance(index, int) and not isinstance(index, bool) and index >= 0):
            data["selected_index"] = None
        if data.get("sort_key") not in SORT_KEYS:
            data["sort_key"] = "default"
        for key in ("last_kind", "last_source", "last_name", "passphrase", "selected_name"):
            if not isinstance(data.get(key, ""), str):
                data[key] = ""
        self.settings = AppSettings(**data)

    def save(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps(asdict(self.settings), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def clear_last(self) -> None:
        self.settings.last_kind = ""
        self.settings.last_source = ""
        self.settings.last_name = ""
        self.settings.passphrase = ""
        self.settings.selected_index = None
        self.settings.selected_name = ""
        self.save()
