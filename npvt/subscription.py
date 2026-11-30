"""Hybrid subscription store: URL or local-file sources with refresh.

Every source is decoded through :func:`npvt.npvs.decode_payload`, so a
subscription may be a hosted ``.npvs`` / ``NPVO1`` export, a bare list of
share URIs, or a local file. Local exports that merely embed a stable
subscription URL are followed transparently: the embedded URL is
downloaded once and remembered as the refresh source.
"""

from __future__ import annotations

import json
import shutil
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .npvs import DecodedPayload, NpvsError, decode_payload
from .settings import user_data_dir

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ROOT = PROJECT_ROOT / "subs"
STORE_NAME = "subscriptions.json"
CACHE_NAME = "cache"

MAX_DOWNLOAD = 32 * 1024 * 1024
TIMEOUT = 25.0
USER_AGENT = "npv2vless/1.0"


class SubscriptionError(Exception):
    """Raised when a subscription cannot be added, fetched or decoded."""


def is_url(source: str) -> bool:
    return source.strip().lower().startswith(("http://", "https://"))


def fetch_bytes(source: str, timeout: float = TIMEOUT) -> bytes:
    """Download a URL or read a local file, with a size cap."""
    if is_url(source):
        request = urllib.request.Request(source, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = response.read(MAX_DOWNLOAD + 1)
        except urllib.error.HTTPError as e:
            raise SubscriptionError(f"HTTP {e.code} for {source}") from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise SubscriptionError(f"download failed: {e}") from e
        if len(data) > MAX_DOWNLOAD:
            raise SubscriptionError("payload too large")
        return data
    path = Path(source)
    try:
        return path.read_bytes()
    except OSError as e:
        raise SubscriptionError(f"cannot read file: {e}") from e


def _default_name(source: str) -> str:
    if is_url(source):
        stem = source.rstrip("/").rsplit("/", 1)[-1].split("?")[0]
    else:
        stem = Path(source).stem
    return stem or "subscription"


@dataclass
class Subscription:
    id: str
    name: str
    kind: str  # "url" | "file"
    source: str
    resolved_url: str = ""
    passphrase: str = ""
    format: str = ""
    server_count: int = 0
    uri_count: int = 0
    note: str = ""
    error: str = ""
    created_at: float = 0.0
    refreshed_at: float = 0.0
    cache_file: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return self.server_count + self.uri_count

    @property
    def ok(self) -> bool:
        return self.total > 0 and not self.error

    def refresh_source(self) -> str:
        return self.resolved_url or self.source


class SubscriptionStore:
    """JSON-backed subscription list rooted in the user data directory."""

    def __init__(self, root: Optional[Path] = None) -> None:
        if root is None:
            self.root = user_data_dir() / "subs"
            self._migrate_legacy()
        else:
            self.root = Path(root)
        self.store_path = self.root / STORE_NAME
        self.cache_dir = self.root / CACHE_NAME
        self.subs: List[Subscription] = []
        self.load()

    def _migrate_legacy(self) -> None:
        source = DEFAULT_ROOT
        if not (source / STORE_NAME).is_file():
            return
        try:
            if source.resolve() == self.root.resolve():
                return
        except OSError:
            pass
        if (self.root / STORE_NAME).is_file():
            return
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source / STORE_NAME, self.root / STORE_NAME)
            cache = source / CACHE_NAME
            if cache.is_dir():
                shutil.copytree(cache, self.root / CACHE_NAME, dirs_exist_ok=True)
        except OSError:
            pass

    # ------------------------------------------------------------- storage
    def load(self) -> None:
        self.subs = []
        if not self.store_path.is_file():
            return
        try:
            raw = json.loads(self.store_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        records = raw.get("subscriptions") if isinstance(raw, dict) else raw
        if not isinstance(records, list):
            return
        known = set(Subscription.__dataclass_fields__)
        for record in records:
            if isinstance(record, dict):
                self.subs.append(Subscription(**{k: v for k, v in record.items() if k in known}))

    def save(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        payload = {"version": 1, "subscriptions": [asdict(sub) for sub in self.subs]}
        self.store_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )

    # ----------------------------------------------------------- selection
    def get(self, key: str) -> Optional[Subscription]:
        for sub in self.subs:
            if sub.id == key or sub.name == key:
                return sub
        return None

    def remove(self, key: str) -> bool:
        sub = self.get(key)
        if sub is None:
            return False
        self.subs.remove(sub)
        cache = self._cache_path(sub)
        if cache.is_file():
            try:
                cache.unlink()
            except OSError:
                pass
        self.save()
        return True

    def _cache_path(self, sub: Subscription) -> Path:
        return self.cache_dir / f"{sub.id}.payload"

    # ------------------------------------------------------------- refresh
    def add(self, source: str, name: str = "", passphrase: str = "") -> Subscription:
        source = source.strip()
        if not source:
            raise SubscriptionError("empty subscription source")
        kind = "url" if is_url(source) else "file"
        sub = Subscription(
            id=uuid.uuid4().hex[:12],
            name=name.strip() or _default_name(source),
            kind=kind,
            source=source,
            resolved_url=source if kind == "url" else "",
            passphrase=passphrase,
            created_at=time.time(),
        )
        self.refresh(sub)
        self.subs.append(sub)
        self.save()
        return sub

    def refresh(self, sub: Subscription, passphrase: Optional[str] = None) -> Subscription:
        if passphrase is not None:
            sub.passphrase = passphrase
        try:
            payload, effective_url = self._resolve(sub)
        except SubscriptionError as e:
            sub.error = str(e)
            raise
        if effective_url and effective_url != sub.source:
            sub.resolved_url = effective_url
        self._apply(sub, payload)
        return sub

    def refresh_all(self) -> Tuple[int, List[str]]:
        ok = 0
        problems: List[str] = []
        for sub in self.subs:
            try:
                self.refresh(sub)
                ok += 1
            except SubscriptionError as e:
                sub.error = str(e)
                sub.refreshed_at = time.time()
                problems.append(f"{sub.name}: {e}")
        self.save()
        return ok, problems

    def _resolve(self, sub: Subscription) -> Tuple[DecodedPayload, str]:
        errors: List[str] = []
        sources: List[str] = [sub.refresh_source()]
        if sub.source not in sources:
            sources.append(sub.source)

        for source in sources:
            try:
                data = fetch_bytes(source)
                payload = decode_payload(data, sub.passphrase)
            except (SubscriptionError, NpvsError) as e:
                errors.append(f"{source}: {e}")
                continue
            if payload.config_count:
                self._write_cache(sub, data)
                return payload, source
            for url in payload.subscription_urls:
                try:
                    remote = fetch_bytes(url)
                    remote_payload = decode_payload(remote, sub.passphrase)
                except (SubscriptionError, NpvsError) as e:
                    errors.append(f"{url}: {e}")
                    continue
                if remote_payload.config_count:
                    self._write_cache(sub, remote)
                    return remote_payload, url
            errors.append(f"{source}: no configs")

        raise SubscriptionError("; ".join(errors) or "could not resolve subscription")

    def _write_cache(self, sub: Subscription, data: bytes) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        cache = self._cache_path(sub)
        cache.write_bytes(data)
        sub.cache_file = str(cache.relative_to(self.root))

    def _apply(self, sub: Subscription, payload: DecodedPayload) -> None:
        sub.format = payload.format
        sub.server_count = len(payload.servers)
        sub.uri_count = len(payload.uris)
        sub.note = " | ".join(payload.notes[:2])
        sub.error = ""
        sub.refreshed_at = time.time()
        excluded = sub.extra.get("excluded") if isinstance(sub.extra, dict) else None
        sub.extra = {"subscription_urls": payload.subscription_urls}
        if excluded:
            sub.extra["excluded"] = list(excluded)

    # -------------------------------------------------------------- output
    def outputs(self, sub: Subscription) -> Tuple[List[Dict[str, Any]], List[str]]:
        cache = self._cache_path(sub)
        if not cache.is_file():
            return [], []
        try:
            payload = decode_payload(cache.read_bytes(), sub.passphrase)
        except (OSError, NpvsError):
            return [], []
        return payload.servers, payload.uris

    def all_outputs(self) -> Tuple[List[Dict[str, Any]], List[str], List[str]]:
        servers: List[Dict[str, Any]] = []
        uris: List[str] = []
        problems: List[str] = []
        for sub in self.subs:
            if sub.error:
                problems.append(f"{sub.name}: {sub.error}")
                continue
            sub_servers, sub_uris = self.outputs(sub)
            servers.extend(sub_servers)
            uris.extend(sub_uris)
            if not sub_servers and not sub_uris:
                problems.append(f"{sub.name}: no configs in cache")
        return servers, uris, problems
