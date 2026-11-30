#!/usr/bin/env python3
"""Non-interactive self-test for the decoder and GUI engine layer.

Verifies, in order:
  0. npvs inline decoders; fixture-based checks when tests/fixtures exists
  1. npvt decryption + descriptions (skipped when test.npvt is absent)
  2. runtime config injection (socks/http inbounds)
  3. xray core download (skipped if core/xray.exe already exists)
  4. real xray start + end-to-end health check through the tunnel, then stop
  5. Windows system proxy enable/disable cycle with state restore

Run:  python selftest.py [--no-download] [--no-connect]
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gui.engine import HTTP_PORT, SOCKS_PORT, WindowsProxy, XrayRunner, describe_server
from npvt import (
    SettingsStore,
    SubscriptionStore,
    WBAESCTR,
    WhiteboxTables,
    decode_payload,
    import_config,
    uris_to_servers,
    user_data_dir,
)

TABLES = Path(__file__).resolve().parent / "tables.json"
SAMPLE = Path(__file__).resolve().parent / "test.npvt"
OPEN_EXPORT = Path(__file__).resolve().parent / "test.npvs"
FIXTURES = Path(__file__).resolve().parent / "tests" / "fixtures"

NPVS_CASES = (
    ("synthetic-v1-app-v1.npvs", ""),
    ("synthetic-v1-app-v2.npvs", ""),
    ("synthetic-v1-pass.npvs", "synthetic password"),
    ("synthetic-v5-app.npvs", ""),
    ("synthetic-v5-pass.npvs", "رمز آزمایشی 123"),
)


def step(title: str) -> None:
    print(f"\n=== {title} ===")


def check_npvs() -> None:
    """Decode vectors, fixtures and a subscription store round-trip."""
    from npvt.npvs_gen2_wb import app_key_a16
    from npvt.npvs_wb import NpvsWhitebox

    step("0) npvs decoders")

    if FIXTURES.is_dir():
        gen2_vectors = json.loads((FIXTURES / "gen2-vectors.json").read_text(encoding="utf-8"))
        for salt_hex, expected in gen2_vectors:
            assert app_key_a16(bytes.fromhex(salt_hex)).hex() == expected, salt_hex
        print(f"gen2 a16 vectors: {len(gen2_vectors)} ok")

        whitebox = NpvsWhitebox()
        ctr_vectors = json.loads((FIXTURES / "ctr-vectors.json").read_text(encoding="utf-8"))
        checked = 0
        for vector in ctr_vectors:
            if vector["variant"] == "npvt":
                continue
            variant = 0 if vector["variant"] == "v1" else 1
            got = whitebox.ctr(
                bytes.fromhex(vector["nonce"]), bytes.fromhex(vector["input"]), variant
            ).hex()
            assert got == vector["output"], vector
            checked += 1
        print(f"npvs ctr vectors: {checked} ok")

        for name, password in NPVS_CASES:
            payload = decode_payload((FIXTURES / name).read_bytes(), password)
            expected = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
            assert payload.raw_configs == expected, name
            assert len(payload.servers) == len(expected), name
        print("npvs fixtures: 5 ok")

        try:
            decode_payload((FIXTURES / "synthetic-v5-pass.npvs").read_bytes(), "definitely-wrong")
        except Exception:
            print("wrong passphrase rejected ok")
        else:
            raise AssertionError("wrong passphrase was accepted")

        with tempfile.TemporaryDirectory() as tmp:
            store = SubscriptionStore(Path(tmp))
            sub = store.add(
                str(FIXTURES / "synthetic-v5-pass.npvs"),
                name="selftest",
                passphrase="رمز آزمایشی 123",
            )
            assert sub.total == 5 and not sub.error, sub
            servers, uris = store.outputs(sub)
            assert len(servers) == 5 and not uris
            sub.extra["excluded"] = ["unit-test-key"]
            ok, problems = store.refresh_all()
            assert ok == 1 and not problems, problems
            assert sub.extra.get("excluded") == ["unit-test-key"], sub.extra
            assert store.remove(sub.id) and not store.subs
        print("subscription store round-trip ok")
    else:
        print(f"fixtures not found at {FIXTURES} — skipping fixture-based checks")

    sublist = base64.b64encode(
        b"vless://one@example.invalid:443?security=reality#a\n"
        b"vmess://two\n"
        b"trojan://three@example.invalid:443#c\n"
    )
    payload = decode_payload(sublist)
    assert payload.format == "uris" and len(payload.uris) == 3, payload
    print("base64 subscription list: 3 uris ok")

    vmess_obj = {
        "v": "2",
        "ps": "vmess ws",
        "add": "vm.example.invalid",
        "port": "443",
        "id": "11111111-2222-3333-4444-555555555555",
        "aid": "0",
        "scy": "auto",
        "net": "ws",
        "type": "none",
        "host": "cdn.example.invalid",
        "path": "/ws",
        "tls": "tls",
        "sni": "cdn.example.invalid",
    }
    vmess_uri = "vmess://" + base64.b64encode(
        json.dumps(vmess_obj).encode("utf-8")
    ).decode("ascii")
    ss_userinfo = base64.b64encode(b"aes-256-gcm:pass").decode("ascii")
    ss_legacy = base64.b64encode(
        b"aes-256-gcm:pass@ss2.example.invalid:8388"
    ).decode("ascii")
    share_uris = [
        "vless://11111111-2222-3333-4444-555555555555@vl.example.invalid:443"
        "?encryption=none&security=tls&type=ws&host=cdn.example.invalid&path=%2Fws"
        "&sni=cdn.example.invalid#vless%20ws",
        "vless://11111111-2222-3333-4444-555555555555@reality.example.invalid:443"
        "?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com"
        "&fp=chrome&pbk=abc123&sid=01#vless%20reality",
        vmess_uri,
        "trojan://secret@tr.example.invalid:443?security=tls&type=ws&path=%2Fws"
        "&host=cdn.example.invalid#trojan%20test",
        f"ss://{ss_userinfo}@ss.example.invalid:8388#ss%20sip002",
        f"ss://{ss_legacy}#ss%20legacy",
        "hysteria2://nope@hy.example.invalid:443#unsupported",
    ]
    imported, import_errors = uris_to_servers(share_uris)
    assert len(imported) == 6 and len(import_errors) == 1, import_errors
    protocols = [json.loads(item["v2rayProfile"]["v2rayJson"])["outbounds"][0]["protocol"] for item in imported]
    assert protocols == ["vless", "vless", "vmess", "trojan", "shadowsocks", "shadowsocks"], protocols
    print("share URI import: 6 servers (1 unsupported skipped) ok")

    if OPEN_EXPORT.is_file():
        payload = decode_payload(OPEN_EXPORT.read_bytes())
        assert payload.format == "npvo1"
        assert len(payload.raw_configs) == 174
        print("test.npvs open export: 174 configs ok")
    else:
        print("test.npvs not present — skipping legacy export check")

    with tempfile.TemporaryDirectory() as tmp:
        previous = os.environ.get("NPV2VLESS_HOME")
        os.environ["NPV2VLESS_HOME"] = tmp
        try:
            assert user_data_dir() == Path(tmp)
            default_store = SubscriptionStore()
            assert default_store.root == Path(tmp) / "subs"
            legacy = Path(__file__).resolve().parent / "subs" / "subscriptions.json"
            if legacy.is_file():
                assert (Path(tmp) / "subs" / "subscriptions.json").is_file()

            settings = SettingsStore()
            settings.settings.last_kind = "file"
            settings.settings.last_source = str(SAMPLE)
            settings.settings.passphrase = "secret"
            settings.settings.selected_index = 3
            settings.settings.selected_name = "srv-3"
            settings.settings.sort_key = "speed"
            settings.save()

            reloaded = SettingsStore()
            assert reloaded.settings.selected_index == 3
            assert reloaded.settings.selected_name == "srv-3"
            assert reloaded.settings.sort_key == "speed"
            assert reloaded.settings.last_source == str(SAMPLE)
            reloaded.clear_last()
            assert SettingsStore().settings.last_kind == ""
        finally:
            if previous is None:
                os.environ.pop("NPV2VLESS_HOME", None)
            else:
                os.environ["NPV2VLESS_HOME"] = previous
    print("settings store + default paths ok")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-download", action="store_true")
    parser.add_argument("--no-connect", action="store_true")
    args = parser.parse_args()

    check_npvs()

    # 1. decrypt ------------------------------------------------------------
    step("1) decrypt test.npvt")
    servers = None
    if SAMPLE.is_file():
        config = import_config(SAMPLE.read_text(encoding="utf-8"), WBAESCTR(WhiteboxTables.from_file(str(TABLES))))
        servers = config.servers
        print(f"servers: {len(servers)}")
        for i, s in enumerate(servers):
            info = describe_server(s)
            print(f"  [{i}] {info['protocol']:11s} {info['address']}:{info['port']}  {info['network']}/{info['security']}")
        assert len(servers) == 6
        connectable = [i for i, s in enumerate(servers) if describe_server(s)["connectable"]]
        assert len(connectable) == 6
    else:
        print(f"{SAMPLE.name} not present — skipping personal sample decrypt")

    # 2. runtime config -------------------------------------------------------
    step("2) runtime config injection")
    runner = XrayRunner()
    if servers:
        selected = servers[0]
    else:
        dummy, errors = uris_to_servers([
            "vless://11111111-2222-3333-4444-555555555555@example.invalid:443"
            "?encryption=none&security=tls&sni=example.invalid#selftest"
        ])
        assert dummy and not errors, errors
        selected = dummy[0]
        print("using a synthetic server for the runtime config check")
    with tempfile.TemporaryDirectory() as tmp:
        cfg_path = runner.build_runtime_config(selected, Path(tmp) / "runtime.json")
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        tags = [ib["tag"] for ib in cfg["inbounds"]]
        ports = {ib["tag"]: ib["port"] for ib in cfg["inbounds"]}
        print(f"inbound tags: {tags}, ports: {ports}")
        assert tags == ["socks", "http"]
        assert ports["socks"] == SOCKS_PORT and ports["http"] == HTTP_PORT
        assert cfg["outbounds"][0]["tag"] == "proxy"
        print("outbounds preserved:", [o["tag"] for o in cfg["outbounds"]])

    # 3. core download ----------------------------------------------------------
    step("3) xray core")
    if XrayRunner.core_ready():
        print("core/xray.exe already present — skipping download")
    elif args.no_download:
        print("--no-download given — skipping (connect test will fail without a core)")
    else:
        t0 = time.monotonic()
        runner.download_core(progress=lambda f, m: print(f"  [{int(f*100):3d}%] {m}") if int(f * 100) % 20 == 0 else None)
        print(f"downloaded+extracted in {time.monotonic() - t0:.1f}s")
    if not XrayRunner.core_ready() and not args.no_download:
        print("ERROR: core still missing")
        return 1

    # 4. real tunnel ------------------------------------------------------------
    step("4) xray start + health check")
    if args.no_connect:
        print("--no-connect given — skipping")
    elif not XrayRunner.core_ready():
        print("no core — skipping")
    elif servers is None:
        print("no sample config — skipping tunnel test")
    else:
        runner.start(servers[0])
        print(f"xray pid={runner._proc.pid}")
        ping = None
        for _ in range(8):
            ping = runner.health_check()
            if ping is not None:
                break
            time.sleep(1)
        if ping is not None:
            print(f"tunnel OK — ping {ping} ms through 127.0.0.1:{HTTP_PORT}")
            stats = runner.traffic_stats()
            print(f"live stats (uplink, downlink bytes): {stats}")
            if stats is None:
                print("NOTE: stats API did not answer (live speed indicators unavailable)")
        else:
            print("tunnel FAILED — last log:")
            print(runner.last_log(8) or "  (empty)")
        runner.stop()
        time.sleep(0.5)
        print("stopped:", not runner.is_alive())
        if ping is None:
            print("NOTE: tunnel check failed (server may be offline from this network)")

    # 5. system proxy cycle --------------------------------------------------------
    step("5) Windows proxy cycle")
    if WindowsProxy.clean_stale():
        print("stale proxy from a previous crashed run disabled")
    before = WindowsProxy.current()
    print("before:", before)
    proxy = WindowsProxy()
    proxy.enable()
    during = WindowsProxy.current()
    print("during:", during)
    assert during[0] == 1 and f"127.0.0.1:{HTTP_PORT}" in during[1]
    time.sleep(0.3)
    proxy.disable()
    after = WindowsProxy.current()
    print("after (restored):", after)
    assert after == before, f"proxy state not restored: {before} -> {after}"
    print("proxy restored correctly")

    print("\nSELFTEST DONE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
