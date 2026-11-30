#!/usr/bin/env python3
"""npv2vless — extract standard VPN config URIs from NPV configs.

Inputs:
    .npvt            classic NPV Tunnel (NPVT1) container
    .npvs / NPVO1    open exports, passphrase exports, gen-2 (v5) exports
    URL              remote subscription in any of the above formats
    text / JSON      share URIs or a plain ``{"configs": [...]}`` export

Usage:
    python npv2vless.py input [-o out.txt] [--json [file]] [--pass PHRASE]
    python npv2vless.py sub add <url|file> [--name N] [--pass PHRASE]
    python npv2vless.py sub list
    python npv2vless.py sub refresh [id|all]
    python npv2vless.py sub remove <id>
    python npv2vless.py sub export [-o out.txt] [--json [file]]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

from npvt import (
    NpvtError,
    NpvsError,
    SubscriptionError,
    SubscriptionStore,
    WBAESCTR,
    WhiteboxTables,
    decode_payload,
    detect_format,
    servers_to_uris,
)

SCHEMES = ("vless", "vmess", "trojan", "ss", "socks", "http", "https")


def default_tables_path() -> Path:
    return Path(__file__).resolve().parent / "tables.json"


def count_schemes(uris: list) -> Counter:
    counts: Counter = Counter()
    for uri in uris:
        scheme = uri.split("://", 1)[0]
        counts[scheme] += 1
    return counts


def _read_input(source: str) -> bytes:
    if source.lower().startswith(("http://", "https://")):
        from npvt.subscription import fetch_bytes

        return fetch_bytes(source)
    return Path(source).read_bytes()


def _load_tables(path: Path):
    if not path.is_file():
        return None
    try:
        return WBAESCTR(WhiteboxTables.from_file(str(path)))
    except (OSError, ValueError, json.JSONDecodeError):
        return None


def _decode_any(data: bytes, passphrase: str, tables_path: Path):
    fmt = detect_format(data)
    tables = None
    if fmt in ("npvt1", "npvtsub1"):
        tables = _load_tables(tables_path)
        if tables is None:
            raise NpvsError(f"tables file not found: {tables_path}")
    return decode_payload(data, passphrase, wbaes=tables)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "sub":
        return sub_main(argv[1:])
    return convert_main(argv)


def convert_main(argv) -> int:
    parser = argparse.ArgumentParser(
        prog="npv2vless",
        description="Extract standard VPN config URIs from NPV configs.",
    )
    parser.add_argument("input", help="path or URL of the config file")
    parser.add_argument("-o", "--output", help="output text file (default: <input>.txt)")
    parser.add_argument(
        "--json",
        nargs="?",
        const="auto",
        metavar="FILE",
        help="also dump the decrypted raw JSON (default filename: <input>.json)",
    )
    parser.add_argument(
        "--pass",
        dest="passphrase",
        default="",
        metavar="PHRASE",
        help="passphrase for protected configs",
    )
    parser.add_argument(
        "--tables",
        default=str(default_tables_path()),
        help="path to the white-box tables JSON (default: tables.json next to this script)",
    )
    parser.add_argument("-q", "--quiet", action="store_true", help="suppress summary output")
    args = parser.parse_args(argv)

    source = args.input
    remote = source.lower().startswith(("http://", "https://"))
    input_path = Path(source)
    if not remote and not input_path.is_file():
        print(f"error: input file not found: {input_path}", file=sys.stderr)
        return 1

    stem = "config" if remote else input_path.stem
    output_path = Path(args.output) if args.output else (
        Path.cwd() / f"{stem}.txt"
    )
    json_path = (
        Path(args.json)
        if args.json and args.json != "auto"
        else Path.cwd() / f"{stem}.json"
        if args.json
        else None
    )

    try:
        data = _read_input(source)
    except (OSError, SubscriptionError) as e:
        print(f"error: cannot read input: {e}", file=sys.stderr)
        return 1

    try:
        payload = _decode_any(data, args.passphrase, Path(args.tables))
    except (NpvtError, NpvsError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    servers = payload.servers
    convert_uris = servers_to_uris(servers)
    uris = list(payload.uris) + convert_uris
    unsupported = len(servers) - len(convert_uris)

    if json_path:
        if payload.format in ("npvt1", "npvtsub1"):
            raw = {
                "version": payload.metadata.get("version", ""),
                "servers": payload.raw_configs,
                "setting": payload.metadata.get("setting", {}),
            }
        else:
            raw = {
                "format": payload.format,
                "configs": payload.raw_configs,
                "notes": payload.notes,
                "subscription_urls": payload.subscription_urls,
            }
        json_path.write_text(json.dumps(raw, ensure_ascii=False, indent=2), encoding="utf-8")

    output_path.write_text("\n".join(uris) + ("\n" if uris else ""), encoding="utf-8")

    if not args.quiet:
        if not uris:
            print("warning: no convertible configs found", file=sys.stderr)
        if unsupported > 0:
            print(
                f"note: {unsupported} config(s) skipped (unsupported type)",
                file=sys.stderr,
            )
        for note in payload.notes:
            if note and note not in ("wrong passphrase",):
                print(f"note: {note}", file=sys.stderr)
        counts = count_schemes(uris)
        summary = ", ".join(f"{n} {scheme}://" for scheme, n in counts.items()) or "nothing"
        print(f"format: {payload.format}")
        print(f"extracted {len(uris)} config(s): {summary}")
        print(f"output: {output_path}")
        if json_path:
            print(f"raw json: {json_path}")

    return 0 if uris else 3


def _fmt_time(ts: float) -> str:
    if not ts:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def _print_sub(sub) -> None:
    status = "err" if sub.error else "ok"
    print(
        f"{sub.id}  {sub.name:<28} {sub.kind:<4} {sub.format or '-':<11} "
        f"{sub.total:>4} cfg  {_fmt_time(sub.refreshed_at)}  {status}"
    )
    if sub.error:
        print(f"    error: {sub.error}")
    if sub.note:
        print(f"    note: {sub.note}")


def sub_main(argv) -> int:
    parser = argparse.ArgumentParser(prog="npv2vless sub", description="Manage subscriptions.")
    parser.add_argument("--store", help="custom subscription directory", default=None)
    sub = parser.add_subparsers(dest="action", required=True)

    p_add = sub.add_parser("add", help="add a URL or file subscription")
    p_add.add_argument("source")
    p_add.add_argument("--name", default="")
    p_add.add_argument("--pass", dest="passphrase", default="")

    sub.add_parser("list", help="list subscriptions")

    p_refresh = sub.add_parser("refresh", help="refresh one subscription or all")
    p_refresh.add_argument("target", nargs="?", default="all")
    p_refresh.add_argument("--pass", dest="passphrase", default=None)

    p_remove = sub.add_parser("remove", help="remove a subscription")
    p_remove.add_argument("target")

    p_export = sub.add_parser("export", help="export all cached configs")
    p_export.add_argument("-o", "--output", default="subs-export.txt")
    p_export.add_argument("--json", nargs="?", const="auto", metavar="FILE")
    p_export.add_argument("-q", "--quiet", action="store_true")

    args = parser.parse_args(argv)
    root = Path(args.store) if args.store else None
    store = SubscriptionStore(root)

    if args.action == "add":
        try:
            record = store.add(args.source, args.name, args.passphrase)
        except SubscriptionError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        print(f"added {record.id} — {record.name}")
        _print_sub(record)
        return 0

    if args.action == "list":
        if not store.subs:
            print("no subscriptions")
            return 0
        for record in store.subs:
            _print_sub(record)
        return 0

    if args.action == "refresh":
        if args.target == "all":
            ok, problems = store.refresh_all()
            print(f"refreshed {ok}/{len(store.subs)} subscription(s)")
            for problem in problems:
                print(f"  error: {problem}", file=sys.stderr)
            return 0 if not problems else 2
        record = store.get(args.target)
        if record is None:
            print(f"error: subscription not found: {args.target}", file=sys.stderr)
            return 1
        try:
            store.refresh(record, args.passphrase)
            store.save()
        except SubscriptionError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        _print_sub(record)
        return 0

    if args.action == "remove":
        if not store.remove(args.target):
            print(f"error: subscription not found: {args.target}", file=sys.stderr)
            return 1
        print(f"removed {args.target}")
        return 0

    if args.action == "export":
        servers, uris, problems = store.all_outputs()
        uris = list(uris) + servers_to_uris(servers)
        output_path = Path(args.output)
        output_path.write_text("\n".join(uris) + ("\n" if uris else ""), encoding="utf-8")
        if args.json:
            json_path = Path(args.json) if args.json != "auto" else output_path.with_suffix(".json")
            json_path.write_text(
                json.dumps({"servers": servers, "uris": uris, "problems": problems},
                           ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            if not args.quiet:
                print(f"json: {json_path}")
        if not args.quiet:
            for problem in problems:
                print(f"note: {problem}", file=sys.stderr)
            counts = count_schemes(uris)
            summary = ", ".join(f"{n} {scheme}://" for scheme, n in counts.items()) or "nothing"
            print(f"exported {len(uris)} config(s): {summary}")
            print(f"output: {output_path}")
        return 0 if uris else 3

    return 1


if __name__ == "__main__":
    sys.exit(main())
