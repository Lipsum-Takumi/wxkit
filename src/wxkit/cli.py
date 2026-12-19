"""Command-line interface (`wx`) for wxkit."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from wxkit.cache import get_cursor_path
from wxkit.crypto import (
    CorruptPage,
    CryptoError,
    KeyMismatch,
    decrypt_database,
    find_matching_key,
)
from wxkit.keys import KeyConfigError, KeyStore, keys_format_hint, load_keys
from wxkit.model import ChatResolutionError, WeChatStore
from wxkit.paths import (
    AccountInfo,
    is_plaintext_sqlite,
    list_databases,
    resolve_account,
)
from wxkit.sender import AccessibilityPermissionError, SendError, send_message


def _emit_jsonl(obj: dict[str, Any], stream: Any = None) -> None:
    out = stream or sys.stdout
    out.write(json.dumps(obj, ensure_ascii=False) + "\n")
    out.flush()


def _make_store(args: argparse.Namespace) -> tuple[AccountInfo, KeyStore, WeChatStore]:
    account = resolve_account(root=args.data_root, account=args.account)
    key_store = load_keys(args.keys)
    store = WeChatStore(
        own_wxid=account.wxid,
        account=account,
        key_store=key_store,
        cache_root=args.cache_dir,
    )
    return account, key_store, store


def run_doctor(
    *,
    data_root: str | None = None,
    account_name: str | None = None,
    keys_path: str | None = None,
) -> tuple[dict[str, Any], int]:
    """Run full environment, keys, and per-DB decryption check."""
    account = resolve_account(root=data_root, account=account_name)
    key_store = load_keys(keys_path)
    dbs = list_databases(account.db_storage)

    db_results: list[dict[str, Any]] = []
    all_ok = True
    for rel, db_path in dbs:
        wal_path = Path(f"{db_path}-wal")
        wal_size = wal_path.stat().st_size if wal_path.exists() else 0
        size = db_path.stat().st_size

        if size == 0:
            status = "Empty"
        elif is_plaintext_sqlite(db_path):
            status = "OK (Plaintext)"
        elif not key_store.exists or not key_store.has_any_key:
            status = "NoKey"
            all_ok = False
        else:
            try:
                find_matching_key(db_path, rel, key_store)
                status = "OK"
            except KeyMismatch:
                status = "KeyMismatch"
                all_ok = False

        db_results.append(
            {
                "db": rel,
                "size": size,
                "wal_size": wal_size,
                "status": status,
            }
        )

    report: dict[str, Any] = {
        "account": account.name,
        "wxid": account.wxid,
        "account_dir": str(account.root),
        "db_storage": str(account.db_storage),
        "keys_file": str(key_store.path),
        "keys_exists": key_store.exists,
        "keys_mode": key_store.mode_octal,
        "keys_mode_ok": key_store.mode_ok,
        "keys_loaded": key_store.key_count,
        "warnings": list(key_store.warnings),
        "db_count": len(db_results),
        "ok_count": sum(1 for r in db_results if r["status"].startswith("OK") or r["status"] == "Empty"),
        "databases": db_results,
    }
    if not key_store.exists or not key_store.has_any_key:
        report["hint"] = keys_format_hint(key_store.path)
        all_ok = False

    exit_code = 0 if all_ok else 1
    return report, exit_code


def _cmd_doctor(args: argparse.Namespace) -> int:
    report, exit_code = run_doctor(
        data_root=args.data_root,
        account_name=args.account,
        keys_path=args.keys,
    )
    _emit_jsonl(report)
    if not report["keys_exists"] or report["keys_loaded"] == 0:
        sys.stderr.write(report["hint"] + "\n")
    for w in report["warnings"]:
        sys.stderr.write(f"WARNING: {w}\n")
    return exit_code


def _cmd_decrypt(args: argparse.Namespace) -> int:
    account = resolve_account(root=args.data_root, account=args.account)
    key_store = load_keys(args.keys)
    if not key_store.exists or not key_store.has_any_key:
        sys.stderr.write(keys_format_hint(key_store.path) + "\n")
        return 1

    out_root = (
        Path(args.out).expanduser()
        if args.out
        else (Path(args.cache_dir).expanduser() if args.cache_dir else Path.home() / "Library/Caches/wxkit")
        / account.name
    )
    dbs = list_databases(account.db_storage)
    failures = 0
    for rel, src in dbs:
        dst = out_root / rel
        try:
            decrypt_database(src, dst, rel_path=rel, key_store=key_store)
            _emit_jsonl({"db": rel, "status": "OK", "out": str(dst)})
        except CryptoError as exc:
            failures += 1
            _emit_jsonl({"db": rel, "status": "ERROR", "error": str(exc)})
    return 0 if failures == 0 else 1


def _cmd_contacts(args: argparse.Namespace) -> int:
    _, key_store, store = _make_store(args)
    if not key_store.exists:
        sys.stderr.write(keys_format_hint(key_store.path) + "\n")
        return 1
    for c in store.list_contacts(query=args.query):
        _emit_jsonl(c.to_dict())
    return 0


def _cmd_sessions(args: argparse.Namespace) -> int:
    _, key_store, store = _make_store(args)
    if not key_store.exists:
        sys.stderr.write(keys_format_hint(key_store.path) + "\n")
        return 1
    for s in store.list_sessions(limit=args.limit):
        _emit_jsonl(s.to_dict())
    return 0


def _cmd_messages(args: argparse.Namespace) -> int:
    _, key_store, store = _make_store(args)
    if not key_store.exists:
        sys.stderr.write(keys_format_hint(key_store.path) + "\n")
        return 1
    msgs = store.get_messages(args.chat, since=args.since, last=args.last)
    for m in msgs:
        _emit_jsonl(m.to_dict())
    return 0


def _cmd_search(args: argparse.Namespace) -> int:
    _, key_store, store = _make_store(args)
    if not key_store.exists:
        sys.stderr.write(keys_format_hint(key_store.path) + "\n")
        return 1
    msgs = store.search_messages(args.keyword, chat=args.chat, limit=args.limit)
    for m in msgs:
        _emit_jsonl(m.to_dict())
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    _, key_store, store = _make_store(args)
    if not key_store.exists:
        sys.stderr.write(keys_format_hint(key_store.path) + "\n")
        return 1
    msgs = store.iter_all_messages(chat=args.chat, since=args.since)
    out_path = Path(args.out).expanduser()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for m in msgs:
            f.write(json.dumps(m.to_dict(), ensure_ascii=False) + "\n")
    sys.stderr.write(f"Exported {len(msgs)} messages to {out_path}\n")
    return 0


def _cmd_watch(args: argparse.Namespace) -> int:
    account, key_store, store = _make_store(args)
    if not key_store.exists:
        sys.stderr.write(keys_format_hint(key_store.path) + "\n")
        return 1

    cursor_file = get_cursor_path(account, args.cache_dir)
    if cursor_file.exists():
        try:
            cursor = json.loads(cursor_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            cursor = store.snapshot_cursor()
    else:
        cursor = store.snapshot_cursor()
        cursor_file.parent.mkdir(parents=True, exist_ok=True)
        cursor_file.write_text(json.dumps(cursor, ensure_ascii=False), encoding="utf-8")
        os.chmod(cursor_file, 0o600)

    interval = max(0.5, float(args.interval))
    sys.stderr.write(
        f"Watching WeChat messages for {account.name} every {interval:.1f}s (Ctrl+C to stop)...\n"
    )
    try:
        while True:
            new_msgs, new_cursor = store.get_new_messages(cursor, limit=500)
            if new_msgs:
                for m in new_msgs:
                    _emit_jsonl(m.to_dict())
                cursor = new_cursor
                cursor_file.parent.mkdir(parents=True, exist_ok=True)
                cursor_file.write_text(
                    json.dumps(cursor, ensure_ascii=False), encoding="utf-8"
                )
                os.chmod(cursor_file, 0o600)
            time.sleep(interval)
    except KeyboardInterrupt:
        return 0


def _cmd_send(args: argparse.Namespace) -> int:
    dry_run = args.dry_run or not args.yes
    store: WeChatStore | None = None
    try:
        _, key_store, s = _make_store(args)
        if key_store.exists and key_store.has_any_key:
            store = s
    except Exception:
        if not dry_run:
            raise

    result = send_message(
        args.to,
        args.text,
        store=store,
        dry_run=dry_run,
    )
    _emit_jsonl(result.to_dict())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wx",
        description="Local WeChat Mac 4.x decryption, JSONL export, and AppleScript sender.",
    )
    parser.add_argument("--keys", default=None, help="Path to keys.json (or set WXKIT_KEYS)")
    parser.add_argument("--account", default=None, help="WeChat account dir name or wxid")
    parser.add_argument("--data-root", default=None, help="Override xwechat_files root dir")
    parser.add_argument("--cache-dir", default=None, help="Override decrypted cache dir")

    sub = parser.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor", help="Check account, databases, keys.json, and decryption status")
    p_doc.set_defaults(func=_cmd_doctor)

    p_dec = sub.add_parser("decrypt", help="Decrypt all databases into plain SQLite files")
    p_dec.add_argument("--out", default=None, help="Output directory")
    p_dec.set_defaults(func=_cmd_decrypt)

    p_con = sub.add_parser("contacts", help="List contacts as JSONL")
    p_con.add_argument("--query", default=None, help="Filter contacts by remark/nickname/wxid")
    p_con.set_defaults(func=_cmd_contacts)

    p_ses = sub.add_parser("sessions", help="List recent sessions as JSONL")
    p_ses.add_argument("--limit", type=int, default=50, help="Maximum sessions to return")
    p_ses.set_defaults(func=_cmd_sessions)

    p_msg = sub.add_parser("messages", help="Read messages for a chat as JSONL")
    p_msg.add_argument("--chat", required=True, help="Chat remark, nickname, or wxid")
    p_msg.add_argument("--since", default=None, help="ISO-8601 timestamp or Unix seconds")
    p_msg.add_argument("--last", type=int, default=None, help="Return only last N messages")
    p_msg.set_defaults(func=_cmd_messages)

    p_sea = sub.add_parser("search", help="Search messages by keyword as JSONL")
    p_sea.add_argument("keyword", help="Case-insensitive substring to search")
    p_sea.add_argument("--chat", default=None, help="Restrict search to a single chat")
    p_sea.add_argument("--limit", type=int, default=100, help="Maximum matches to return")
    p_sea.set_defaults(func=_cmd_search)

    p_exp = sub.add_parser("export", help="Export messages sorted by time to a JSONL file")
    p_exp.add_argument("--chat", default=None, help="Export only one chat")
    p_exp.add_argument("--since", default=None, help="ISO-8601 timestamp or Unix seconds")
    p_exp.add_argument("--out", required=True, help="Output .jsonl file path")
    p_exp.set_defaults(func=_cmd_export)

    p_wat = sub.add_parser("watch", help="Poll DB/WAL changes and stream new messages as JSONL")
    p_wat.add_argument("--interval", type=float, default=2.0, help="Poll interval in seconds")
    p_wat.set_defaults(func=_cmd_watch)

    p_snd = sub.add_parser("send", help="Preview or send a WeChat message via AppleScript")
    p_snd.add_argument("--to", required=True, help="Target remark, nickname, or wxid")
    p_snd.add_argument("--text", required=True, help="Message text to send")
    p_snd.add_argument("--dry-run", action="store_true", help="Preview only without sending")
    p_snd.add_argument("--yes", action="store_true", help="Confirm and actually send")
    p_snd.set_defaults(func=_cmd_send)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (
        FileNotFoundError,
        KeyConfigError,
        KeyMismatch,
        CorruptPage,
        ChatResolutionError,
        AccessibilityPermissionError,
        SendError,
        ValueError,
    ) as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
