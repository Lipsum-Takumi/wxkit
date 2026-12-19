"""MCP stdio server (`wxkit-mcp`) exposing local WeChat 4.x read/export/send tools."""

from __future__ import annotations

import json
import os
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer as _BaseMCPServer
except ImportError:  # pragma: no cover - compatibility with mcp 1.x
    from mcp.server.fastmcp import FastMCP as _BaseMCPServer  # type: ignore[no-redef]

from wxkit.cache import get_cache_root
from wxkit.cli import run_doctor
from wxkit.crypto import CorruptPage, KeyMismatch
from wxkit.keys import KeyConfigError, keys_format_hint, load_keys
from wxkit.model import ChatResolutionError, WeChatStore
from wxkit.paths import resolve_account
from wxkit.sender import AccessibilityPermissionError, SendError, send_message

DEFAULT_MAX_ITEMS = 200

mcp = _BaseMCPServer(
    name="wechat",
    instructions=(
        "Local WeChat Mac 4.x read, search, and send tools (user-supplied keys). "
        "Always call wechat_send with confirm=false first to preview the resolved recipient, "
        "and only set confirm=true after explicit user confirmation."
    ),
)


def _clamp_limit(limit: int | None, default: int = DEFAULT_MAX_ITEMS) -> int:
    if limit is None:
        return default
    return max(1, min(int(limit), DEFAULT_MAX_ITEMS))


def _load_store() -> WeChatStore:
    account = resolve_account()
    key_store = load_keys()
    if not key_store.exists or not key_store.has_any_key:
        raise KeyConfigError(keys_format_hint(key_store.path))
    return WeChatStore(own_wxid=account.wxid, account=account, key_store=key_store)


def _error_payload(exc: Exception) -> dict[str, Any]:
    return {"ok": False, "error": str(exc), "error_type": type(exc).__name__}


@mcp.tool()
def wechat_doctor() -> dict[str, Any]:
    """Check WeChat account directory, database list, keys.json permissions, and per-DB decryption status."""
    try:
        report, exit_code = run_doctor()
        report["ok"] = exit_code == 0
        return report
    except Exception as exc:
        return _error_payload(exc)


@mcp.tool()
def wechat_sessions(limit: int = 50) -> dict[str, Any]:
    """List recent WeChat sessions with chat name, summary, timestamp, and unread count."""
    try:
        store = _load_store()
        n = _clamp_limit(limit, default=50)
        sessions = [s.to_dict() for s in store.list_sessions(limit=n)]
        return {"ok": True, "count": len(sessions), "sessions": sessions}
    except (FileNotFoundError, KeyConfigError, KeyMismatch, CorruptPage) as exc:
        return _error_payload(exc)


@mcp.tool()
def wechat_contacts(query: str | None = None, limit: int = DEFAULT_MAX_ITEMS) -> dict[str, Any]:
    """List or filter WeChat contacts by remark, nickname, alias, or wxid."""
    try:
        store = _load_store()
        n = _clamp_limit(limit)
        contacts = store.list_contacts(query=query)
        truncated = len(contacts) > n
        items = [c.to_dict() for c in contacts[:n]]
        return {
            "ok": True,
            "count": len(items),
            "total": len(contacts),
            "truncated": truncated,
            "contacts": items,
        }
    except (FileNotFoundError, KeyConfigError, KeyMismatch, CorruptPage) as exc:
        return _error_payload(exc)


@mcp.tool()
def wechat_messages(
    chat: str,
    since: str | None = None,
    last: int | None = None,
    limit: int = DEFAULT_MAX_ITEMS,
) -> dict[str, Any]:
    """Read messages for a chat (matched by remark, nickname, or wxid). Supports ISO since or last N."""
    try:
        store = _load_store()
        n = _clamp_limit(limit)
        effective_last = min(last, n) if last is not None else None
        msgs = store.get_messages(chat, since=since, last=effective_last)
        truncated = len(msgs) > n
        if truncated:
            msgs = msgs[-n:]
        return {
            "ok": True,
            "count": len(msgs),
            "truncated": truncated,
            "messages": [m.to_dict() for m in msgs],
        }
    except (
        FileNotFoundError,
        KeyConfigError,
        KeyMismatch,
        CorruptPage,
        ChatResolutionError,
        ValueError,
    ) as exc:
        return _error_payload(exc)


@mcp.tool()
def wechat_search(
    keyword: str,
    chat: str | None = None,
    limit: int = 100,
) -> dict[str, Any]:
    """Search messages by case-insensitive keyword, optionally restricted to one chat."""
    try:
        store = _load_store()
        n = _clamp_limit(limit, default=100)
        msgs = store.search_messages(keyword, chat=chat, limit=n)
        return {
            "ok": True,
            "count": len(msgs),
            "messages": [m.to_dict() for m in msgs],
        }
    except (
        FileNotFoundError,
        KeyConfigError,
        KeyMismatch,
        CorruptPage,
        ChatResolutionError,
    ) as exc:
        return _error_payload(exc)


@mcp.tool()
def wechat_new_messages(
    cursor: dict[str, int] | None = None,
    limit: int = DEFAULT_MAX_ITEMS,
) -> dict[str, Any]:
    """Return new messages since cursor (map of chat -> max sort_seq) along with the updated cursor.

    When cursor is omitted, uses (or initializes) a cached cursor so historical messages are not replayed.
    """
    try:
        account = resolve_account()
        key_store = load_keys()
        if not key_store.exists or not key_store.has_any_key:
            raise KeyConfigError(keys_format_hint(key_store.path))
        store = WeChatStore(own_wxid=account.wxid, account=account, key_store=key_store)
        n = _clamp_limit(limit)

        cursor_file = get_cache_root() / account.name / "mcp_cursor.json"
        if cursor is None:
            if cursor_file.exists():
                try:
                    base_cursor = json.loads(cursor_file.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    base_cursor = None
            else:
                base_cursor = None

            if base_cursor is None:
                snap = store.snapshot_cursor()
                cursor_file.parent.mkdir(parents=True, exist_ok=True)
                cursor_file.write_text(json.dumps(snap, ensure_ascii=False), encoding="utf-8")
                os.chmod(cursor_file, 0o600)
                return {
                    "ok": True,
                    "initialized": True,
                    "count": 0,
                    "messages": [],
                    "cursor": snap,
                }

            msgs, new_cursor = store.get_new_messages(base_cursor, limit=n)
            cursor_file.parent.mkdir(parents=True, exist_ok=True)
            cursor_file.write_text(json.dumps(new_cursor, ensure_ascii=False), encoding="utf-8")
            os.chmod(cursor_file, 0o600)
            return {
                "ok": True,
                "count": len(msgs),
                "messages": [m.to_dict() for m in msgs],
                "cursor": new_cursor,
            }

        msgs, new_cursor = store.get_new_messages(cursor, limit=n)
        return {
            "ok": True,
            "count": len(msgs),
            "messages": [m.to_dict() for m in msgs],
            "cursor": new_cursor,
        }
    except (FileNotFoundError, KeyConfigError, KeyMismatch, CorruptPage) as exc:
        return _error_payload(exc)


@mcp.tool()
def wechat_send(
    to: str,
    text: str,
    confirm: bool = False,
) -> dict[str, Any]:
    """Preview or send a WeChat message via AppleScript with DB/WAL read-back verification.

    When confirm=false (default), resolves the target and returns a preview without sending.
    """
    try:
        dry_run = not bool(confirm)
        store: WeChatStore | None = None
        try:
            store = _load_store()
        except Exception:
            if not dry_run:
                raise
        result = send_message(to, text, store=store, dry_run=dry_run)
        payload = result.to_dict()
        payload["ok"] = True
        return payload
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
        return _error_payload(exc)


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
