"""AppleScript-based message sender for WeChat Mac with read-back verification."""

from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass
from typing import Any

from wxkit.model import ChatResolutionError, WeChatStore


class SendError(Exception):
    """Base error for WeChat sending."""


class AccessibilityPermissionError(SendError):
    """Raised when macOS Accessibility permission is not granted to the host app."""


class SendVerificationError(SendError):
    """Raised when post-send DB read-back verification fails or detects a wrong chat."""


@dataclass(frozen=True)
class SendResult:
    dry_run: bool
    sent: bool
    verified: bool
    target_query: str
    target_chat: str
    target_name: str
    resolved: bool
    text: str
    note: str = ""
    matched_local_id: int | None = None
    matched_sort_seq: int | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "dry_run": self.dry_run,
            "sent": self.sent,
            "verified": self.verified,
            "target_query": self.target_query,
            "target_chat": self.target_chat,
            "target_name": self.target_name,
            "resolved": self.resolved,
            "text": self.text,
        }
        if self.note:
            out["note"] = self.note
        if self.matched_local_id is not None:
            out["matched_local_id"] = self.matched_local_id
        if self.matched_sort_seq is not None:
            out["matched_sort_seq"] = self.matched_sort_seq
        return out


_APPLESCRIPT_SEARCH_AND_SEND = """
on run argv
    set searchDelay to 0.8
    tell application "WeChat" to activate
    delay 0.35
    tell application "System Events"
        tell process "WeChat"
            set frontmost to true
            keystroke "f" using command down
            delay 0.25
            keystroke "a" using command down
            keystroke "v" using command down
            delay searchDelay
            key code 36
            delay 0.35
        end tell
    end tell
end run
"""

_APPLESCRIPT_PASTE_AND_SEND = """
on run argv
    tell application "WeChat" to activate
    delay 0.15
    tell application "System Events"
        tell process "WeChat"
            set frontmost to true
            keystroke "v" using command down
            delay 0.2
            key code 36
        end tell
    end tell
end run
"""


def _pbpaste() -> bytes:
    proc = subprocess.run(["pbpaste"], capture_output=True, check=False)
    return proc.stdout if proc.returncode == 0 else b""


def _pbcopy(data: bytes) -> None:
    subprocess.run(["pbcopy"], input=data, check=True)


def _run_osascript(script: str) -> None:
    proc = subprocess.run(
        ["osascript", "-e", script],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        lower = err.lower()
        if (
            "not allowed assistive access" in lower
            or "-1719" in lower
            or "1002" in lower
            or "assistive" in lower
        ):
            raise AccessibilityPermissionError(
                "macOS Accessibility permission is required for sending messages.\n"
                "Open: 系统设置 → 隐私与安全性 → 辅助功能 (Accessibility), "
                "and enable your terminal or host application (Terminal / iTerm2 / Antigravity)."
            )
        raise SendError(f"osascript failed (exit {proc.returncode}): {err}")


def send_message(
    to_query: str,
    text: str,
    *,
    store: WeChatStore | None = None,
    dry_run: bool = True,
    verify_timeout: float = 5.0,
) -> SendResult:
    """Resolve target chat, preview or send via AppleScript, and verify via decrypted DB/WAL."""
    if not to_query or not to_query.strip():
        raise ValueError("Target recipient (--to) must not be empty.")
    if not text:
        raise ValueError("Message text (--text) must not be empty.")

    target_chat = ""
    target_name = to_query.strip()
    resolved = False
    note = ""

    if store is not None:
        try:
            contact = store.resolve_chat(to_query)
            target_chat = contact.username
            target_name = contact.display_name
            resolved = True
        except ChatResolutionError:
            raise
        except Exception as exc:
            if not dry_run:
                raise SendError(
                    f"Cannot resolve recipient or verify send without decrypted DB: {exc}"
                ) from None
            note = f"Preview only (contact DB unavailable: {exc})"
    else:
        if not dry_run:
            raise SendError(
                "Cannot send with verification: WeChatStore (decrypted DB) is unavailable."
            )
        note = "Preview only (contact DB unavailable; target not resolved against contacts)."

    if dry_run:
        return SendResult(
            dry_run=True,
            sent=False,
            verified=False,
            target_query=to_query,
            target_chat=target_chat,
            target_name=target_name,
            resolved=resolved,
            text=text,
            note=note or "Dry-run preview only. Pass --yes (CLI) or confirm=true (MCP) to send.",
        )

    assert store is not None
    # Snapshot current max sort_seq across all chats before sending
    pre_cursor = store.snapshot_cursor(force=True)
    sent_after_ts = int(time.time()) - 5

    saved_clipboard = _pbpaste()
    try:
        # Step 1: Search & open target chat using display name
        _pbcopy(target_name.encode("utf-8"))
        _run_osascript(_APPLESCRIPT_SEARCH_AND_SEND)

        # Step 2: Paste message body & press Return
        _pbcopy(text.encode("utf-8"))
        _run_osascript(_APPLESCRIPT_PASTE_AND_SEND)
    finally:
        try:
            _pbcopy(saved_clipboard)
        except Exception:
            pass

    # Step 3: Read-back verification within verify_timeout seconds
    deadline = time.monotonic() + verify_timeout
    while time.monotonic() <= deadline:
        time.sleep(0.5)
        new_msgs, _ = store.get_new_messages(pre_cursor, limit=100, force=True)
        for msg in new_msgs:
            if not msg.is_self or msg.ts < sent_after_ts:
                continue
            if msg.text == text:
                if msg.chat == target_chat:
                    return SendResult(
                        dry_run=False,
                        sent=True,
                        verified=True,
                        target_query=to_query,
                        target_chat=target_chat,
                        target_name=target_name,
                        resolved=True,
                        text=text,
                        note="Verified in decrypted DB/WAL.",
                        matched_local_id=msg.local_id,
                        matched_sort_seq=msg.sort_seq,
                    )
                raise SendVerificationError(
                    f"CRITICAL: Sent message appeared in WRONG chat '{msg.chat_name}' ({msg.chat}) "
                    f"instead of expected target '{target_name}' ({target_chat})!"
                )

    raise SendVerificationError(
        f"Send NOT verified: no matching self message appeared in '{target_name}' ({target_chat}) "
        f"within {verify_timeout:.1f}s (checked decrypted DB and WAL)."
    )
