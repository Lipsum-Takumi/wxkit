"""WeChat 4.x contact, session, and message parsing and querying."""

from __future__ import annotations

import hashlib
import html
import io
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator
import xml.etree.ElementTree as ET

import zstandard as zstd

from wxkit.cache import ensure_decrypted
from wxkit.keys import KeyStore
from wxkit.paths import AccountInfo, list_message_shards

TZ_CN = timezone(timedelta(hours=8))
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"

_GROUP_PREFIX_RE = re.compile(r"^([A-Za-z0-9_@.-]{3,64}):\r?\n(.*)$", re.DOTALL)
_XML_TAG_RE = re.compile(r"<[^>]+>")
_TITLE_RE = re.compile(r"<title>(.*?)</title>", re.DOTALL | re.IGNORECASE)
_DES_RE = re.compile(r"<des>(.*?)</des>", re.DOTALL | re.IGNORECASE)

TYPE_MAP: dict[int, str] = {
    1: "text",
    3: "image",
    34: "voice",
    43: "video",
    47: "sticker",
    49: "app",
    10000: "system",
}


class ChatResolutionError(Exception):
    """Base error when resolving a chat target."""


class ChatNotFoundError(ChatResolutionError):
    def __init__(self, query: str) -> None:
        self.query = query
        super().__init__(f"No chat matched '{query}'.")


class AmbiguousChatError(ChatResolutionError):
    def __init__(self, query: str, candidates: list[Contact]) -> None:
        self.query = query
        self.candidates = candidates
        lines = [f"Multiple chats matched '{query}':"]
        for c in candidates[:20]:
            lines.append(f"  - {c.display_name} ({c.username})")
        if len(candidates) > 20:
            lines.append(f"  ... and {len(candidates) - 20} more")
        super().__init__("\n".join(lines))


@dataclass(frozen=True)
class Contact:
    username: str
    alias: str = ""
    remark: str = ""
    nick_name: str = ""

    @property
    def display_name(self) -> str:
        return self.remark or self.nick_name or self.username

    @property
    def is_group(self) -> bool:
        return self.username.endswith("@chatroom")

    def to_dict(self) -> dict[str, Any]:
        return {
            "username": self.username,
            "alias": self.alias,
            "remark": self.remark,
            "nick_name": self.nick_name,
            "display_name": self.display_name,
            "is_group": self.is_group,
        }


@dataclass(frozen=True)
class Session:
    username: str
    chat_name: str
    is_group: bool
    summary: str
    last_timestamp: int
    unread_count: int

    @property
    def last_time(self) -> str:
        return format_ts(self.last_timestamp)

    def to_dict(self) -> dict[str, Any]:
        return {
            "chat": self.username,
            "chat_name": self.chat_name,
            "is_group": self.is_group,
            "summary": self.summary,
            "last_timestamp": self.last_timestamp,
            "last_time": self.last_time,
            "unread_count": self.unread_count,
        }


@dataclass(frozen=True)
class Message:
    chat: str
    chat_name: str
    is_group: bool
    ts: int
    sender: str
    sender_name: str
    is_self: bool
    type: str
    text: str
    local_id: int
    server_id: int
    sort_seq: int

    @property
    def time(self) -> str:
        return format_ts(self.ts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "chat": self.chat,
            "chat_name": self.chat_name,
            "is_group": self.is_group,
            "ts": self.ts,
            "time": self.time,
            "sender": self.sender,
            "sender_name": self.sender_name,
            "is_self": self.is_self,
            "type": self.type,
            "text": self.text,
            "local_id": self.local_id,
            "server_id": self.server_id,
            "sort_seq": self.sort_seq,
        }


def format_ts(ts: int) -> str:
    """Format a Unix timestamp (seconds or milliseconds) as ISO 8601 in +08:00."""
    if ts <= 0:
        return ""
    if ts > 10_000_000_000:
        ts_sec = ts / 1000.0
    else:
        ts_sec = float(ts)
    return datetime.fromtimestamp(ts_sec, tz=TZ_CN).isoformat()


def parse_since(since: str | int | float | None) -> int | None:
    """Parse an ISO-8601 date/time string or Unix timestamp into Unix seconds."""
    if since is None:
        return None
    if isinstance(since, (int, float)):
        return int(since)
    s = since.strip()
    if not s:
        return None
    if s.isdigit():
        return int(s)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=TZ_CN)
    return int(dt.timestamp())


def msg_table_name(username: str) -> str:
    """Return the expected WeChat 4.x per-chat message table name Msg_<md5(username)>."""
    digest = hashlib.md5(username.encode("utf-8")).hexdigest()
    return f"Msg_{digest}"


def decode_message_content(raw: Any) -> str:
    """Decode message_content (plain str, UTF-8 bytes, or zstd-compressed bytes)."""
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    if isinstance(raw, (bytes, bytearray, memoryview)):
        data = bytes(raw)
        if not data:
            return ""
        if data.startswith(ZSTD_MAGIC):
            dctx = zstd.ZstdDecompressor()
            try:
                with dctx.stream_reader(io.BytesIO(data)) as reader:
                    data = reader.read()
            except zstd.ZstdError:
                pass
        return data.decode("utf-8", errors="replace")
    return str(raw)


def _extract_xml_title(content: str) -> str:
    """Extract <title> (and fallback <des>) from XML payloads cleanly."""
    stripped = content.strip()
    if not stripped:
        return ""

    # Try ElementTree first
    xml_start = stripped.find("<")
    if xml_start >= 0:
        xml_part = stripped[xml_start:]
        try:
            root = ET.fromstring(xml_part)
            title_el = root.find(".//appmsg/title")
            if title_el is None:
                title_el = root.find(".//title")
            if title_el is not None and title_el.text and title_el.text.strip():
                return html.unescape(title_el.text.strip())
            des_el = root.find(".//appmsg/des")
            if des_el is None:
                des_el = root.find(".//des")
            if des_el is not None and des_el.text and des_el.text.strip():
                return html.unescape(des_el.text.strip())
        except ET.ParseError:
            pass

    # Regex fallback for malformed/partial XML
    m = _TITLE_RE.search(stripped)
    if m:
        val = html.unescape(_XML_TAG_RE.sub("", m.group(1))).strip()
        if val:
            return val
    m2 = _DES_RE.search(stripped)
    if m2:
        val = html.unescape(_XML_TAG_RE.sub("", m2.group(1))).strip()
        if val:
            return val
    return ""


def _summarize_fallback(content: str, max_len: int = 160) -> str:
    title = _extract_xml_title(content)
    if title:
        return title
    plain = _XML_TAG_RE.sub(" ", content)
    plain = " ".join(html.unescape(plain).split())
    if len(plain) > max_len:
        return plain[: max_len - 1] + "…"
    return plain


def format_message_type_and_text(local_type: int, raw_text: str) -> tuple[str, str]:
    """Map low-32-bit local_type to canonical type name and cleaned text."""
    code = int(local_type) & 0xFFFFFFFF
    msg_type = TYPE_MAP.get(code)
    if msg_type is None:
        return f"other:{code}", _summarize_fallback(raw_text)

    if msg_type == "text":
        return "text", raw_text
    if msg_type == "image":
        return "image", "[图片]"
    if msg_type == "voice":
        return "voice", "[语音]"
    if msg_type == "video":
        return "video", "[视频]"
    if msg_type == "sticker":
        return "sticker", "[表情]"
    if msg_type == "app":
        title = _extract_xml_title(raw_text)
        return "app", title if title else _summarize_fallback(raw_text)
    if msg_type == "system":
        cleaned = " ".join(html.unescape(_XML_TAG_RE.sub("", raw_text)).split())
        return "system", cleaned
    return msg_type, raw_text


def _open_readonly(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro&immutable=1", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    rows = conn.execute(f'PRAGMA table_info("{table}")').fetchall()
    return {str(r["name"]) for r in rows}


def _pick_col(cols: set[str], *candidates: str) -> str | None:
    for c in candidates:
        if c in cols:
            return c
    return None


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=? LIMIT 1",
        (table,),
    ).fetchone()
    return row is not None


class WeChatStore:
    """High-level read interface over decrypted WeChat 4.x SQLite databases."""

    def __init__(
        self,
        *,
        own_wxid: str,
        account: AccountInfo | None = None,
        key_store: KeyStore | None = None,
        cache_root: Path | str | None = None,
        decrypted_root: Path | None = None,
    ) -> None:
        self.own_wxid = own_wxid
        self.account = account
        self.key_store = key_store
        self.cache_root = cache_root
        self.decrypted_root = decrypted_root

    @classmethod
    def from_decrypted_dir(cls, decrypted_dir: Path, own_wxid: str) -> WeChatStore:
        """Create a store directly over a directory of already-decrypted SQLite files (for tests/offline)."""
        return cls(own_wxid=own_wxid, decrypted_root=decrypted_dir)

    def _get_db(self, rel_path: str, *, force: bool = False) -> Path | None:
        if self.decrypted_root is not None:
            p = self.decrypted_root / rel_path
            return p if p.exists() else None
        if self.account is None or self.key_store is None:
            raise RuntimeError("WeChatStore requires either decrypted_root or (account, key_store).")
        src = self.account.db_storage / rel_path
        if not src.exists():
            return None
        return ensure_decrypted(
            self.account,
            rel_path,
            self.key_store,
            cache_root=self.cache_root,
            force=force,
        )

    def _get_message_shard_paths(self, *, force: bool = False) -> list[Path]:
        if self.decrypted_root is not None:
            return [p for _, p in list_message_shards(self.decrypted_root)]
        assert self.account is not None and self.key_store is not None
        out: list[Path] = []
        for rel, _ in list_message_shards(self.account.db_storage):
            db = ensure_decrypted(
                self.account,
                rel,
                self.key_store,
                cache_root=self.cache_root,
                force=force,
            )
            out.append(db)
        return out

    def load_contacts(self, *, force: bool = False) -> dict[str, Contact]:
        db_path = self._get_db("contact/contact.db", force=force)
        if db_path is None:
            return {}
        contacts: dict[str, Contact] = {}
        with _open_readonly(db_path) as conn:
            table = "contact" if _table_exists(conn, "contact") else None
            if table is None:
                return {}
            cols = _table_columns(conn, table)
            u_col = _pick_col(cols, "username", "user_name")
            if not u_col:
                return {}
            a_col = _pick_col(cols, "alias")
            r_col = _pick_col(cols, "remark")
            n_col = _pick_col(cols, "nick_name", "nickname")

            sel = [f'"{u_col}" AS username']
            sel.append(f'"{a_col}" AS alias' if a_col else "'' AS alias")
            sel.append(f'"{r_col}" AS remark' if r_col else "'' AS remark")
            sel.append(f'"{n_col}" AS nick_name' if n_col else "'' AS nick_name")

            for row in conn.execute(f'SELECT {", ".join(sel)} FROM "{table}"'):
                uname = str(row["username"] or "").strip()
                if not uname:
                    continue
                contacts[uname] = Contact(
                    username=uname,
                    alias=str(row["alias"] or ""),
                    remark=str(row["remark"] or ""),
                    nick_name=str(row["nick_name"] or ""),
                )
        return contacts

    def list_contacts(self, query: str | None = None) -> list[Contact]:
        contacts = list(self.load_contacts().values())
        if query:
            q = query.strip().lower()
            contacts = [
                c
                for c in contacts
                if q in c.remark.lower()
                or q in c.nick_name.lower()
                or q in c.username.lower()
                or q in c.alias.lower()
            ]
        contacts.sort(key=lambda c: (c.display_name.lower(), c.username))
        return contacts

    def resolve_chat(self, query: str) -> Contact:
        q = query.strip()
        if not q:
            raise ChatNotFoundError(query)
        contacts = list(self.load_contacts().values())

        # Exact matches in priority order: remark -> nick_name -> username -> alias
        for attr in ("remark", "nick_name", "username", "alias"):
            exact = [c for c in contacts if getattr(c, attr) == q]
            if len(exact) == 1:
                return exact[0]
            if len(exact) > 1:
                raise AmbiguousChatError(q, exact)

        # Case-insensitive substring match
        ql = q.lower()
        partial = [
            c
            for c in contacts
            if ql in c.remark.lower()
            or ql in c.nick_name.lower()
            or ql in c.username.lower()
            or ql in c.alias.lower()
        ]
        if len(partial) == 1:
            return partial[0]
        if len(partial) > 1:
            raise AmbiguousChatError(q, partial)

        raise ChatNotFoundError(q)

    def list_sessions(self, limit: int = 50, *, force: bool = False) -> list[Session]:
        db_path = self._get_db("session/session.db", force=force)
        if db_path is None:
            return []
        contacts = self.load_contacts(force=force)

        with _open_readonly(db_path) as conn:
            table = "SessionTable" if _table_exists(conn, "SessionTable") else None
            if table is None:
                return []
            cols = _table_columns(conn, table)
            u_col = _pick_col(cols, "username", "user_name")
            if not u_col:
                return []
            s_col = _pick_col(cols, "summary")
            t_col = _pick_col(cols, "last_timestamp", "sort_timestamp")
            ur_col = _pick_col(cols, "unread_count")

            sel = [f'"{u_col}" AS username']
            sel.append(f'"{s_col}" AS summary' if s_col else "'' AS summary")
            sel.append(f'"{t_col}" AS last_timestamp' if t_col else "0 AS last_timestamp")
            sel.append(f'"{ur_col}" AS unread_count' if ur_col else "0 AS unread_count")

            order_clause = 'ORDER BY last_timestamp DESC' if t_col else ""
            sql = f'SELECT {", ".join(sel)} FROM "{table}" {order_clause} LIMIT ?'
            sessions: list[Session] = []
            for row in conn.execute(sql, (max(1, int(limit)),)):
                uname = str(row["username"] or "").strip()
                if not uname:
                    continue
                contact = contacts.get(uname)
                chat_name = contact.display_name if contact else uname
                summary = decode_message_content(row["summary"])
                sessions.append(
                    Session(
                        username=uname,
                        chat_name=chat_name,
                        is_group=uname.endswith("@chatroom"),
                        summary=summary,
                        last_timestamp=int(row["last_timestamp"] or 0),
                        unread_count=int(row["unread_count"] or 0),
                    )
                )
        return sessions

    def _load_name2id(self, conn: sqlite3.Connection) -> dict[int, str]:
        if not _table_exists(conn, "Name2Id"):
            return {}
        cols = _table_columns(conn, "Name2Id")
        u_col = _pick_col(cols, "user_name", "username")
        if not u_col:
            return {}
        mapping: dict[int, str] = {}
        for row in conn.execute(f'SELECT rowid, "{u_col}" AS uname FROM Name2Id'):
            uname = str(row["uname"] or "").strip()
            if uname:
                mapping[int(row["rowid"])] = uname
        return mapping

    def _read_table_messages(
        self,
        conn: sqlite3.Connection,
        table_name: str,
        chat_username: str,
        contacts: dict[str, Contact],
        name2id: dict[int, str],
        *,
        since_ts: int | None = None,
        after_sort_seq: int | None = None,
        last_n: int | None = None,
    ) -> list[Message]:
        cols = _table_columns(conn, table_name)
        if not cols:
            return []

        lid_col = _pick_col(cols, "local_id")
        sid_col = _pick_col(cols, "server_id")
        lt_col = _pick_col(cols, "local_type")
        ss_col = _pick_col(cols, "sort_seq")
        rs_col = _pick_col(cols, "real_sender_id")
        ct_col = _pick_col(cols, "create_time")
        mc_col = _pick_col(cols, "message_content")

        sel = [
            f'"{lid_col}" AS local_id' if lid_col else "0 AS local_id",
            f'"{sid_col}" AS server_id' if sid_col else "0 AS server_id",
            f'"{lt_col}" AS local_type' if lt_col else "1 AS local_type",
            f'"{ss_col}" AS sort_seq' if ss_col else "0 AS sort_seq",
            f'"{rs_col}" AS real_sender_id' if rs_col else "0 AS real_sender_id",
            f'"{ct_col}" AS create_time' if ct_col else "0 AS create_time",
            f'"{mc_col}" AS message_content' if mc_col else "'' AS message_content",
        ]

        where_parts: list[str] = []
        params: list[Any] = []
        if since_ts is not None and ct_col:
            where_parts.append(f'"{ct_col}" >= ?')
            params.append(since_ts)
        if after_sort_seq is not None and ss_col:
            where_parts.append(f'"{ss_col}" > ?')
            params.append(after_sort_seq)

        where_sql = f"WHERE {' AND '.join(where_parts)}" if where_parts else ""
        order_col = ss_col or ct_col or lid_col
        if last_n is not None and order_col:
            sql = (
                f'SELECT {", ".join(sel)} FROM "{table_name}" {where_sql} '
                f'ORDER BY "{order_col}" DESC LIMIT ?'
            )
            params.append(max(1, int(last_n)))
        else:
            order_sql = f'ORDER BY "{order_col}" ASC' if order_col else ""
            sql = f'SELECT {", ".join(sel)} FROM "{table_name}" {where_sql} {order_sql}'

        chat_contact = contacts.get(chat_username)
        chat_name = chat_contact.display_name if chat_contact else chat_username
        is_group = chat_username.endswith("@chatroom")

        messages: list[Message] = []
        for row in conn.execute(sql, params):
            raw_content = decode_message_content(row["message_content"])
            real_sender_id = int(row["real_sender_id"] or 0)
            sender = name2id.get(real_sender_id, "")

            # Group chat messages often start with "<wxid>:\n<body>"
            if is_group and raw_content:
                m = _GROUP_PREFIX_RE.match(raw_content)
                if m:
                    prefix_sender, body = m.group(1), m.group(2)
                    if not sender or sender == chat_username:
                        sender = prefix_sender
                    raw_content = body

            if not sender:
                sender = chat_username

            sender_contact = contacts.get(sender)
            sender_name = sender_contact.display_name if sender_contact else sender
            is_self = bool(self.own_wxid and sender == self.own_wxid)

            msg_type, text = format_message_type_and_text(
                int(row["local_type"] or 0), raw_content
            )
            messages.append(
                Message(
                    chat=chat_username,
                    chat_name=chat_name,
                    is_group=is_group,
                    ts=int(row["create_time"] or 0),
                    sender=sender,
                    sender_name=sender_name,
                    is_self=is_self,
                    type=msg_type,
                    text=text,
                    local_id=int(row["local_id"] or 0),
                    server_id=int(row["server_id"] or 0),
                    sort_seq=int(row["sort_seq"] or 0),
                )
            )

        if last_n is not None:
            messages.reverse()
        return messages

    def _build_md5_to_username(
        self, contacts: dict[str, Contact], shards: list[Path]
    ) -> dict[str, str]:
        mapping: dict[str, str] = {}
        for uname in contacts:
            mapping[msg_table_name(uname)] = uname

        # Also include usernames seen in Name2Id across shards or SessionTable
        session_db = self._get_db("session/session.db")
        if session_db is not None:
            with _open_readonly(session_db) as conn:
                if _table_exists(conn, "SessionTable"):
                    cols = _table_columns(conn, "SessionTable")
                    u_col = _pick_col(cols, "username", "user_name")
                    if u_col:
                        for row in conn.execute(f'SELECT "{u_col}" AS u FROM SessionTable'):
                            u = str(row["u"] or "").strip()
                            if u:
                                mapping.setdefault(msg_table_name(u), u)

        for shard in shards:
            with _open_readonly(shard) as conn:
                for u in self._load_name2id(conn).values():
                    mapping.setdefault(msg_table_name(u), u)

        return mapping

    def get_messages(
        self,
        chat: str,
        *,
        since: str | int | None = None,
        last: int | None = None,
        force: bool = False,
    ) -> list[Message]:
        contacts = self.load_contacts(force=force)
        if chat in contacts:
            chat_username = chat
        else:
            try:
                chat_username = self.resolve_chat(chat).username
            except ChatNotFoundError:
                # Allow passing a raw username/wxid even if not in contact table
                chat_username = chat

        table_name = msg_table_name(chat_username)
        since_ts = parse_since(since)
        shards = self._get_message_shard_paths(force=force)

        results: list[Message] = []
        for shard in shards:
            with _open_readonly(shard) as conn:
                if not _table_exists(conn, table_name):
                    continue
                name2id = self._load_name2id(conn)
                results.extend(
                    self._read_table_messages(
                        conn,
                        table_name,
                        chat_username,
                        contacts,
                        name2id,
                        since_ts=since_ts,
                        last_n=last,
                    )
                )

        results.sort(key=lambda m: (m.ts, m.sort_seq, m.local_id))
        if last is not None and len(results) > last:
            results = results[-last:]
        return results

    def iter_all_messages(
        self,
        *,
        chat: str | None = None,
        since: str | int | None = None,
        force: bool = False,
    ) -> list[Message]:
        if chat is not None:
            return self.get_messages(chat, since=since, force=force)

        contacts = self.load_contacts(force=force)
        shards = self._get_message_shard_paths(force=force)
        table_to_user = self._build_md5_to_username(contacts, shards)
        since_ts = parse_since(since)

        all_msgs: list[Message] = []
        for shard in shards:
            with _open_readonly(shard) as conn:
                name2id = self._load_name2id(conn)
                tables = [
                    str(r["name"])
                    for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'"
                    )
                ]
                for tname in tables:
                    chat_username = table_to_user.get(tname, tname)
                    all_msgs.extend(
                        self._read_table_messages(
                            conn,
                            tname,
                            chat_username,
                            contacts,
                            name2id,
                            since_ts=since_ts,
                        )
                    )

        all_msgs.sort(key=lambda m: (m.ts, m.sort_seq, m.local_id))
        return all_msgs

    def search_messages(
        self,
        keyword: str,
        *,
        chat: str | None = None,
        limit: int = 100,
    ) -> list[Message]:
        kw = keyword.strip().lower()
        if not kw:
            return []
        msgs = self.iter_all_messages(chat=chat)
        matched = [m for m in msgs if kw in m.text.lower()]
        # Return most recent matches up to limit, in chronological order
        if len(matched) > limit:
            matched = matched[-limit:]
        return matched

    def snapshot_cursor(self, *, force: bool = False) -> dict[str, int]:
        """Compute current max sort_seq per chat table across all message shards."""
        contacts = self.load_contacts(force=force)
        shards = self._get_message_shard_paths(force=force)
        table_to_user = self._build_md5_to_username(contacts, shards)
        cursor: dict[str, int] = {}

        for shard in shards:
            with _open_readonly(shard) as conn:
                tables = [
                    str(r["name"])
                    for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'"
                    )
                ]
                for tname in tables:
                    cols = _table_columns(conn, tname)
                    ss_col = _pick_col(cols, "sort_seq", "local_id")
                    if not ss_col:
                        continue
                    row = conn.execute(f'SELECT MAX("{ss_col}") AS m FROM "{tname}"').fetchone()
                    max_val = int(row["m"] or 0) if row else 0
                    chat_key = table_to_user.get(tname, tname)
                    if max_val > cursor.get(chat_key, 0):
                        cursor[chat_key] = max_val
        return cursor

    def get_new_messages(
        self,
        cursor: dict[str, int],
        *,
        limit: int = 200,
        force: bool = False,
    ) -> tuple[list[Message], dict[str, int]]:
        """Return messages strictly newer than cursor (chat -> max sort_seq) and updated cursor."""
        contacts = self.load_contacts(force=force)
        shards = self._get_message_shard_paths(force=force)
        table_to_user = self._build_md5_to_username(contacts, shards)

        new_cursor = dict(cursor)
        new_msgs: list[Message] = []

        for shard in shards:
            with _open_readonly(shard) as conn:
                name2id = self._load_name2id(conn)
                tables = [
                    str(r["name"])
                    for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'"
                    )
                ]
                for tname in tables:
                    chat_key = table_to_user.get(tname, tname)
                    prev_seq = int(cursor.get(chat_key, 0))
                    msgs = self._read_table_messages(
                        conn,
                        tname,
                        chat_key,
                        contacts,
                        name2id,
                        after_sort_seq=prev_seq,
                    )
                    if msgs:
                        max_seq = max(m.sort_seq for m in msgs)
                        if max_seq > new_cursor.get(chat_key, 0):
                            new_cursor[chat_key] = max_seq
                        new_msgs.extend(msgs)

        new_msgs.sort(key=lambda m: (m.ts, m.sort_seq, m.local_id))
        if limit > 0 and len(new_msgs) > limit:
            new_msgs = new_msgs[:limit]
        return new_msgs, new_cursor
