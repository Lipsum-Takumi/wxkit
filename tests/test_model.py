"""Tests for WeChat 4.x data model parsing (zstd, group prefix, XML type 49, JSONL schema)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
import zstandard as zstd

from wxkit.model import (
    AmbiguousChatError,
    ChatNotFoundError,
    WeChatStore,
    msg_table_name,
)


def _create_fixture_dbs(root: Path) -> Path:
    (root / "contact").mkdir(parents=True)
    (root / "session").mkdir(parents=True)
    (root / "message").mkdir(parents=True)

    # 1. contact/contact.db
    with sqlite3.connect(root / "contact" / "contact.db") as conn:
        conn.execute(
            """
            CREATE TABLE contact (
                username TEXT PRIMARY KEY,
                alias TEXT,
                remark TEXT,
                nick_name TEXT
            )
            """
        )
        conn.executemany(
            "INSERT INTO contact (username, alias, remark, nick_name) VALUES (?, ?, ?, ?)",
            [
                ("wxid_me", "me_alias", "", "Me"),
                ("wxid_alice", "alice_a", "Alice Remark", "Alice Nick"),
                ("wxid_bob", "", "", "Bob Nick"),
                ("wxid_bob2", "", "Bob Work", "Robert"),
                ("123456@chatroom", "", "", "Project Group"),
            ],
        )

    # 2. session/session.db
    with sqlite3.connect(root / "session" / "session.db") as conn:
        conn.execute(
            """
            CREATE TABLE SessionTable (
                username TEXT PRIMARY KEY,
                summary TEXT,
                last_timestamp INTEGER,
                unread_count INTEGER
            )
            """
        )
        conn.executemany(
            "INSERT INTO SessionTable VALUES (?, ?, ?, ?)",
            [
                ("123456@chatroom", "Alice: 链接分享", 1765856400, 2),
                ("wxid_alice", "Hi there", 1765856000, 0),
            ],
        )

    # 3. message/message_0.db
    cctx = zstd.ZstdCompressor()
    zstd_text = cctx.compress("你好，这是一条 zstd 压缩消息".encode("utf-8"))
    xml_type49 = (
        "wxid_alice:\n"
        "<msg><appmsg><title>周报文档.pdf</title><des>本周进度</des></appmsg></msg>"
    )
    zstd_xml = cctx.compress(xml_type49.encode("utf-8"))

    group_table = msg_table_name("123456@chatroom")
    alice_table = msg_table_name("wxid_alice")

    with sqlite3.connect(root / "message" / "message_0.db") as conn:
        conn.execute("CREATE TABLE Name2Id (user_name TEXT)")
        conn.execute("INSERT INTO Name2Id (rowid, user_name) VALUES (1, 'wxid_me')")
        conn.execute("INSERT INTO Name2Id (rowid, user_name) VALUES (2, 'wxid_alice')")
        conn.execute("INSERT INTO Name2Id (rowid, user_name) VALUES (3, 'wxid_bob')")

        for tname in (group_table, alice_table):
            conn.execute(
                f"""
                CREATE TABLE "{tname}" (
                    local_id INTEGER PRIMARY KEY,
                    server_id INTEGER,
                    local_type INTEGER,
                    sort_seq INTEGER,
                    real_sender_id INTEGER,
                    create_time INTEGER,
                    status INTEGER,
                    message_content BLOB,
                    packed_info_data BLOB
                )
                """
            )

        # Direct chat with Alice
        conn.executemany(
            f'INSERT INTO "{alice_table}" VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                (1, 1001, 1, 10, 2, 1765855000, 3, zstd_text, b""),
                (2, 1002, 1, 20, 1, 1765855100, 2, "收到，马上看", b""),
                (3, 1003, 3, 30, 2, 1765855200, 3, "<msg><img /></msg>", b""),
            ],
        )

        # Group chat messages: prefixed sender, zstd type-49 XML, self message, unknown type
        conn.executemany(
            f'INSERT INTO "{group_table}" VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                (1, 2001, 1, 100, 0, 1765856000, 3, "wxid_bob:\n大家下午好", b""),
                (2, 2002, 49, 110, 2, 1765856100, 3, zstd_xml, b""),
                (3, 2003, 1, 120, 1, 1765856200, 2, "好的，已同步", b""),
                (
                    4,
                    2004,
                    99999,
                    130,
                    3,
                    1765856300,
                    3,
                    "wxid_bob:\n<msg><title>自定义卡片</title></msg>",
                    b"",
                ),
            ],
        )

    return root


def test_model(tmp_path: Path) -> None:
    db_root = _create_fixture_dbs(tmp_path)
    store = WeChatStore.from_decrypted_dir(db_root, own_wxid="wxid_me")

    # Sessions
    sessions = store.list_sessions(limit=10)
    assert len(sessions) == 2
    assert sessions[0].username == "123456@chatroom"
    assert sessions[0].chat_name == "Project Group"
    assert sessions[0].is_group is True
    assert sessions[0].unread_count == 2

    # Chat resolution: exact, partial, ambiguous, missing
    assert store.resolve_chat("Alice Remark").username == "wxid_alice"
    assert store.resolve_chat("Alice Nick").username == "wxid_alice"
    assert store.resolve_chat("Project").username == "123456@chatroom"
    with pytest.raises(AmbiguousChatError) as amb:
        store.resolve_chat("Bob")
    assert "wxid_bob" in str(amb.value) and "wxid_bob2" in str(amb.value)
    with pytest.raises(ChatNotFoundError):
        store.resolve_chat("NobodyHere")

    # Direct chat: zstd decompression, is_self, image type
    alice_msgs = store.get_messages("Alice Remark")
    assert len(alice_msgs) == 3
    m0 = alice_msgs[0].to_dict()
    expected_keys = {
        "chat",
        "chat_name",
        "is_group",
        "ts",
        "time",
        "sender",
        "sender_name",
        "is_self",
        "type",
        "text",
        "local_id",
        "server_id",
        "sort_seq",
    }
    assert set(m0.keys()) == expected_keys
    assert m0["chat"] == "wxid_alice"
    assert m0["chat_name"] == "Alice Remark"
    assert m0["is_group"] is False
    assert m0["sender"] == "wxid_alice"
    assert m0["sender_name"] == "Alice Remark"
    assert m0["is_self"] is False
    assert m0["type"] == "text"
    assert m0["text"] == "你好，这是一条 zstd 压缩消息"
    assert m0["time"].endswith("+08:00")

    assert alice_msgs[1].is_self is True
    assert alice_msgs[1].text == "收到，马上看"
    assert alice_msgs[2].type == "image"
    assert alice_msgs[2].text == "[图片]"

    # Group chat: prefix sender split, zstd + XML type 49 title extraction, unknown type
    group_msgs = store.get_messages("Project Group")
    assert len(group_msgs) == 4
    assert group_msgs[0].is_group is True
    assert group_msgs[0].sender == "wxid_bob"
    assert group_msgs[0].sender_name == "Bob Nick"
    assert group_msgs[0].text == "大家下午好"

    assert group_msgs[1].sender == "wxid_alice"
    assert group_msgs[1].sender_name == "Alice Remark"
    assert group_msgs[1].type == "app"
    assert group_msgs[1].text == "周报文档.pdf"

    assert group_msgs[2].is_self is True
    assert group_msgs[2].text == "好的，已同步"

    assert group_msgs[3].type == "other:99999"
    assert group_msgs[3].text == "自定义卡片"

    # Search & cursor incremental read
    hits = store.search_messages("周报文档")
    assert len(hits) == 1 and hits[0].chat == "123456@chatroom"

    cursor = store.snapshot_cursor()
    assert cursor["wxid_alice"] == 30
    assert cursor["123456@chatroom"] == 130
    new_msgs, updated = store.get_new_messages({"wxid_alice": 10, "123456@chatroom": 120})
    assert [m.sort_seq for m in new_msgs] == [20, 30, 130]
    assert updated["wxid_alice"] == 30
    assert updated["123456@chatroom"] == 130
