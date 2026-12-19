"""Tests for SQLCipher 4 decryption, WAL merging, key matching, and cache invalidation."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

from wxkit.cache import ensure_decrypted
from wxkit.crypto import KeyMismatch, decrypt_database, read_db_salt
from wxkit.keys import KeyConfigError, load_keys
from wxkit.paths import AccountInfo


def _find_sqlcipher() -> str:
    for candidate in (
        shutil.which("sqlcipher"),
        "/opt/homebrew/bin/sqlcipher",
        "/usr/local/bin/sqlcipher",
    ):
        if candidate and Path(candidate).exists():
            return candidate
    pytest.fail("sqlcipher CLI not found; install with `brew install sqlcipher`.")


def _run_sqlcipher(db_path: Path, sql: str) -> None:
    exe = _find_sqlcipher()
    proc = subprocess.run(
        [exe, str(db_path)],
        input=sql,
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"sqlcipher failed ({proc.returncode}): {proc.stderr}\n{proc.stdout}")


def test_decrypt_roundtrip(tmp_path: Path) -> None:
    raw_key_hex = secrets.token_hex(32)
    wrong_key_hex = secrets.token_hex(32)
    enc_db = tmp_path / "encrypted.db"

    row_count = 3000
    sql_lines = [
        f"PRAGMA key = \"x'{raw_key_hex}'\";",
        "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL, payload TEXT NOT NULL);",
        "BEGIN TRANSACTION;",
    ]
    for i in range(1, row_count + 1):
        sql_lines.append(
            f"INSERT INTO items (id, label, payload) VALUES ({i}, 'row-{i:04d}', 'payload-data-block-{i:04d}-abcdefghij');"
        )
    sql_lines.append("COMMIT;")
    _run_sqlcipher(enc_db, "\n".join(sql_lines) + "\n")

    # Confirm DB is encrypted and spans multiple 4096-byte pages
    assert enc_db.stat().st_size > 4096 * 4
    salt = read_db_salt(enc_db)
    assert salt is not None and len(salt) == 16

    # Verify raw decrypt + sqlite3 readback
    out_db = tmp_path / "decrypted.db"
    decrypt_database(enc_db, out_db, raw_key=bytes.fromhex(raw_key_hex))

    # Reserve byte at offset 20 in SQLite header must be 80
    header = out_db.read_bytes()[:100]
    assert header[:16] == b"SQLite format 3\x00"
    assert header[20] == 80

    with sqlite3.connect(out_db) as conn:
        assert conn.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"
        count = conn.execute("SELECT COUNT(*) FROM items;").fetchone()[0]
        assert count == row_count
        first = conn.execute("SELECT id, label, payload FROM items WHERE id = 1;").fetchone()
        last = conn.execute(
            "SELECT id, label, payload FROM items WHERE id = ?;", (row_count,)
        ).fetchone()
        assert first == (1, "row-0001", "payload-data-block-0001-abcdefghij")
        assert last == (
            row_count,
            f"row-{row_count:04d}",
            f"payload-data-block-{row_count:04d}-abcdefghij",
        )

    # Wrong key must raise KeyMismatch and must NOT echo key material
    with pytest.raises(KeyMismatch) as exc_info:
        decrypt_database(enc_db, tmp_path / "bad.db", raw_key=bytes.fromhex(wrong_key_hex))
    assert wrong_key_hex not in str(exc_info.value)

    # KeyStore matching: salted key x'<64hex><32hex>'
    keys_file = tmp_path / "keys.json"
    keys_file.write_text(
        json.dumps({"keys": [f"x'{raw_key_hex}{salt.hex()}'"]}),
        encoding="utf-8",
    )
    os.chmod(keys_file, 0o600)
    ks = load_keys(keys_file)
    assert ks.exists and ks.mode_ok and not ks.warnings
    assert raw_key_hex not in repr(ks)

    out_db2 = tmp_path / "decrypted_via_store.db"
    decrypt_database(enc_db, out_db2, rel_path="message/message_0.db", key_store=ks)
    with sqlite3.connect(out_db2) as conn:
        assert conn.execute("SELECT COUNT(*) FROM items;").fetchone()[0] == row_count

    # Non-600 permissions should emit a warning
    os.chmod(keys_file, 0o644)
    ks_warn = load_keys(keys_file)
    assert not ks_warn.mode_ok
    assert ks_warn.warnings

    # Malformed key entry raises KeyConfigError without echoing secret
    bad_keys = tmp_path / "bad_keys.json"
    fake_secret = "not-a-valid-hex-secret-token"
    bad_keys.write_text(json.dumps({"keys": [fake_secret]}), encoding="utf-8")
    os.chmod(bad_keys, 0o600)
    with pytest.raises(KeyConfigError) as cfg_err:
        load_keys(bad_keys)
    assert fake_secret not in str(cfg_err.value)


def test_wal(tmp_path: Path) -> None:
    raw_key_hex = secrets.token_hex(32)
    live_dir = tmp_path / "live"
    snap_dir = tmp_path / "snap"
    live_dir.mkdir()
    snap_dir.mkdir()

    live_db = live_dir / "wal_test.db"
    snap_db = snap_dir / "wal_test.db"
    snap_wal = snap_dir / "wal_test.db-wal"

    copy_script = tmp_path / "copy_open_wal.py"
    copy_script.write_text(
        "import shutil, sys\n"
        "src_db, dst_db, dst_wal = sys.argv[1], sys.argv[2], sys.argv[3]\n"
        "shutil.copy2(src_db, dst_db)\n"
        "shutil.copy2(src_db + '-wal', dst_wal)\n",
        encoding="utf-8",
    )

    sql = f"""
PRAGMA key = "x'{raw_key_hex}'";
PRAGMA journal_mode = WAL;
PRAGMA wal_autocheckpoint = 0;
CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL);
INSERT INTO notes (id, body) VALUES (1, 'initial-before-checkpoint');
PRAGMA wal_checkpoint(TRUNCATE);
INSERT INTO notes (id, body) VALUES (2, 'wal-only-row-alpha');
INSERT INTO notes (id, body) VALUES (3, 'wal-only-row-beta');
INSERT INTO notes (id, body) VALUES (4, 'wal-only-row-gamma-' || printf('%03000d', 42));
.shell python3 "{copy_script}" "{live_db}" "{snap_db}" "{snap_wal}"
"""
    _run_sqlcipher(live_db, sql)

    assert snap_db.exists()
    assert snap_wal.exists() and snap_wal.stat().st_size > 32

    # First decrypt ONLY snap_db (without WAL) to prove rows 2..4 are genuinely only in WAL
    no_wal_dir = tmp_path / "no_wal"
    no_wal_dir.mkdir()
    shutil.copy2(snap_db, no_wal_dir / "wal_test.db")
    dec_no_wal = tmp_path / "dec_no_wal.db"
    decrypt_database(
        no_wal_dir / "wal_test.db",
        dec_no_wal,
        raw_key=bytes.fromhex(raw_key_hex),
    )
    with sqlite3.connect(dec_no_wal) as conn:
        ids_without_wal = [r[0] for r in conn.execute("SELECT id FROM notes ORDER BY id;")]
    assert ids_without_wal == [1]

    # Now decrypt snap_db WITH snap_wal present — must include WAL rows 2..4!
    dec_with_wal = tmp_path / "dec_with_wal.db"
    decrypt_database(snap_db, dec_with_wal, raw_key=bytes.fromhex(raw_key_hex))
    with sqlite3.connect(dec_with_wal) as conn:
        assert conn.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"
        rows = conn.execute("SELECT id, body FROM notes ORDER BY id;").fetchall()
    assert [r[0] for r in rows] == [1, 2, 3, 4]
    assert rows[1][1] == "wal-only-row-alpha"
    assert rows[2][1] == "wal-only-row-beta"
    assert rows[3][1].startswith("wal-only-row-gamma-")

    # Verify cache invalidation detects WAL addition
    acc_root = tmp_path / "xwechat" / "me_abcd"
    db_storage = acc_root / "db_storage"
    (db_storage / "message").mkdir(parents=True)
    shutil.copy2(snap_db, db_storage / "message" / "message_0.db")

    keys_file = tmp_path / "keys_wal.json"
    keys_file.write_text(json.dumps({"keys": [raw_key_hex]}), encoding="utf-8")
    os.chmod(keys_file, 0o600)
    ks = load_keys(keys_file)
    acc = AccountInfo(name="me_abcd", wxid="me", root=acc_root, db_storage=db_storage)
    cache_root = tmp_path / "cache"

    cached1 = ensure_decrypted(acc, "message/message_0.db", ks, cache_root=cache_root)
    with sqlite3.connect(cached1) as conn:
        assert [r[0] for r in conn.execute("SELECT id FROM notes ORDER BY id;")] == [1]

    # Drop in -wal -> cache must auto-invalidate and re-decrypt with WAL merged
    shutil.copy2(snap_wal, db_storage / "message" / "message_0.db-wal")
    cached2 = ensure_decrypted(acc, "message/message_0.db", ks, cache_root=cache_root)
    with sqlite3.connect(cached2) as conn:
        assert [r[0] for r in conn.execute("SELECT id FROM notes ORDER BY id;")] == [1, 2, 3, 4]
