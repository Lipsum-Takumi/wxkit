"""Decrypted SQLite cache with mtime/size invalidation on both main DB and WAL."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from wxkit.crypto import decrypt_database
from wxkit.keys import KeyStore
from wxkit.paths import AccountInfo

DEFAULT_CACHE_ROOT = Path.home() / "Library/Caches/wxkit"


def get_cache_root(cache_root: Path | str | None = None) -> Path:
    if cache_root is not None:
        return Path(cache_root).expanduser()
    env_dir = os.environ.get("WXKIT_CACHE_DIR")
    if env_dir:
        return Path(env_dir).expanduser()
    return DEFAULT_CACHE_ROOT


def _source_fingerprint(src_db: Path) -> dict[str, Any]:
    st = src_db.stat()
    wal = Path(f"{src_db}-wal")
    if wal.exists():
        wst = wal.stat()
        wal_exists = True
        wal_mtime_ns = wst.st_mtime_ns
        wal_size = wst.st_size
    else:
        wal_exists = False
        wal_mtime_ns = 0
        wal_size = 0
    return {
        "src_mtime_ns": st.st_mtime_ns,
        "src_size": st.st_size,
        "wal_exists": wal_exists,
        "wal_mtime_ns": wal_mtime_ns,
        "wal_size": wal_size,
    }


def _meta_path(cached_db: Path) -> Path:
    return Path(f"{cached_db}.meta.json")


def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".wxkit_meta_", suffix=".json", dir=path.parent)
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        tmp_path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def get_cached_db_path(
    account: AccountInfo,
    rel_path: str,
    cache_root: Path | str | None = None,
) -> Path:
    root = get_cache_root(cache_root)
    return root / account.name / rel_path


def ensure_decrypted(
    account: AccountInfo,
    rel_path: str,
    key_store: KeyStore,
    *,
    cache_root: Path | str | None = None,
    force: bool = False,
) -> Path:
    """Return path to an up-to-date decrypted copy of account's rel_path DB."""
    src_db = account.db_storage / rel_path
    if not src_db.exists():
        raise FileNotFoundError(f"Database not found: {src_db}")

    cached_db = get_cached_db_path(account, rel_path, cache_root)
    meta_file = _meta_path(cached_db)
    current_fp = _source_fingerprint(src_db)

    if not force and cached_db.exists() and meta_file.exists():
        try:
            saved_fp = json.loads(meta_file.read_text(encoding="utf-8"))
            if saved_fp == current_fp:
                return cached_db
        except (OSError, json.JSONDecodeError):
            pass

    decrypt_database(
        src_db,
        cached_db,
        rel_path=rel_path,
        key_store=key_store,
    )
    # Re-read fingerprint in case file wasn't modified during copy, or keep pre-copy fp
    # Keeping pre-copy fp is safer: if source changed mid-copy, next call will re-decrypt.
    _write_json_atomic(meta_file, current_fp)
    return cached_db


def get_cursor_path(
    account: AccountInfo,
    cache_root: Path | str | None = None,
) -> Path:
    root = get_cache_root(cache_root)
    return root / account.name / "watch_cursor.json"
