"""Locate WeChat Mac 4.x data directories, accounts, and databases."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

DEFAULT_XWECHAT_ROOT = (
    Path.home()
    / "Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files"
)

SQLITE_HEADER = b"SQLite format 3\x00"
_IGNORED_ROOT_DIRS = {"Backup", "all_users", "old_backup"}
_ACCOUNT_SUFFIX_RE = re.compile(r"_[0-9a-fA-F]{4}$")
_MSG_SHARD_RE = re.compile(r"^message/message_(\d+)\.db$")


@dataclass(frozen=True)
class AccountInfo:
    """Discovered WeChat 4.x account directory."""

    name: str
    wxid: str
    root: Path
    db_storage: Path


def get_xwechat_root(root: Path | str | None = None) -> Path:
    """Resolve the xwechat_files root directory."""
    if root is not None:
        return Path(root).expanduser()
    env_root = os.environ.get("WXKIT_DATA_ROOT")
    if env_root:
        return Path(env_root).expanduser()
    return DEFAULT_XWECHAT_ROOT


def _discover_login_wxids(root: Path) -> list[str]:
    login_dir = root / "all_users" / "login"
    if not login_dir.is_dir():
        return []
    return sorted(p.name for p in login_dir.iterdir() if p.is_dir())


def _infer_wxid(account_dir_name: str, login_wxids: list[str]) -> str:
    for wxid in login_wxids:
        if account_dir_name == wxid or account_dir_name.startswith(f"{wxid}_"):
            return wxid
    return _ACCOUNT_SUFFIX_RE.sub("", account_dir_name)


def discover_accounts(root: Path | str | None = None) -> list[AccountInfo]:
    """Find all WeChat 4.x account folders containing a db_storage directory."""
    base = get_xwechat_root(root)
    if not base.is_dir():
        return []
    login_wxids = _discover_login_wxids(base)
    accounts: list[AccountInfo] = []
    for entry in sorted(base.iterdir(), key=lambda p: p.name):
        if not entry.is_dir() or entry.name in _IGNORED_ROOT_DIRS:
            continue
        db_storage = entry / "db_storage"
        if db_storage.is_dir():
            accounts.append(
                AccountInfo(
                    name=entry.name,
                    wxid=_infer_wxid(entry.name, login_wxids),
                    root=entry,
                    db_storage=db_storage,
                )
            )
    return accounts


def resolve_account(
    root: Path | str | None = None,
    account: str | None = None,
) -> AccountInfo:
    """Resolve a single WeChat account directory."""
    accounts = discover_accounts(root)
    if not accounts:
        base = get_xwechat_root(root)
        raise FileNotFoundError(
            f"No WeChat 4.x account directory found under {base}"
        )

    if account:
        for acc in accounts:
            if acc.name == account or acc.wxid == account:
                return acc
        available = ", ".join(f"{a.name} ({a.wxid})" for a in accounts)
        raise FileNotFoundError(
            f"Account '{account}' not found. Available: {available}"
        )

    if len(accounts) == 1:
        return accounts[0]

    # Pick the most recently active account by session.db or message_0.db mtime
    def _activity_mtime(acc: AccountInfo) -> float:
        for rel in ("session/session.db", "message/message_0.db"):
            p = acc.db_storage / rel
            wal = Path(f"{p}-wal")
            times = []
            if p.exists():
                times.append(p.stat().st_mtime)
            if wal.exists():
                times.append(wal.stat().st_mtime)
            if times:
                return max(times)
        return acc.db_storage.stat().st_mtime

    return max(accounts, key=_activity_mtime)


def list_databases(db_storage: Path) -> list[tuple[str, Path]]:
    """Return sorted (relative_posix_path, absolute_path) for all *.db files."""
    if not db_storage.is_dir():
        return []
    dbs: list[tuple[str, Path]] = []
    for path in db_storage.rglob("*.db"):
        if path.is_file():
            rel = path.relative_to(db_storage).as_posix()
            dbs.append((rel, path))
    dbs.sort(key=lambda item: item[0])
    return dbs


def list_message_shards(db_storage: Path) -> list[tuple[str, Path]]:
    """Return numerically sorted message/message_<N>.db shards."""
    shards: list[tuple[int, str, Path]] = []
    for rel, path in list_databases(db_storage):
        m = _MSG_SHARD_RE.match(rel)
        if m:
            shards.append((int(m.group(1)), rel, path))
    shards.sort(key=lambda item: item[0])
    return [(rel, path) for _, rel, path in shards]


def is_plaintext_sqlite(path: Path) -> bool:
    """Check whether a file starts with the standard SQLite 3 header."""
    try:
        with path.open("rb") as f:
            return f.read(16) == SQLITE_HEADER
    except OSError:
        return False
