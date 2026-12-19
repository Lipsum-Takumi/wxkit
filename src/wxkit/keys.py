"""Load and match user-supplied SQLCipher keys without ever echoing key material."""

from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_KEYS_PATH = Path.home() / ".config/wxkit/keys.json"

_X_LITERAL_RE = re.compile(r"^[xX]'([0-9a-fA-F]+)'$")
_HEX_RE = re.compile(r"^(?:0[xX])?([0-9a-fA-F]+)$")


class KeyConfigError(Exception):
    """Raised when keys.json cannot be read or parsed (never contains key bytes)."""


@dataclass
class KeyStore:
    """In-memory representation of user-provided keys (redacted repr)."""

    path: Path
    exists: bool
    mode_ok: bool = True
    mode_octal: str | None = None
    warnings: list[str] = field(default_factory=list)
    by_db: dict[str, bytes] = field(default_factory=dict, repr=False)
    salted: dict[bytes, bytes] = field(default_factory=dict, repr=False)
    raw_keys: list[bytes] = field(default_factory=list, repr=False)

    @property
    def has_any_key(self) -> bool:
        return bool(self.by_db or self.salted or self.raw_keys)

    @property
    def key_count(self) -> int:
        unique = set(self.by_db.values()) | set(self.salted.values()) | set(self.raw_keys)
        return len(unique)

    def candidates_for(self, rel_path: str, db_salt: bytes | None = None) -> list[bytes]:
        """Return candidate 32-byte keys in priority order: by_db -> salt match -> raw keys."""
        rel_norm = rel_path.replace("\\", "/").lstrip("./")
        base_name = Path(rel_norm).name

        ordered: list[bytes] = []
        seen: set[bytes] = set()

        def _add(k: bytes | None) -> None:
            if k is not None and k not in seen:
                seen.add(k)
                ordered.append(k)

        _add(self.by_db.get(rel_norm))
        _add(self.by_db.get(base_name))
        if db_salt is not None and len(db_salt) == 16:
            _add(self.salted.get(db_salt))
        for k in self.raw_keys:
            _add(k)
        # Also allow keys present in salted/by_db as last-resort fallback? No: keep strict priority
        # unless a key is only in by_db/salted. Wait: if someone put salted keys for another db,
        # those wouldn't match this salt anyway. Only raw_keys are tried generically.
        return ordered


def resolve_keys_path(keys_path: Path | str | None = None) -> Path:
    """Determine keys.json path from explicit arg, WXKIT_KEYS env var, or default."""
    if keys_path is not None:
        return Path(keys_path).expanduser()
    env_path = os.environ.get("WXKIT_KEYS")
    if env_path:
        return Path(env_path).expanduser()
    return DEFAULT_KEYS_PATH


def parse_key_spec(spec: str, source_label: str = "keys.json") -> tuple[bytes, bytes | None]:
    """Parse a key string into (raw_key_32b, optional_salt_16b).

    Accepted forms:
      - "x'<64hex><32hex>'"  (32-byte key + 16-byte salt)
      - "x'<64hex>'"         (32-byte key)
      - "<64hex>"            (32-byte key)
      - "<96hex>"            (32-byte key + 16-byte salt)
    Never includes the input string in error messages.
    """
    if not isinstance(spec, str):
        raise KeyConfigError(f"Key entry in {source_label} must be a string.")

    s = spec.strip()
    m = _X_LITERAL_RE.match(s)
    if m:
        hex_str = m.group(1)
    else:
        m2 = _HEX_RE.match(s)
        if not m2:
            raise KeyConfigError(
                f"Invalid key format in {source_label}: expected 64-hex key or 96-hex key+salt."
            )
        hex_str = m2.group(1)

    if len(hex_str) == 64:
        return bytes.fromhex(hex_str), None
    if len(hex_str) == 96:
        raw = bytes.fromhex(hex_str)
        return raw[:32], raw[32:48]

    raise KeyConfigError(
        f"Invalid key length ({len(hex_str)} hex chars) in {source_label}: "
        "expected 64 hex chars (32-byte key) or 96 hex chars (32-byte key + 16-byte salt)."
    )


def load_keys(keys_path: Path | str | None = None) -> KeyStore:
    """Load keys.json into a KeyStore. Missing file returns an empty KeyStore with exists=False."""
    path = resolve_keys_path(keys_path)
    if not path.exists():
        return KeyStore(path=path, exists=False, mode_ok=False)

    st = path.stat()
    perm = stat.S_IMODE(st.st_mode)
    mode_octal = f"{perm:03o}"
    warnings: list[str] = []
    mode_ok = perm == 0o600
    if not mode_ok:
        warnings.append(
            f"Permissions on {path} are {mode_octal} (expected 600). "
            f"Run: chmod 600 {path}"
        )

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise KeyConfigError(
            f"Failed to parse JSON in {path} (line {exc.lineno}, col {exc.colno})."
        ) from None
    except OSError as exc:
        raise KeyConfigError(f"Cannot read {path}: {exc.strerror or exc}") from None

    if not isinstance(data, dict):
        raise KeyConfigError(f"{path} must contain a JSON object with 'keys' and/or 'by_db'.")

    store = KeyStore(
        path=path,
        exists=True,
        mode_ok=mode_ok,
        mode_octal=mode_octal,
        warnings=warnings,
    )

    raw_list = data.get("keys", [])
    if raw_list is not None:
        if not isinstance(raw_list, list):
            raise KeyConfigError(f"'keys' in {path} must be a JSON array.")
        for idx, item in enumerate(raw_list):
            key_bytes, salt_bytes = parse_key_spec(item, f"keys[{idx}]")
            if salt_bytes is not None:
                store.salted[salt_bytes] = key_bytes
            else:
                if key_bytes not in store.raw_keys:
                    store.raw_keys.append(key_bytes)

    by_db = data.get("by_db", {})
    if by_db is not None:
        if not isinstance(by_db, dict):
            raise KeyConfigError(f"'by_db' in {path} must be a JSON object.")
        for db_rel, item in by_db.items():
            if not isinstance(db_rel, str):
                raise KeyConfigError(f"Keys of 'by_db' in {path} must be strings.")
            key_bytes, salt_bytes = parse_key_spec(item, f"by_db[{db_rel!r}]")
            norm_rel = db_rel.replace("\\", "/").lstrip("./")
            store.by_db[norm_rel] = key_bytes
            if salt_bytes is not None:
                store.salted.setdefault(salt_bytes, key_bytes)

    return store


def keys_format_hint(path: Path | None = None) -> str:
    """Return a concise, safe hint showing the expected keys.json format."""
    target = path or DEFAULT_KEYS_PATH
    return (
        f"Keys file not found at {target}.\n"
        "Create it with chmod 600 using any combination of:\n"
        '{\n'
        '  "keys": [\n'
        '    "x\'<64hex key><32hex salt>\'",\n'
        '    "<64hex key>"\n'
        '  ],\n'
        '  "by_db": {\n'
        '    "message/message_0.db": "<64hex key>"\n'
        '  }\n'
        '}\n'
        "You can also pass --keys <path> or set WXKIT_KEYS=<path>."
    )
