"""SQLCipher 4 page decryption, HMAC-SHA512 verification, and WAL merging for WeChat Mac 4.x."""

from __future__ import annotations

import hashlib
import hmac
import os
import shutil
import struct
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from wxkit.keys import KeyStore

PAGE_SIZE = 4096
SALT_SIZE = 16
IV_SIZE = 16
HMAC_SIZE = 64
RESERVE_SIZE = IV_SIZE + HMAC_SIZE  # 80 bytes
SQLITE_HEADER = b"SQLite format 3\x00"
HMAC_SALT_MASK = 0x3A
HMAC_KDF_ITER = 2

WAL_HEADER_SIZE = 32
WAL_FRAME_HEADER_SIZE = 24
WAL_MAGIC_LE = 0x377F0682
WAL_MAGIC_BE = 0x377F0683


class CryptoError(Exception):
    """Base decryption error (never contains key material)."""


class KeyMismatch(CryptoError):
    """Raised when no supplied key matches a database's page 1 HMAC."""

    def __init__(self, db_name: str, detail: str = "") -> None:
        self.db_name = db_name
        msg = f"Key mismatch for database: {db_name}"
        if detail:
            msg = f"{msg} ({detail})"
        super().__init__(msg)


class CorruptPage(CryptoError):
    """Raised when a non-first page fails HMAC verification."""

    def __init__(self, db_name: str, page_no: int) -> None:
        self.db_name = db_name
        self.page_no = page_no
        super().__init__(f"HMAC verification failed on page {page_no} of {db_name}")


def derive_mac_key(raw_key: bytes, salt: bytes) -> bytes:
    """Derive 32-byte HMAC-SHA512 key from 32-byte raw AES key and 16-byte DB salt."""
    if len(raw_key) != 32:
        raise ValueError("raw_key must be 32 bytes")
    if len(salt) != SALT_SIZE:
        raise ValueError("salt must be 16 bytes")
    hmac_salt = bytes(b ^ HMAC_SALT_MASK for b in salt)
    return hashlib.pbkdf2_hmac("sha512", raw_key, hmac_salt, HMAC_KDF_ITER, dklen=32)


def verify_page_hmac(mac_key: bytes, page: bytes, page_no: int) -> bool:
    """Verify SQLCipher 4 HMAC-SHA512 for a 1-based page number."""
    if len(page) != PAGE_SIZE:
        return False
    offset = SALT_SIZE if page_no == 1 else 0
    # HMAC covers encrypted content + IV + little-endian uint32 page_no
    mac_input = page[offset : PAGE_SIZE - HMAC_SIZE] + struct.pack("<I", page_no)
    expected = page[PAGE_SIZE - HMAC_SIZE : PAGE_SIZE]
    computed = hmac.new(mac_key, mac_input, hashlib.sha512).digest()
    return hmac.compare_digest(computed, expected)


def decrypt_page(
    raw_key: bytes,
    mac_key: bytes,
    page: bytes,
    page_no: int,
    db_name: str = "",
) -> bytes:
    """Verify HMAC and decrypt a single 4096-byte SQLCipher 4 page."""
    if len(page) != PAGE_SIZE:
        raise CorruptPage(db_name, page_no)

    if not verify_page_hmac(mac_key, page, page_no):
        if page_no == 1:
            raise KeyMismatch(db_name)
        raise CorruptPage(db_name, page_no)

    offset = SALT_SIZE if page_no == 1 else 0
    enc = page[offset : PAGE_SIZE - RESERVE_SIZE]
    iv = page[PAGE_SIZE - RESERVE_SIZE : PAGE_SIZE - HMAC_SIZE]
    reserve = page[PAGE_SIZE - RESERVE_SIZE : PAGE_SIZE]

    cipher = Cipher(algorithms.AES(raw_key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    dec = decryptor.update(enc) + decryptor.finalize()

    if page_no == 1:
        return SQLITE_HEADER + dec + reserve
    return dec + reserve


def read_db_salt(db_path: Path) -> bytes | None:
    """Read the 16-byte salt from an encrypted database, or None if plaintext/too small."""
    with db_path.open("rb") as f:
        head = f.read(SALT_SIZE)
    if len(head) < SALT_SIZE or head == SQLITE_HEADER:
        return None
    return head


def verify_key_for_db(db_path: Path, raw_key: bytes) -> bool:
    """Test whether raw_key decrypts page 1 of db_path (HMAC check only)."""
    with db_path.open("rb") as f:
        page1 = f.read(PAGE_SIZE)
    if len(page1) < PAGE_SIZE:
        return False
    if page1[:16] == SQLITE_HEADER:
        return True
    salt = page1[:SALT_SIZE]
    mac_key = derive_mac_key(raw_key, salt)
    return verify_page_hmac(mac_key, page1, 1)


def find_matching_key(
    db_path: Path,
    rel_path: str,
    key_store: KeyStore,
) -> bytes | None:
    """Find the matching 32-byte key for db_path from key_store.

    Returns None if the database is already plaintext SQLite.
    Raises KeyMismatch if encrypted and no candidate key validates page 1 HMAC.
    """
    with db_path.open("rb") as f:
        page1 = f.read(PAGE_SIZE)
    if len(page1) == 0:
        return None
    if page1[:16] == SQLITE_HEADER:
        return None
    if len(page1) < PAGE_SIZE:
        raise KeyMismatch(rel_path, "file smaller than one 4096-byte page")

    salt = page1[:SALT_SIZE]
    candidates = key_store.candidates_for(rel_path, salt)
    if not candidates:
        raise KeyMismatch(rel_path, "no candidate keys available")

    for raw_key in candidates:
        mac_key = derive_mac_key(raw_key, salt)
        if verify_page_hmac(mac_key, page1, 1):
            return raw_key

    raise KeyMismatch(rel_path)


def _parse_committed_wal_frames(wal_path: Path) -> tuple[dict[int, bytes], int]:
    """Parse committed WAL frames up to the last commit frame with matching header salts.

    Returns (page_no -> encrypted_page_bytes, last_commit_db_size_pages).
    """
    if not wal_path.exists():
        return {}, 0

    wal_data = wal_path.read_bytes()
    if len(wal_data) < WAL_HEADER_SIZE:
        return {}, 0

    magic, _fmt_ver, page_size, _ckpt_seq, hdr_salt1, hdr_salt2 = struct.unpack(
        ">IIIIII", wal_data[:24]
    )
    if magic not in (WAL_MAGIC_LE, WAL_MAGIC_BE):
        return {}, 0
    if page_size != PAGE_SIZE:
        return {}, 0

    frame_stride = WAL_FRAME_HEADER_SIZE + page_size
    offset = WAL_HEADER_SIZE

    committed_pages: dict[int, bytes] = {}
    pending_tx: list[tuple[int, bytes]] = []
    last_commit_db_size = 0

    while offset + frame_stride <= len(wal_data):
        page_no, db_size_after_commit, f_salt1, f_salt2 = struct.unpack(
            ">IIII", wal_data[offset : offset + 16]
        )
        if page_no == 0:
            break
        if f_salt1 != hdr_salt1 or f_salt2 != hdr_salt2:
            break

        page_bytes = wal_data[
            offset + WAL_FRAME_HEADER_SIZE : offset + frame_stride
        ]
        pending_tx.append((page_no, page_bytes))

        if db_size_after_commit != 0:
            for pno, pdata in pending_tx:
                committed_pages[pno] = pdata
            pending_tx.clear()
            last_commit_db_size = db_size_after_commit

        offset += frame_stride

    return committed_pages, last_commit_db_size


def decrypt_database(
    src_db: Path,
    out_db: Path,
    raw_key: bytes | None = None,
    *,
    rel_path: str | None = None,
    key_store: KeyStore | None = None,
) -> Path:
    """Copy src_db (and optional -wal) to a temp dir, decrypt + merge WAL, and atomically write out_db.

    If raw_key is None, key_store must be provided to resolve the key.
    """
    db_name = rel_path or src_db.name
    out_db.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="wxkit_snap_") as snap_dir_str:
        snap_dir = Path(snap_dir_str)
        snap_db = snap_dir / src_db.name
        shutil.copy2(src_db, snap_db)

        src_wal = Path(f"{src_db}-wal")
        snap_wal = snap_dir / f"{src_db.name}-wal"
        if src_wal.exists() and src_wal.stat().st_size > 0:
            shutil.copy2(src_wal, snap_wal)

        # Handle plaintext SQLite databases cleanly
        with snap_db.open("rb") as f:
            head = f.read(16)
        if head == SQLITE_HEADER:
            fd, tmp_name = tempfile.mkstemp(
                prefix=".wxkit_tmp_", suffix=".db", dir=out_db.parent
            )
            os.close(fd)
            tmp_out = Path(tmp_name)
            try:
                shutil.copy2(snap_db, tmp_out)
                os.chmod(tmp_out, 0o600)
                os.replace(tmp_out, out_db)
            except Exception:
                tmp_out.unlink(missing_ok=True)
                raise
            return out_db

        if raw_key is None:
            if key_store is None:
                raise KeyMismatch(db_name, "no key or key_store provided")
            raw_key = find_matching_key(snap_db, db_name, key_store)
            if raw_key is None:
                # Empty file
                out_db.write_bytes(b"")
                os.chmod(out_db, 0o600)
                return out_db

        file_size = snap_db.stat().st_size
        if file_size == 0:
            out_db.write_bytes(b"")
            os.chmod(out_db, 0o600)
            return out_db
        if file_size % PAGE_SIZE != 0:
            raise CorruptPage(db_name, (file_size // PAGE_SIZE) + 1)

        total_pages = file_size // PAGE_SIZE
        with snap_db.open("rb") as f:
            salt = f.read(SALT_SIZE)
        mac_key = derive_mac_key(raw_key, salt)

        fd, tmp_name = tempfile.mkstemp(
            prefix=".wxkit_tmp_", suffix=".db", dir=out_db.parent
        )
        os.close(fd)
        tmp_out = Path(tmp_name)

        try:
            with snap_db.open("rb") as fin, tmp_out.open("wb+") as fout:
                for page_no in range(1, total_pages + 1):
                    enc_page = fin.read(PAGE_SIZE)
                    dec_page = decrypt_page(raw_key, mac_key, enc_page, page_no, db_name)
                    fout.write(dec_page)

                # Merge committed WAL frames if present
                if snap_wal.exists():
                    wal_pages, last_commit_db_size = _parse_committed_wal_frames(snap_wal)
                    if wal_pages:
                        max_page = max(total_pages, max(wal_pages.keys()))
                        if last_commit_db_size > 0:
                            max_page = max(max_page, last_commit_db_size)
                        target_size = max_page * PAGE_SIZE
                        fout.seek(0, os.SEEK_END)
                        cur_size = fout.tell()
                        if cur_size < target_size:
                            fout.truncate(target_size)

                        for page_no, enc_wal_page in sorted(wal_pages.items()):
                            dec_wal_page = decrypt_page(
                                raw_key, mac_key, enc_wal_page, page_no, db_name
                            )
                            fout.seek((page_no - 1) * PAGE_SIZE)
                            fout.write(dec_wal_page)

                        if last_commit_db_size > 0:
                            fout.truncate(last_commit_db_size * PAGE_SIZE)

            os.chmod(tmp_out, 0o600)
            os.replace(tmp_out, out_db)
        except Exception:
            tmp_out.unlink(missing_ok=True)
            raise

    return out_db
