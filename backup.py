"""
backup.py
=========
Automatic, encrypted SQLite backups (Phase 5) using the native backup API.

Why the native ``sqlite3`` backup API?
--------------------------------------
Copying the ``.db`` file while the bot is writing risks a torn snapshot. The
backup API takes a consistent, transactionally-safe copy of a live database
without blocking writers — exactly what we want for an always-on bot.

Encryption
----------
Backups are encrypted with ``BACKUP_KEY`` (a Fernet key) **only** — never with
any wallet material (the non-custodial bot holds none). ``MultiFernet`` is used
so an operator can rotate ``BACKUP_KEY`` (old keys go in ``BACKUP_KEY_OLD``) and
still decrypt historical backups: encryption always uses the *current* key,
decryption tries all.

Retention
---------
The ``BACKUP_KEEP`` most recent ``.enc`` files are retained; older ones are
pruned. A monotonically increasing timestamp in the filename makes ordering
trivial.

The module is import-safe and offline: it touches only the stdlib + cryptography.
"""

from __future__ import annotations

import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Final

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

log = logging.getLogger(__name__)

#: Filename prefix for encrypted backups.
BACKUP_PREFIX: Final[str] = "hypaspist_backup_"

#: Filename suffix for encrypted backups.
BACKUP_SUFFIX: Final[str] = ".db.enc"


class BackupError(RuntimeError):
    """Raised on any backup/restore failure the operator must act on."""


def build_multifernet(current: bytes | None, old: tuple[bytes, ...] = ()) -> MultiFernet:
    """Return a :class:`MultiFernet` (encrypt=current, decrypt=current+old)."""
    if current is None:
        raise BackupError("BACKUP_KEY is not set — refusing to encrypt backups.")
    keys = [Fernet(current), *(Fernet(k) for k in old)]
    return MultiFernet(keys)


def make_backup(
    db_path: str,
    backup_dir: str,
    *,
    current_key: bytes | None,
    old_keys: tuple[bytes, ...] = (),
    keep: int = 14,
    now: datetime | None = None,
) -> Path:
    """Snapshot ``db_path`` into an encrypted ``.enc`` file; prune old backups.

    Returns the path of the newly written backup. Raises :class:`BackupError` on
    failure (missing DB, unset key, IO error).
    """
    src = Path(db_path)
    if not src.exists():
        raise BackupError(f"Database file not found: {db_path}")

    out_dir = Path(backup_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    raw_path = out_dir / f"{BACKUP_PREFIX}{stamp}.db"
    enc_path = out_dir / f"{BACKUP_PREFIX}{stamp}{BACKUP_SUFFIX}"

    # 1) Consistent snapshot via the native backup API.
    try:
        src_conn = sqlite3.connect(db_path)
        dst_conn = sqlite3.connect(str(raw_path))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()
    except sqlite3.Error as exc:
        raise BackupError(f"SQLite backup failed: {exc}") from exc

    # 2) Encrypt and write; remove the plaintext snapshot immediately.
    try:
        raw = raw_path.read_bytes()
        fernet = build_multifernet(current_key, old_keys)
        enc_path.write_bytes(fernet.encrypt(raw))
    except Exception as exc:  # noqa: BLE001
        raise BackupError(f"Backup encryption failed: {exc}") from exc
    finally:
        try:
            raw_path.unlink()
        except OSError:
            pass

    # 3) Prune to the retention limit (newest kept).
    prune_backups(backup_dir, keep=keep)

    log.info("Encrypted DB backup written: %s (%d bytes)", enc_path.name, enc_path.stat().st_size)
    return enc_path


def prune_backups(backup_dir: str, *, keep: int = 14) -> list[Path]:
    """Delete all but the ``keep`` newest ``.enc`` backups. Returns removed paths."""
    out_dir = Path(backup_dir)
    if not out_dir.exists():
        return []
    backups = sorted(out_dir.glob(f"{BACKUP_PREFIX}*{BACKUP_SUFFIX}"), key=lambda p: p.name)
    removed: list[Path] = []
    for old in backups[:-keep] if keep > 0 else backups:
        try:
            old.unlink()
            removed.append(old)
        except OSError as exc:  # pragma: no cover
            log.warning("Could not prune backup %s: %s", old, exc)
    return removed


def restore_backup(
    enc_path: str,
    out_db_path: str,
    *,
    current_key: bytes | None,
    old_keys: tuple[bytes, ...] = (),
) -> Path:
    """Decrypt ``enc_path`` into ``out_db_path``. Returns the written path.

    Encryption is verified before the plaintext is written, so a wrong key or a
    corrupt file fails loudly without leaving a half-written database behind.
    """
    src = Path(enc_path)
    if not src.exists():
        raise BackupError(f"Backup file not found: {enc_path}")
    fernet = build_multifernet(current_key, old_keys)
    try:
        raw = fernet.decrypt(src.read_bytes())
    except InvalidToken as exc:
        raise BackupError(
            "Could not decrypt backup — wrong BACKUP_KEY (or the file is corrupt)."
        ) from exc
    out = Path(out_db_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(raw)
    log.info("Restored backup %s -> %s (%d bytes)", src.name, out.name, len(raw))
    return out


def latest_backup(backup_dir: str) -> Path | None:
    """Return the newest backup path in ``backup_dir``, or ``None``."""
    out_dir = Path(backup_dir)
    if not out_dir.exists():
        return None
    backups = sorted(out_dir.glob(f"{BACKUP_PREFIX}*{BACKUP_SUFFIX}"), key=lambda p: p.name)
    return backups[-1] if backups else None
