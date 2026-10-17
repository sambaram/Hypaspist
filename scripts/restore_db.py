#!/usr/bin/env python3
"""
scripts/restore_db.py
=====================
Restore an encrypted Hypaspist database backup (Phase 5).

Usage
-----
    # Restore the newest backup into a fresh path (safe default):
    BACKUP_KEY="<key>=" python scripts/restore_db.py --out restored.db

    # Restore a specific backup file:
    BACKUP_KEY="<key>=" python scripts/restore_db.py \
        --backup backups/hypaspist_backup_20240101T000000Z.db.enc --out restored.db

    # Overwrite the live database (DANGEROUS — stop the bot first):
    BACKUP_KEY="<key>=" python scripts/restore_db.py --out hypaspist.db --force

Decryption tries BACKUP_KEY then any BACKUP_KEY_OLD keys, matching rotation.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backup import BackupError, latest_backup, restore_backup  # noqa: E402


def _keys_from_env() -> tuple[bytes | None, tuple[bytes, ...]]:
    current = os.getenv("BACKUP_KEY", "").strip()
    old = os.getenv("BACKUP_KEY_OLD", "").strip()
    old_keys = tuple(k.strip().encode("ascii") for k in old.split(",") if k.strip())
    return (current.encode("ascii") if current else None), old_keys


def main() -> int:
    parser = argparse.ArgumentParser(description="Restore a Hypaspist DB backup.")
    parser.add_argument("--backup", default=None, help="path to a .db.enc file (default: newest)")
    parser.add_argument("--backup-dir", default=os.getenv("BACKUP_DIR", "backups"))
    parser.add_argument("--out", default="restored.db", help="output database path")
    parser.add_argument("--force", action="store_true", help="overwrite the output if it exists")
    args = parser.parse_args()

    current, old = _keys_from_env()
    if current is None:
        print("ERROR: BACKUP_KEY must be set to decrypt a backup.", file=sys.stderr)
        return 2

    src = args.backup or (str(latest_backup(args.backup_dir)) if latest_backup(args.backup_dir) else None)
    if src is None:
        print(f"ERROR: no backups found in {args.backup_dir!r}.", file=sys.stderr)
        return 2

    out = Path(args.out)
    if out.exists() and not args.force:
        print(f"ERROR: {out} already exists. Pass --force to overwrite.", file=sys.stderr)
        return 2

    try:
        restored = restore_backup(src, str(out), current_key=current, old_keys=old)
    except BackupError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(f"Restored {src} -> {restored}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
