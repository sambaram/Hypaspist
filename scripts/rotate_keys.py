#!/usr/bin/env python3
"""
scripts/rotate_keys.py
======================
Rotate the ``BACKUP_KEY`` used to encrypt database backups (Phase 4).

Context
-------
Under the non-custodial model Hypaspist stores **no user private keys**, so there
is nothing to re-encrypt in the database. The only symmetric key is
``BACKUP_KEY`` (encrypts backup files / admin exports). Rotation therefore means:
re-encrypt every existing ``.enc`` backup from the old key(s) to the new key.

Usage
-----
    # Dry run (default): report what WOULD be re-encrypted, change nothing.
    python scripts/rotate_keys.py

    # Actually rotate (old key supplied so historical backups still decrypt):
    BACKUP_KEY_OLD="<old>=,<older>=" BACKUP_KEY="<new>=" \
        python scripts/rotate_keys.py --apply

Safety
------
* Dry-run by default. ``--apply`` is required to write anything.
* Each re-encrypted file is written to a temp path and atomically renamed, so a
  crash never leaves a half-written backup.
* Nothing is deleted until the new file is verified decryptable.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

# Allow running from the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.fernet import Fernet, InvalidToken, MultiFernet  # noqa: E402

from backup import BACKUP_PREFIX, BACKUP_SUFFIX  # noqa: E402


def _parse_keys(raw: str) -> list[bytes]:
    return [k.strip().encode("ascii") for k in raw.split(",") if k.strip()]


def _keys_from_env() -> tuple[bytes | None, list[bytes]]:
    current = os.getenv("BACKUP_KEY", "").strip()
    old = os.getenv("BACKUP_KEY_OLD", "").strip()
    return (current.encode("ascii") if current else None), _parse_keys(old)


def rotate(backup_dir: str, *, apply: bool) -> int:
    """Re-encrypt every backup to the current BACKUP_KEY. Returns files touched."""
    current, old = _keys_from_env()
    if current is None:
        print("ERROR: BACKUP_KEY (the NEW key) must be set.", file=sys.stderr)
        return 2
    if not old:
        print("WARNING: BACKUP_KEY_OLD is empty — only backups already encrypted "
              "with the new key will rotate.", file=sys.stderr)

    # Decrypt with new+old; encrypt with new.
    decrypt_fernet = MultiFernet([Fernet(current), *(Fernet(k) for k in old)])
    encrypt_fernet = Fernet(current)

    out_dir = Path(backup_dir)
    files = sorted(out_dir.glob(f"{BACKUP_PREFIX}*{BACKUP_SUFFIX}")) if out_dir.exists() else []
    if not files:
        print(f"No backups found in {backup_dir!r}.")
        return 0

    touched = 0
    for path in files:
        try:
            plaintext = decrypt_fernet.decrypt(path.read_bytes())
        except InvalidToken:
            print(f"  SKIP {path.name}: cannot decrypt with current/old keys.")
            continue
        try:
            re_encrypted = encrypt_fernet.encrypt(plaintext)
        except Exception as exc:  # noqa: BLE001
            print(f"  FAIL {path.name}: {exc}")
            continue
        if not apply:
            print(f"  WOULD rotate {path.name}")
            touched += 1
            continue
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_bytes(re_encrypted)
        # Verify the new file decrypts before replacing the original.
        try:
            assert encrypt_fernet.decrypt(tmp.read_bytes()) == plaintext
        except Exception:  # noqa: BLE001
            tmp.unlink(missing_ok=True)
            print(f"  FAIL {path.name}: verification of re-encrypted file failed.")
            continue
        tmp.replace(path)
        print(f"  ROTATED {path.name}")
        touched += 1

    print(f"\n{'Would touch' if not apply else 'Touched'} {touched} backup(s).")
    if not apply:
        print("Dry run complete. Re-run with --apply to perform the rotation.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Rotate BACKUP_KEY for Hypaspist backups.")
    parser.add_argument("--apply", action="store_true", help="actually re-encrypt (default: dry run)")
    parser.add_argument("--backup-dir", default=os.getenv("BACKUP_DIR", "backups"))
    args = parser.parse_args()
    return rotate(args.backup_dir, apply=args.apply)


if __name__ == "__main__":
    raise SystemExit(main())
