"""
sign_store.py
=============
Single-use, per-user, expiring **signing-nonce** store for Hypaspist (SQLite).

Under the non-custodial model the server never signs. Instead it builds an
unsigned transaction, validates + simulates the **exact serialized bytes**, and
then mints a short-lived **nonce** bound to:

* the Telegram user id (so one user cannot consume another's nonce),
* a SHA-256 hash of the exact transaction bytes the user will sign,
* an expiry timestamp.

The signing link the user receives carries **only the nonce** — never the
transaction, and never any secret. The signing page fetches the transaction
server-side by nonce and re-verifies the hash before handing it to the wallet.

Persistence (Phase 2): the nonce lives in the ``sign_nonces`` table so it
survives a process restart, and consumption is an **atomic single UPDATE** —
two concurrent claims of the same nonce cannot both succeed (the row's
``used_at`` flips from NULL exactly once).

This module holds no key material of any kind.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import secrets
import time
from dataclasses import dataclass
from typing import Final

log = logging.getLogger(__name__)

#: Default nonce lifetime (seconds). Comfortably inside Solana's ~60s blockhash
#: validity window so a nonce can never outlive the transaction it binds.
DEFAULT_NONCE_TTL_SECONDS: Final[int] = 55

#: Nonce length in URL-safe characters (192 bits of entropy).
_NONCE_BYTES: Final[int] = 24

#: Wrong identity-code attempts allowed before the nonce is locked.
MAX_IDENTITY_ATTEMPTS: Final[int] = 5


def tx_hash(tx_bytes: bytes) -> str:
    """Return the lowercase hex SHA-256 of the exact serialized transaction."""
    return hashlib.sha256(bytes(tx_bytes)).hexdigest()


def _now() -> int:
    return int(time.time())


class NonceError(RuntimeError):
    """Raised when a nonce is unknown, expired, already used, or mis-bound."""


@dataclass(slots=True)
class NonceRecord:
    """A single-use signing nonce bound to a user + transaction hash."""

    nonce: str
    telegram_id: int
    tx_sha256: str
    expires_at: int
    used_at: int | None = None
    payload_b64: str = ""
    identity_code: str = ""

    @property
    def used(self) -> bool:
        return self.used_at is not None



class NonceStore:
    """SQLite-backed, single-use, per-user expiring nonce store.

    Wraps :class:`database.Database`'s ``sign_nonces`` methods. All operations
    are async because the underlying store is the shared async SQLite
    connection.
    """

    def __init__(self, db, *, ttl_seconds: int = DEFAULT_NONCE_TTL_SECONDS) -> None:
        # ``db`` is a ``database.Database`` (typed loosely to avoid a hard import
        # cycle at module load).
        self._db = db
        self._ttl = int(ttl_seconds)

    async def mint(self, *, telegram_id: int, tx_bytes: bytes, payload_b64: str = "") -> NonceRecord:
        """Create (and persist) a fresh nonce + one-time identity code.

        Returns the record; ``record.identity_code`` is the short code the bot
        must deliver in the Telegram chat (never in the URL). Only its hash is
        stored.
        """
        nonce = secrets.token_urlsafe(_NONCE_BYTES)
        identity_code = f"{secrets.randbelow(10**8):08d}"  # 8-digit one-time code
        digest = tx_hash(tx_bytes)
        identity_hash = hashlib.sha256(identity_code.encode("ascii")).hexdigest()
        payload = payload_b64 or base64.b64encode(bytes(tx_bytes)).decode("ascii")
        expires_at = await self._db.mint_nonce(
            nonce, int(telegram_id), tx_hash=digest, tx_bytes_b64=payload,
            identity_hash=identity_hash, ttl_seconds=self._ttl,
        )
        return NonceRecord(
            nonce=nonce, telegram_id=int(telegram_id), tx_sha256=digest,
            expires_at=int(expires_at), payload_b64=payload, identity_code=identity_code,
        )

    async def verify_identity(self, nonce: str, identity_code: str) -> bool:
        """Verify the one-time code, enforcing a brute-force lockout.

        A wrong code atomically increments the nonce's failure counter; once it
        reaches :data:`MAX_IDENTITY_ATTEMPTS` the nonce is **locked** and further
        attempts fail immediately (even with the correct code). Returns ``True``
        only on a correct code below the lockout threshold.
        """
        row = await self._db.get_nonce(nonce)
        if row is None:
            return False
        if int(row["identity_attempts"]) >= MAX_IDENTITY_ATTEMPTS:
            return False
        expected = str(row["identity_hash"])
        got = hashlib.sha256(str(identity_code).encode("ascii")).hexdigest()
        if secrets.compare_digest(expected, got):
            return True
        await self._db.register_identity_failure(nonce)
        return False

    async def is_locked(self, nonce: str) -> bool:
        """Return ``True`` iff the nonce has hit the wrong-code lockout."""
        return await self._db.identity_attempts(nonce) >= MAX_IDENTITY_ATTEMPTS

    async def consume(self, nonce: str, *, telegram_id: int, tx_bytes: bytes) -> NonceRecord:
        """Verify + **atomically** consume a nonce.

        Raises :class:`NonceError` on any mismatch (unknown / expired / reused /
        wrong user / hash mismatch). Exactly one concurrent caller can succeed.
        """
        row = await self._db.get_nonce(nonce)
        if row is None:
            raise NonceError("Unknown or already-used signing nonce.")
        if row["used_at"] is not None:
            raise NonceError("This signing nonce has already been used.")
        if int(row["expires_at"]) <= _now():
            await self._db.prune_nonces()
            raise NonceError("This signing nonce has expired; rebuild the transaction.")
        if int(row["telegram_id"]) != int(telegram_id):
            raise NonceError("This signing nonce belongs to a different user.")
        digest = tx_hash(tx_bytes)
        if str(row["tx_hash"]) != digest:
            raise NonceError("Transaction bytes do not match the nonce (possible tampering).")
        won = await self._db.claim_nonce(nonce, int(telegram_id), tx_hash=digest)
        if not won:
            raise NonceError("This signing nonce has already been used.")
        return NonceRecord(
            nonce=nonce, telegram_id=int(telegram_id), tx_sha256=digest,
            expires_at=int(row["expires_at"]), payload_b64=str(row["tx_bytes"]),
        )

    async def peek(self, nonce: str, *, telegram_id: int) -> NonceRecord:
        """Return a live (unused, unexpired) nonce for a user, or raise."""
        row = await self._db.get_nonce(nonce)
        if row is None:
            raise NonceError("Unknown signing nonce.")
        if int(row["expires_at"]) <= _now():
            await self._db.prune_nonces()
            raise NonceError("This signing nonce has expired; rebuild the transaction.")
        if int(row["telegram_id"]) != int(telegram_id):
            raise NonceError("This signing nonce belongs to a different user.")
        return NonceRecord(
            nonce=nonce, telegram_id=int(telegram_id), tx_sha256=str(row["tx_hash"]),
            expires_at=int(row["expires_at"]),
            used_at=(int(row["used_at"]) if row["used_at"] is not None else None),
            payload_b64=str(row["tx_bytes"]),
        )

    async def prune(self) -> int:
        """Delete expired nonce rows; returns the number removed."""
        return await self._db.prune_nonces()

    async def record_signature(self, nonce: str, signature: str) -> bool:
        """Record the **client-submitted** signature (the bot never signs)."""
        return await self._db.record_signature(nonce, signature)
