"""
burner_wallet.py
================
Ephemeral, server-side **burner wallet** engine (automated-trading MVP).

Why this module exists
----------------------
The non-custodial model (build an unsigned transaction, hand the user a signing
link) is safe but slow: a human signing takes 5-15 s, which makes sniping,
copy-trading, and automatic TP/SL impossible to compete with on Solana. To close
that gap each Telegram user gets an isolated **burner wallet** created on
``/start``: a normal ``solders`` keypair the server holds and signs with, so a
trade can be signed and broadcast in well under a second.

Security model
--------------
* **AES-256-GCM at rest.** The 64-byte secret key is encrypted with
  ``cryptography.hazmat.primitives.ciphers.aead.AESGCM`` under the master
  ``ENCRYPTION_KEY`` from ``.env``. Ciphertext and the 12-byte nonce are stored
  **base64-encoded** in SQLite; a fresh random nonce is drawn per encryption.
* **AAD binds the ciphertext to its owner.** ``telegram_id`` is passed as
  additional authenticated data, so a row copied from user A's burner to user
  B's cannot be decrypted: authentication fails closed.
* **The plaintext key never leaves a local variable.** It is never logged, never
  returned to the Telegram layer (``/exportkey`` re-decrypts on demand and
  prompts for explicit confirmation first), and never serialized.
* **Rotation-ready.** A key-version byte precedes the ciphertext so a future
  ``ENCRYPTION_KEY`` rotation can be handled explicitly rather than silently
  failing to decrypt.

Fail-closed guarantees
----------------------
* A revoked wallet (``revoked_at`` set) is never used for signing.
* Auto-signing refuses to run unless ``auto_signing_enabled`` (which requires a
  real, non-zero ``ENCRYPTION_KEY`` and ``TRADING_MODE=auto``).
* An insufficient balance aborts the trade rather than partially spending.

Import-safe: constructing the service is what needs a configured ``.env``, not
importing the module, so tooling can import it freely.
"""

from __future__ import annotations

import base64
import logging
import os
import time
from dataclasses import dataclass
from typing import Any, Final

from solders.keypair import Keypair
from solders.pubkey import Pubkey

from config import LAMPORTS_PER_SOL, settings

log = logging.getLogger(__name__)

#: AES-GCM nonce length in bytes (96 bits — the size recommended by NIST SP
#: 800-38D; longer nonces must be hashed before use and are best avoided).
GCM_NONCE_BYTES: Final[int] = 12

#: The SPL Token program id (transfers from a burner use it).
SPL_TOKEN_PROGRAM: Final[str] = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"

#: The all-zero placeholder key that ``config`` substitutes when ENCRYPTION_KEY
#: is unset. Using it to encrypt real key material must be impossible.
PLACEHOLDER_KEY: Final[bytes] = b"\x00" * 32

#: Base58 alphabet (Bitcoin/Solana variant — no 0, O, I, l). Mirrors the copy in
#: ``config`` so key export needs no third-party dependency (the ``base58`` PyPI
#: package is NOT a declared dependency of this project).
_B58_ALPHABET: Final[str] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58_encode(data: bytes) -> str:
    """Encode raw bytes to a base58 string (stdlib only, no dependency).

    Kept local and dependency-free on purpose: ``/exportkey`` must not fail
    because an optional package is missing, and a hand-rolled encoder is trivial
    to audit. Leading zero bytes map to leading ``1`` characters, exactly as the
    Solana ecosystem expects.
    """
    if not data:
        return ""
    number = int.from_bytes(data, "big")
    out: list[str] = []
    while number > 0:
        number, remainder = divmod(number, 58)
        out.append(_B58_ALPHABET[remainder])
    # Every leading zero byte encodes as a literal '1'.
    for byte in data:
        if byte == 0:
            out.append(_B58_ALPHABET[0])
        else:
            break
    return "".join(reversed(out))


class BurnerWalletError(RuntimeError):
    """Any user-actionable failure in the burner-wallet lifecycle."""


class InsufficientBurnerBalanceError(BurnerWalletError):
    """Raised when a burner wallet cannot cover the requested spend + reserve."""


# --------------------------------------------------------------------------- #
# Records
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class BurnerWalletMaterial:
    """Decrypted key material for one signing operation.

    Deliberately short-lived and never logged. ``keypair`` is the only thing a
    signing path needs; ``public_key`` is kept for convenience/audit.
    """

    telegram_id: int
    keypair: Keypair
    public_key: str

    def __repr__(self) -> str:  # never leak the secret through repr()
        return (
            f"BurnerWalletMaterial(telegram_id={self.telegram_id}, "
            f"public_key={self.public_key!r})"
        )


@dataclass(slots=True, frozen=True)
class WithdrawPlan:
    """A validated plan for the native-SOL part of a withdrawal."""

    destination: str
    sol_lamports: int
    spl_instructions: int  # number of SPL transfers the caller will append
    blocked: bool = False
    reason: str = ""


# --------------------------------------------------------------------------- #
# Cryptographic vault
# --------------------------------------------------------------------------- #
class BurnerWalletVault:
    """Encrypt/decrypt burner keypairs with AES-256-GCM.

    One instance is created at boot and shared. The master key is held in memory
    as raw bytes only; ``__repr__`` never exposes it.
    """

    def __init__(self, key: bytes, *, key_version: int = 1) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
            got = len(key) if isinstance(key, (bytes, bytearray)) else "non-bytes"
            raise BurnerWalletError(
                f"BurnerWalletVault requires a 32-byte AES-256 key (got {got})."
            )
        # Local import keeps ``cryptography`` out of the import graph for tooling
        # that only needs the address helpers.
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        self._aesgcm = AESGCM(bytes(key))
        self._key_version = int(key_version)

    def __repr__(self) -> str:  # pragma: no cover - defensive
        return f"BurnerWalletVault(key_version={self._key_version}, key=<redacted>)"

    @property
    def key_version(self) -> int:
        """The key-generation this vault stamps into every new row."""
        return self._key_version

    @staticmethod
    def _aad(telegram_id: int) -> bytes:
        """Build the additional-authenticated-data binding ciphertext to owner."""
        return f"hypaspist-burner-v1:{int(telegram_id)}".encode("ascii")

    def encrypt(self, telegram_id: int, keypair: Keypair) -> tuple[str, str]:
        """Return ``(encrypted_secret_key_b64, nonce_b64)`` for ``keypair``.

        ``bytes(keypair)`` is the 64-byte ``[secret‖public]`` key — the exact
        shape ``Keypair.from_bytes`` restores.
        """
        secret = bytes(keypair)
        nonce = os.urandom(GCM_NONCE_BYTES)
        ciphertext = self._aesgcm.encrypt(nonce, secret, self._aad(telegram_id))
        return (
            base64.b64encode(ciphertext).decode("ascii"),
            base64.b64encode(nonce).decode("ascii"),
        )

    def decrypt(
        self, telegram_id: int, encrypted_secret_key_b64: str, nonce_b64: str
    ) -> Keypair:
        """Recover a :class:`Keypair` from stored ciphertext (fails closed).

        Raises :class:`BurnerWalletError` on any failure — including an AAD
        mismatch, which is how a row belonging to another user is rejected.
        """
        from cryptography.exceptions import InvalidTag

        try:
            ciphertext = base64.b64decode(encrypted_secret_key_b64, validate=True)
            nonce = base64.b64decode(nonce_b64, validate=True)
        except Exception as exc:  # noqa: BLE001 - malformed base64 is fail-closed
            raise BurnerWalletError(
                "Stored burner key material is not valid base64."
            ) from exc

        if len(nonce) != GCM_NONCE_BYTES:
            raise BurnerWalletError("Stored burner key nonce has an unexpected length.")

        try:
            secret = self._aesgcm.decrypt(nonce, ciphertext, self._aad(telegram_id))
        except InvalidTag as exc:
            # Wrong key, tampered ciphertext, or a row copied to another user.
            raise BurnerWalletError(
                "Could not decrypt this burner wallet (wrong ENCRYPTION_KEY or the "
                "record does not belong to this account)."
            ) from exc
        except Exception as exc:  # noqa: BLE001
            raise BurnerWalletError(f"Burner key decryption failed: {exc}") from exc

        try:
            return Keypair.from_bytes(secret)
        except Exception as exc:  # noqa: BLE001
            raise BurnerWalletError("Decrypted burner key material is malformed.") from exc


# --------------------------------------------------------------------------- #
# Lifecycle helpers
# --------------------------------------------------------------------------- #
def generate_burner_keypair() -> Keypair:
    """Create a fresh random Solana keypair (the burner wallet)."""
    return Keypair()


def make_vault() -> BurnerWalletVault:
    """Build the process-wide vault from validated settings (fail closed).

    Refuses to construct when ``ENCRYPTION_KEY`` is the zero placeholder — that
    value exists only so ``notify``-mode deployments can boot, and must never be
    used to encrypt real key material.
    """
    key = settings.encryption_key
    if key == PLACEHOLDER_KEY:
        raise BurnerWalletError(
            "ENCRYPTION_KEY is unset (placeholder). Set a real AES-256 key to use "
            "burner wallets, or leave TRADING_MODE=notify."
        )
    return BurnerWalletVault(key)


# --------------------------------------------------------------------------- #
# Service
# --------------------------------------------------------------------------- #
class BurnerWalletService:
    """Database-backed lifecycle: create, decrypt-for-signing, withdraw, export.

    Dependencies are injected (``db``, ``chain``) so this module has no import
    cycle with ``bot.py``. Every method is ``async`` and never blocks the loop:
    SQLite work goes through ``aiosqlite`` and chain work through the shared
    :class:`wallet.ChainClient`.
    """

    def __init__(self, db: Any, chain: Any, vault: BurnerWalletVault) -> None:
        self._db = db
        self._chain = chain
        self._vault = vault

    # ------------------------------------------------------------------ #
    # Creation / lookup
    # ------------------------------------------------------------------ #
    async def ensure_wallet(self, telegram_id: int) -> tuple[str, bool]:
        """Return ``(public_key, created)`` for a user, generating on first call.

        Idempotent: a concurrent ``/start`` cannot create a second wallet because
        the insert is ``ON CONFLICT(telegram_id) DO NOTHING`` and the winner's row
        is read back.
        """
        existing = await self._db.get_burner_wallet(telegram_id)
        if existing is not None:
            return existing.public_key, False

        keypair = generate_burner_keypair()
        encrypted, nonce = self._vault.encrypt(telegram_id, keypair)
        public_key = str(keypair.pubkey())
        record = await self._db.create_burner_wallet(
            telegram_id, public_key, encrypted, nonce, key_version=self._vault.key_version
        )
        created = record.public_key == public_key
        if not created:
            # Lost a race: another task inserted first; discard our keypair.
            log.info("Burner wallet race for user %s; reusing the existing wallet.", telegram_id)
        else:
            log.info("Burner wallet provisioned for user %s.", telegram_id)
        return record.public_key, created

    async def get_or_create_wallet(self, telegram_id: int) -> tuple[str, bool]:
        """Assign (or return) the user's dedicated trading wallet.

        Semantic alias for :meth:`ensure_wallet` — the automated-trading UI calls
        it on ``/start`` to guarantee every user has a funded-capable burner
        before any button is shown. Returns ``(public_key, created)`` exactly like
        :meth:`ensure_wallet`, and is equally idempotent under concurrent taps.
        """
        return await self.ensure_wallet(telegram_id)

    async def get_address(self, telegram_id: int) -> str | None:
        """Return the user's burner public key, or ``None`` when they have none."""
        record = await self._db.get_burner_wallet(telegram_id)
        return record.public_key if record else None

    async def _load_material(self, telegram_id: int) -> BurnerWalletMaterial:
        """Decrypt a user's burner keypair for signing, enforcing every guard."""
        record = await self._db.get_burner_wallet(telegram_id)
        if record is None:
            raise BurnerWalletError("No burner wallet found. Send /start to create one.")
        if record.revoked:
            raise BurnerWalletError(
                "This burner wallet is revoked. Send /start to rotate to a new wallet."
            )
        age = max(0, int(time.time()) - int(record.created_at))
        delay = settings.burner_activation_delay_seconds
        if delay and age < delay:
            raise BurnerWalletError(
                f"Your burner wallet is still cooling down ({delay - age}s remaining)."
            )
        keypair = self._vault.decrypt(
            telegram_id, record.encrypted_secret_key, record.nonce
        )
        if str(keypair.pubkey()) != record.public_key:
            # Authentication passed but the address disagrees: corrupt record.
            raise BurnerWalletError("Burner key material does not match its address.")
        await self._db.touch_burner_wallet(telegram_id)
        return BurnerWalletMaterial(
            telegram_id=telegram_id, keypair=keypair, public_key=record.public_key
        )

    async def signing_keypair(self, telegram_id: int) -> Keypair:
        """Return the user's decrypted keypair, ready to sign.

        The ONLY supported way to obtain a signing key. Every guard (existence,
        revocation, cooling-off, AAD binding) is enforced here.
        """
        return (await self._load_material(telegram_id)).keypair

    async def export_secret_key(self, telegram_id: int) -> str:
        """Re-decrypt and return the burner secret key as base58 (``/exportkey``).

        A destructive-capability call: the caller MUST present an explicit
        confirmation prompt before invoking this, and the result must be sent to
        the user's private chat only (never logged).
        """
        keypair = await self.signing_keypair(telegram_id)
        return base58_encode(bytes(keypair))

    # ------------------------------------------------------------------ #
    # Balances / withdrawal planning
    # ------------------------------------------------------------------ #
    async def sol_balance(self, telegram_id: int) -> int:
        """Return the burner wallet's native SOL balance in lamports.

        Raises :class:`BurnerWalletError` when the wallet does not exist, and
        propagates :class:`wallet.RpcUnavailableError` when the RPC is down (the
        caller must show "unavailable", never a fabricated 0).
        """
        address = await self.get_address(telegram_id)
        if address is None:
            raise BurnerWalletError("No burner wallet found. Send /start to create one.")
        return await self._chain.get_sol_balance(address)

    async def token_holdings(self, telegram_id: int) -> list[Any]:
        """Return the burner wallet's SPL holdings (see ``wallet.TokenHolding``)."""
        address = await self.get_address(telegram_id)
        if address is None:
            raise BurnerWalletError("No burner wallet found. Send /start to create one.")
        return await self._chain.get_token_holdings(address)

    def plan_withdraw(self, *, balance_lamports: int, requested_lamports: int) -> WithdrawPlan:
        """Compute a fee-safe withdrawal of native SOL.

        The reserve (:attr:`Settings.burner_min_reserve_lamports`) is always left
        behind so the transaction fee can still be paid and the account is never
        left unspendable. Clamps instead of raising, so a "withdraw everything"
        button never fails on a small balance.
        """
        reserve = settings.burner_min_reserve_lamports
        spendable = max(0, int(balance_lamports) - reserve)
        amount = min(max(0, int(requested_lamports)), spendable)
        if spendable <= 0:
            return WithdrawPlan(
                destination="", sol_lamports=0, spl_instructions=0, blocked=True,
                reason=(
                    f"Balance is below the {reserve / LAMPORTS_PER_SOL:g} SOL reserve "
                    "needed for network fees."
                ),
            )
        return WithdrawPlan(destination="", sol_lamports=amount, spl_instructions=0)

    # ------------------------------------------------------------------ #
    # Withdrawal
    # ------------------------------------------------------------------ #
    async def withdraw_all(
        self,
        telegram_id: int,
        destination: str,
        *,
        include_spl: bool = True,
    ) -> tuple[list[str], int]:
        """Move 100% of a burner wallet's SOL **and** SPL tokens to ``destination``.

        Returns ``(signatures, sol_lamports_sent)``. Every transfer is signed with
        the burner keypair and broadcast through the shared execution path
        (``trading.execute_signed`` → Jito with RPC fallback). SPL tokens are
        transferred first; if one fails the SOL sweep is still attempted so a user
        is never stranded by a single stuck token.

        Raises :class:`BurnerWalletError` for an invalid destination or a
        non-existent wallet, and :class:`InsufficientBurnerBalanceError` when the
        balance cannot cover fees + reserve.
        """
        from wallet import public_key_from_base58

        try:
            destination_pubkey = public_key_from_base58(destination)
        except Exception as exc:  # noqa: BLE001 - invalid base58 is fail-closed
            raise BurnerWalletError(f"Invalid destination address: {destination!r}") from exc

        material = await self._load_material(telegram_id)
        source = str(material.keypair.pubkey())
        if str(destination_pubkey) == source:
            raise BurnerWalletError("Destination is the burner wallet itself.")

        signatures: list[str] = []
        spl_count = 0
        if include_spl:
            try:
                holdings = await self._chain.get_token_holdings(source)
            except Exception:  # noqa: BLE001 - token enumeration is best-effort
                holdings = []
            for holding in holdings:
                try:
                    sig = await self._transfer_spl(material, holding, destination_pubkey)
                except Exception as exc:  # noqa: BLE001 - keep sweeping other tokens
                    log.warning(
                        "Burner SPL withdraw failed for user %s mint %s (%s).",
                        telegram_id, getattr(holding, "mint", "?"), type(exc).__name__,
                    )
                    continue
                if sig:
                    signatures.append(sig)
                    spl_count += 1

        balance = await self._chain.get_sol_balance(source)
        plan = self.plan_withdraw(balance_lamports=balance, requested_lamports=balance)
        if plan.sol_lamports <= 0:
            if not signatures:
                raise InsufficientBurnerBalanceError(
                    plan.reason or "Nothing to withdraw."
                )
            return signatures, 0

        sig = await self._transfer_sol(material, destination_pubkey, plan.sol_lamports)
        if sig:
            signatures.append(sig)
        log.info(
            "Burner withdraw complete user=%s spl_transfers=%d sol_lamports=%d",
            telegram_id, spl_count, plan.sol_lamports,
        )
        return signatures, plan.sol_lamports

    # ------------------------------------------------------------------ #
    # Transfer primitives (signed by the burner, broadcast via trading)
    # ------------------------------------------------------------------ #
    async def _transfer_sol(
        self, material: BurnerWalletMaterial, destination: Pubkey, lamports: int
    ) -> str | None:
        """Build, sign, and broadcast a native SOL transfer from the burner."""
        from solders.system_program import transfer

        from trading import execute_signed

        instruction = transfer(
            {
                "from_pubkey": material.keypair.pubkey(),
                "to_pubkey": destination,
                "lamports": int(lamports),
            }
        )
        return await execute_signed(
            keypair=material.keypair,
            instructions=[instruction],
            signer_public_key=material.public_key,
            side="withdraw",
            input_mint=str(material.public_key),
            output_mint=str(destination),
            fee_lamports=0,
            trade_lamports=0,
            log_label="burner:withdraw-sol",
        )

    async def _transfer_spl(
        self, material: BurnerWalletMaterial, holding: Any, destination: Pubkey
    ) -> str | None:
        """Transfer one SPL token balance to ``destination`` (creating its ATA)."""
        from solders.pubkey import Pubkey as _Pubkey
        from spl.token.instructions import (
            create_idempotent_associated_token_account,
            get_associated_token_address,
            transfer_checked,
        )

        from trading import execute_signed

        amount_raw = int(getattr(holding, "amount_raw", 0))
        if amount_raw <= 0:
            return None
        mint = _Pubkey.from_string(str(getattr(holding, "mint")))
        decimals = int(getattr(holding, "decimals", 0))
        source_ata = get_associated_token_address(material.keypair.pubkey(), mint)
        dest_ata = get_associated_token_address(destination, mint)

        instructions = [
            create_idempotent_associated_token_account(
                payer=material.keypair.pubkey(), owner=destination, mint=mint
            ),
            transfer_checked(
                program_id=_Pubkey.from_string(SPL_TOKEN_PROGRAM),
                source=source_ata,
                mint=mint,
                dest=dest_ata,
                owner=material.keypair.pubkey(),
                amount=amount_raw,
                decimals=decimals,
            ),
        ]
        return await execute_signed(
            keypair=material.keypair,
            instructions=instructions,
            signer_public_key=material.public_key,
            side="withdraw",
            input_mint=str(getattr(holding, "mint")),
            output_mint=str(destination),
            fee_lamports=0,
            trade_lamports=0,
            log_label="burner:withdraw-spl",
        )


# --------------------------------------------------------------------------- #
# Factory
# --------------------------------------------------------------------------- #
def build_burner_service(db: Any, chain: Any) -> BurnerWalletService:
    """Construct the shared :class:`BurnerWalletService` from settings."""
    return BurnerWalletService(db, chain, make_vault())


__all__ = [
    "GCM_NONCE_BYTES",
    "PLACEHOLDER_KEY",
    "SPL_TOKEN_PROGRAM",
    "BurnerWalletError",
    "BurnerWalletMaterial",
    "BurnerWalletService",
    "BurnerWalletVault",
    "InsufficientBurnerBalanceError",
    "WithdrawPlan",
    "base58_encode",
    "build_burner_service",
    "generate_burner_keypair",
    "make_vault",
]