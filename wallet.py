"""
wallet.py
=========
Address utilities + Solana account queries for the Hypaspist bot.

**Non-custodial.** This module no longer generates, stores, decrypts, signs
with, or transmits any private key material. It deals exclusively with *public*
Solana addresses and read-only chain queries.

Responsibilities
----------------
1. **Address handling** — parse/validate base58 public keys (``public_key_from_base58``).
2. **Formatting** — human-readable SOL / token amounts.
3. **Chain queries** — native SOL balance and parsed SPL-token balances, with
   retry/backoff so a transient RPC hiccup does not abort a user action.

There is **no symmetric cryptography here at all**: the bot holds no secrets to
encrypt. Admin database backups are encrypted separately by ``backup.py`` with
``BACKUP_KEY`` — never by this module.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import random
import time
from dataclasses import dataclass
from typing import Any, Final

from solders.pubkey import Pubkey
from solana.rpc.async_api import (
    AsyncClient,
    GetBalanceResp,
    TokenAccountOptsModel,
)
from solana.rpc.commitment import Confirmed
from solana.rpc.core import RPCException

from config import LAMPORTS_PER_SOL

log = logging.getLogger(__name__)


# --------------------------------------------------------------------------- #
# RPC throttling / quota classification (central)
#
# Providers such as QuickNode return:
#   * HTTP 429 + a "rate limited"/"too many requests" body for transient
#     throttling — retryable with bounded exponential backoff + jitter.
#   * HTTP 429/200 + "daily request limit reached" for quota exhaustion — NOT
#     retryable until the quota resets, so we open a long cooldown instead of
#     hammering the endpoint.
# --------------------------------------------------------------------------- #

#: Substrings that indicate the provider's *daily quota* is exhausted.
_DAILY_QUOTA_MARKERS: Final[tuple[str, ...]] = (
    "daily request limit",
    "daily limit",
    "quota exceeded",
    "quota reached",
    "exceeded your daily",
    "credit limit reached",
)

#: Substrings that indicate *transient* throttling / overload.
_THROTTLE_MARKERS: Final[tuple[str, ...]] = (
    "429",
    "too many requests",
    "rate limit",
    "rate-limit",
    "ratelimit",
    "throttl",
)


def is_daily_quota_error(text: str) -> bool:
    """True when a provider message indicates daily/quota exhaustion."""
    low = (text or "").lower()
    return any(marker in low for marker in _DAILY_QUOTA_MARKERS)


def is_throttle_error(text: str) -> bool:
    """True when a provider message indicates transient throttling (HTTP 429)."""
    low = (text or "").lower()
    return any(marker in low for marker in _THROTTLE_MARKERS)


@dataclass(slots=True)
class _CircuitState:
    """Process-wide RPC availability gate shared by every caller.

    ``open_until`` is a monotonic deadline: while ``time.monotonic()`` is below
    it the endpoint is considered cooling down and callers fail fast instead of
    piling on more requests (which is what turns a throttle into a ban).
    """

    open_until: float = 0.0
    reason: str = ""

    def is_open(self) -> bool:
        return time.monotonic() < self.open_until

    def remaining(self) -> float:
        return max(0.0, self.open_until - time.monotonic())

    def open(self, cooldown: float, reason: str) -> None:
        self.open_until = max(self.open_until, time.monotonic() + max(0.0, cooldown))
        self.reason = reason

    def reset(self) -> None:
        self.open_until = 0.0
        self.reason = ""


#: The shared circuit. One RPC endpoint per process, so a single global gate is
#: correct and keeps every subsystem (bot, sniper, discovery) consistent.
RPC_CIRCUIT: Final[_CircuitState] = _CircuitState()

#: Default cooldown (seconds) after an explicit daily-quota-exhaustion response.
#: Operators can override via ``RPC_QUOTA_COOLDOWN_SECONDS`` (see config).
DEFAULT_QUOTA_COOLDOWN_SECONDS: Final[float] = 15 * 60.0


def rpc_available() -> bool:
    """True when the RPC circuit is closed (endpoint safe to call)."""
    return not RPC_CIRCUIT.is_open()


def rpc_status() -> tuple[bool, float, str]:
    """Return ``(available, seconds_remaining, reason)`` for UI/health checks."""
    return (not RPC_CIRCUIT.is_open(), RPC_CIRCUIT.remaining(), RPC_CIRCUIT.reason)


def note_rpc_failure(message: str, *, quota_cooldown: float = DEFAULT_QUOTA_COOLDOWN_SECONDS) -> None:
    """Classify an RPC failure and open the circuit when appropriate.

    * **Daily quota** -> open for ``quota_cooldown`` (default 15 min); polling
      pauses until the cooldown elapses or an operator resets it.
    * **Transient throttle (429)** -> open for a short, growing window so the
      next callers back off instead of retrying immediately.
    Other errors do not open the circuit (they may be request-specific).
    """
    if is_daily_quota_error(message):
        RPC_CIRCUIT.open(quota_cooldown, "daily quota exhausted")
        log.warning(
            "RPC daily quota exhausted; pausing RPC calls for %.0fs.",
            quota_cooldown,
        )
    elif is_throttle_error(message):
        # Bounded escalating window (10s, 20s, 40s, ... capped at 5 min).
        prev = RPC_CIRCUIT.remaining()
        window = min(max(10.0, prev * 2 if prev else 10.0), 300.0)
        RPC_CIRCUIT.open(window, "throttled (HTTP 429)")
        log.warning("RPC throttled (HTTP 429); backing off %.0fs.", window)


def reset_rpc_circuit() -> None:
    """Clear any cooldown (manual reset / recovered endpoint)."""
    RPC_CIRCUIT.reset()

#: The SPL Token program id — used when enumerating a wallet's token accounts.
TOKEN_PROGRAM_ID: Final[Pubkey] = Pubkey.from_string(
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
)

#: SPL Token-2022 program id (memecoins increasingly launch on this).
TOKEN_2022_PROGRAM_ID: Final[Pubkey] = Pubkey.from_string(
    "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
)


class WalletError(RuntimeError):
    """Raised for wallet-specific failures (bad address, RPC failure, ...)."""


class RpcUnavailableError(WalletError):
    """Raised when a chain query cannot run because the RPC is unavailable.

    This is distinct from an *invalid* balance: callers must show
    "unavailable" rather than a fabricated ``0``.
    """


def _jittered_backoff(attempt: int, *, base: float = 0.4, cap: float = 8.0) -> float:
    """Bounded exponential backoff with full jitter.

    ``attempt`` is 1-based: attempt 1 -> ~[0, base], attempt n -> ~[0, base*2^(n-1)]
    capped at ``cap``. Jitter avoids synchronised retry storms across callers.
    """
    ceiling = min(cap, base * (2 ** max(0, attempt - 1)))
    return random.uniform(0.0, ceiling)


# --------------------------------------------------------------------------- #
# Records
# --------------------------------------------------------------------------- #
@dataclass(slots=True, frozen=True)
class TokenHolding:
    """A single SPL-token balance held by a user's wallet."""

    mint: str
    amount_raw: int          # base units (integer)
    decimals: int
    ui_amount: float         # human-readable balance


# --------------------------------------------------------------------------- #
# Public-address handling
#
# No encryption lives here: under the non-custodial model there are no user
# private keys to protect. Admin DB backups are encrypted by ``backup.py``
# using ``BACKUP_KEY``.
# --------------------------------------------------------------------------- #
def public_key_from_base58(address: str) -> Pubkey:
    """Parse a base58 address into a :class:`Pubkey`, mapping errors to WalletError."""
    try:
        return Pubkey.from_string(address)
    except Exception as exc:  # solders raises ValueError on bad base58
        raise WalletError(f"Invalid Solana address: {address!r}") from exc


def associated_token_address(owner: Pubkey, mint: Pubkey) -> str:
    """Return the base58 associated-token-account address for ``(owner, mint)``.

    Read-only derivation (no network); used to locate the user's output-token
    account for the simulation balance check.
    """
    from spl.token.instructions import get_associated_token_address

    return str(get_associated_token_address(owner, mint))



# --------------------------------------------------------------------------- #
# Chain queries
# --------------------------------------------------------------------------- #
class ChainClient:
    """Owner of the shared async RPC connection plus typed balance helpers.

    A single :class:`AsyncClient` with HTTP/2 and a tuned connection pool is the
    fastest practical setup: connection reuse removes TLS handshake latency from
    every call, which matters during a sniping window.
    """

    def __init__(self, endpoint: str) -> None:
        self._client = AsyncClient(
            endpoint=endpoint,
            commitment=Confirmed,
            # Keep sockets warm and reuse them aggressively.
            max_connections=20,
            max_keepalive_connections=10,
            keepalive_expiry=30.0,
            http2=True,
            # A couple of transparent retries on transport-level failures.
            max_transport_retries=2,
        )

    @property
    def client(self) -> AsyncClient:
        """Escape hatch: the raw solana-py client (used by ``trading.py``)."""
        return self._client

    async def close(self) -> None:
        """Close the underlying HTTP session."""
        await self._client.close()

    async def is_healthy(self) -> bool:
        """Return ``True`` if the RPC endpoint answers a health probe.

        A cooling-down circuit (daily quota / sustained throttling) short-circuits
        to ``False`` without hitting the endpoint, so health checks never add to
        the load that caused the throttle in the first place.
        """
        if not rpc_available():
            return False
        try:
            healthy = bool(await self._client.is_connected())
        except Exception:  # noqa: BLE001 - health check must never raise
            return False
        if not healthy:
            note_rpc_failure("health probe failed")
        return healthy

    async def simulate_transaction(self, tx: "Any") -> Any:
        """Simulate an unsigned/signed transaction and return the RPC response.

        Used by the pre-signing validator (Phase 3). Never raises on a *failed*
        simulation — the response carries ``err``; the caller inspects it.
        """
        # This solana-py build exposes the option model in ``solana.rpc.models``
        # (``solana.rpc.types`` does not define ``TxOpts``).
        from solana.rpc.models import TxOpts

        return await self._client.simulate_transaction(
            tx, opts=TxOpts(sig_verify=False, preflight_commitment=Confirmed)
        )

    # ------------------------------------------------------------------ #
    # Native SOL
    # ------------------------------------------------------------------ #
    async def get_sol_balance(self, address: str) -> int:
        """Return the wallet's native SOL balance in **lamports**.

        Resilience rules:

        * If the shared RPC circuit is open (daily quota / sustained throttle) we
          fail fast with :class:`RpcUnavailableError` — no network call, no
          retry storm.
        * Transient throttling (HTTP 429) and transport errors are retried a few
          times with **bounded exponential backoff + jitter**.
        * An explicit daily-quota response opens the cooldown immediately.

        The raised ``WalletError`` carries a *sanitized* message (never the RPC
        URL) and callers must render "unavailable" — never a fabricated ``0``.
        """
        pubkey = public_key_from_base58(address)

        if not rpc_available():
            _ok, remaining, reason = rpc_status()
            raise RpcUnavailableError(
                f"RPC temporarily unavailable ({reason or 'cooldown'}); "
                f"retry in ~{int(remaining)}s"
            )

        last_exc: Exception | None = None
        for attempt in range(1, 4):  # up to 3 attempts
            try:
                resp: GetBalanceResp = await self._client.get_balance(
                    pubkey, commitment=Confirmed
                )
                return int(resp.value)
            except RPCException as exc:
                last_exc = exc
                text = str(exc)
                note_rpc_failure(text)
                log.warning(
                    "get_balance attempt %d failed (rpc error); will %s",
                    attempt,
                    "retry" if attempt < 3 and rpc_available() else "stop",
                )
                if is_daily_quota_error(text) or not rpc_available():
                    break
            except (asyncio.TimeoutError, OSError) as exc:
                # Transport-level failure (socket/timeout). Transient -> back off.
                last_exc = exc
                note_rpc_failure(type(exc).__name__)
                log.warning("get_balance attempt %d failed (transport).", attempt)
            if attempt < 3:
                await asyncio.sleep(_jittered_backoff(attempt))
            if not rpc_available():
                break

        # Never fabricate a balance: raise with a sanitized, non-URL message.
        raise RpcUnavailableError(
            "Could not fetch SOL balance: RPC temporarily unavailable"
        ) from last_exc

    async def get_sol_balance_sol(self, address: str) -> float:
        """Convenience wrapper returning SOL (not lamports) as a float."""
        return await self.get_sol_balance(address) / LAMPORTS_PER_SOL


    # ------------------------------------------------------------------ #
    # SPL tokens
    # ------------------------------------------------------------------ #
    async def get_token_holdings(self, address: str) -> list[TokenHolding]:
        """Return every SPL-token holding (SPL Token + Token-2022) for a wallet.

        Uses the *jsonParsed* variant so the RPC decodes the account data for us
        — we read ``uiTokenAmount`` directly instead of parsing binary layouts,
        which also transparently handles Token-2022 extensions.

        Zero-balance accounts are filtered out: they carry no sellable value and
        would only clutter the sell menu.
        """
        pubkey = public_key_from_base58(address)
        holdings: list[TokenHolding] = []

        # Fail fast when the RPC is cooling down, exactly like get_sol_balance,
        # so the Scanner/Sell screens can render an "unavailable" state.
        if not rpc_available():
            _ok, remaining, reason = rpc_status()
            raise RpcUnavailableError(
                f"RPC temporarily unavailable ({reason or 'cooldown'}); "
                f"retry in ~{int(remaining)}s"
            )

        for program_id in (TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID):
            try:
                resp = await self._client.get_token_accounts_by_owner_json_parsed(
                    pubkey,
                    TokenAccountOptsModel(program_id=program_id, encoding="jsonParsed"),
                    commitment=Confirmed,
                )
            except RPCException as exc:
                # Classify + (for throttling/quota) open the circuit, then skip
                # this program: a single failing program must not abort the list.
                note_rpc_failure(str(exc))
                log.warning("token accounts query failed for one program; skipping.")
                continue
            except (asyncio.TimeoutError, OSError):
                note_rpc_failure("transport error")
                log.warning("token accounts query transport error; skipping.")
                continue

            for account in resp.value:
                try:
                    parsed = account.account.data.parsed  # type: ignore[union-attr]
                    info = parsed["info"]
                    amount = info["tokenAmount"]
                    raw = int(amount["amount"])
                    if raw <= 0:
                        continue
                    holdings.append(
                        TokenHolding(
                            mint=str(info["mint"]),
                            amount_raw=raw,
                            decimals=int(amount["decimals"]),
                            ui_amount=float(amount["uiAmountString"]),
                        )
                    )
                except (KeyError, TypeError, ValueError) as exc:
                    # A single malformed account must not kill the whole listing.
                    log.debug("Skipping unparsable token account: %s", exc)
                    continue

        # Largest holdings first — most likely what the user wants to sell.
        holdings.sort(key=lambda h: h.amount_raw, reverse=True)
        return holdings

    async def get_token_balance(self, address: str, mint: str) -> TokenHolding | None:
        """Return the balance for a single mint, or ``None`` if none is held."""
        target = str(mint)
        for holding in await self.get_token_holdings(address):
            if holding.mint == target:
                return holding
        return None

    async def get_min_rent_exemption(self, data_size: int) -> int:
        """Return the rent-exempt minimum (lamports) for an account of ``data_size``.

        Used to size the safety reserve correctly and to warn a user before a
        sell that would close an ATA.
        """
        try:
            resp = await self._client.get_minimum_balance_for_rent_exemption(data_size)
            return int(resp.value)
        except RPCException as exc:  # pragma: no cover - defensive
            log.warning("rent exemption query failed: %s", exc)
            # Standard SPL token account size is 165 bytes; 2039280 is a safe default.
            return 2_039_280



# --------------------------------------------------------------------------- #
# Formatting helpers
# --------------------------------------------------------------------------- #
def format_sol(lamports: int) -> str:
    """Human-readable SOL string with up to 6 decimals, trailing zeros trimmed."""
    value = lamports / LAMPORTS_PER_SOL
    text = f"{value:.6f}".rstrip("0").rstrip(".")
    return text or "0"


def format_token_amount(holding: TokenHolding) -> str:
    """Format a token balance for display, guarding against absurd precision."""
    value = holding.ui_amount
    if value >= 1_000_000:
        return f"{value:,.0f}"
    if value >= 1:
        return f"{value:,.4f}".rstrip("0").rstrip(".")
    return f"{value:.6f}".rstrip("0").rstrip(".")


def shorten(address: str, keep: int = 4) -> str:
    """Return ``abcd…wxyz`` for compact display in Telegram buttons/messages."""
    if len(address) <= keep * 2 + 1:
        return address
    return f"{address[:keep]}…{address[-keep:]}"


def encode_b64(data: bytes) -> str:
    """Base64-encode bytes (helper for any future export flows)."""
    return base64.b64encode(data).decode("ascii")

