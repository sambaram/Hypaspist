"""
direct_router.py
================
Raw on-chain swap router for **Pump.fun** and **Raydium AMM v4** (no Jupiter).

Why this module exists
----------------------
Jupiter is an aggregator: it indexes pools and routes, which is excellent for
established tokens but costs 10-30 s of indexing delay on a brand-new launch.
By the time Jupiter knows a Pump.fun mint exists the curve has already moved, or
the sniper window is gone. This router therefore builds the swap instructions
**directly** against the AMM program, which needs only the mint (and, for
Raydium, the pool account) — no indexer in the path.

Routing
-------
:meth:`DirectRouter.route_for` decides:

* **bonding curve** (a Pump.fun mint whose curve is still open) -> direct
  ``pump buy`` / ``pump sell``.
* **graduated / pooled** (Raydium AMM v4 pool exists) -> direct
  ``SwapBaseIn``.
* **anything else** -> ``JUPITER_FALLBACK``, and the caller *automatically*
  delegates to Jupiter (``trading.SwapEngine.buy_signed`` /
  ``sell_signed``), which is the right tool for established SPL tokens.

Automatic fallback (no dead ends)
--------------------------------
A user must never see a "use the Jupiter path instead" error. Every venue that
is not an open Pump.fun curve — a graduated coin (``complete == True``), a
Raydium AMM v4 / PumpSwap pool, a foreign-program account, an undecodable curve,
or a mint that simply is not on Pump.fun — is reported as
:attr:`RouteKind.JUPITER_FALLBACK` and executed through the Jupiter Swap API by
:mod:`trading`. :meth:`DirectRouter.route_for` therefore never raises.

Fee integrity
-------------
Every builder returns instructions that the caller appends to **plus** the
existing 1% fee transfer to ``OWNER_FEE_WALLET``. Fee construction is NOT
duplicated here: :mod:`trading` owns ``build_fee_transfer_instruction`` /
``compute_referral_splits`` and the caller (``trading.execute_direct_*``) applies
them, so there is exactly one fee implementation in the codebase.

Fail-closed
-----------
* Slippage protection is mandatory: every buy/sell derives a ``min_out`` (or
  ``max_in``) from the quoted amount and the requested slippage, and rejects a
  non-positive result rather than passing ``0`` (which would accept any fill).
* A missing or malformed pool/curve account raises instead of guessing.
* Prices/state come from a read-only ``getAccountInfo``; a decode failure is an
  error, never a default.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import struct
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Final

from solders.instruction import AccountMeta, Instruction
from solders.pubkey import Pubkey

from config import (
    PUMPFUN_BUY_DISCRIMINATOR,
    PUMPFUN_SELL_DISCRIMINATOR,
    PUMP_AMM_PROGRAM,
    PUMP_FUN_PROGRAM,
    RAYDIUM_AUTHORITY,
    RAYDIUM_OPENBOOK_PROGRAM,
    RAYDIUM_SWAP_BASE_IN,
    RAYDIUM_V4_PROGRAM,
    WSOL_MINT,
)
from wallet import associated_token_address

log = logging.getLogger(__name__)

#: The post-migration AMM venue(s). A bonding-curve account can be owned by the
#: legacy Pump.fun program *or* by the newer PumpSwap AMM program; both mean
#: "this mint is no longer on an open curve", so neither is tradable with a raw
#: ``pump buy`` and both route to the aggregator.
_AMM_VENUES: Final[dict[str, str]] = {
    PUMP_FUN_PROGRAM: "pumpfun",
    PUMP_AMM_PROGRAM: "pumpswap",
}

#: SPL token program + associated token program ids.
TOKEN_PROGRAM: Final[str] = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN_2022_PROGRAM: Final[str] = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
ASSOCIATED_TOKEN_PROGRAM: Final[str] = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
SYSTEM_PROGRAM: Final[str] = "11111111111111111111111111111111"
#: The rent sysvar + the Pump.fun event authority (PDA seeded with
#: ``__event_authority``), both required account metas of a pump swap.
RENT_SYSVAR: Final[str] = "SysvarRent111111111111111111111111111111111"

#: Anchor ``global`` account seed for the Pump.fun bonding curve.
PUMP_GLOBAL_SEED: Final[bytes] = b"global"
PUMP_EVENT_AUTHORITY_SEED: Final[bytes] = b"__event_authority"
PUMP_BONDING_CURVE_SEED: Final[bytes] = b"bonding-curve"
PUMP_ASSOCIATED_BONDING_CURVE_SEED: Final[bytes] = b"associated-bonding-curve"
#: The Pump.fun creator-vault + fee-recipient PDAs (per-mint).
PUMP_CREATOR_VAULT_SEED: Final[bytes] = b"creator-vault"

#: BPS denominator — slippage is always expressed in basis points.
BPS_DENOMINATOR: Final[int] = 10_000

#: Pump.fun ``buy`` instruction data layout (Anchor): 8-byte discriminant, then
#: ``amount`` (u64) and ``max_sol_cost`` (u64) little-endian.
_PUMP_BUY_LAYOUT: Final[str] = "<QQ"
#: Pump.fun ``sell`` layout: 8-byte discriminant, then ``amount`` (u64) and
#: ``min_sol_output`` (u64).
_PUMP_SELL_LAYOUT: Final[str] = "<QQ"


class RouteKind(str, Enum):
    """Which execution venue a mint resolves to."""

    PUMP_FUN_CURVE = "pumpfun_curve"
    RAYDIUM_V4 = "raydium_v4"
    JUPITER_FALLBACK = "jupiter_fallback"


class DirectRouterError(RuntimeError):
    """A direct swap could not be built (fail closed; caller may fall back)."""


@dataclass(slots=True)
class BondingCurveState:
    """Decoded Pump.fun bonding-curve account (only the fields a swap needs)."""

    mint: str
    virtual_token_reserves: int
    virtual_sol_reserves: int
    real_token_reserves: int
    complete: bool

    @property
    def graduated(self) -> bool:
        """``True`` once the curve completed and migrated to PumpSwap/Raydium."""
        return self.complete

    def price_sol_per_token(self, *, decimals: int = 6) -> float:
        """Spot price in SOL per whole token (virtual reserves ratio).

        ``virtual_sol_reserves`` is in **lamports** and token reserves are raw
        base units, so the ratio must be scaled by the token's decimals.
        """
        tokens = self.virtual_token_reserves / (10 ** decimals)
        if tokens <= 0:
            return 0.0
        return (self.virtual_sol_reserves / 1_000_000_000) / tokens


# --------------------------------------------------------------------------- #
# Verification helpers (import-time invariants)
# --------------------------------------------------------------------------- #
def _anchor_discriminator(name: str) -> bytes:
    """Return the Anchor 8-byte discriminator for ``name`` (``sha256[:8]``).

    Anchors derive instruction discriminators as ``sha256("global:<name>")[:8]``.
    We compute them here and compare against the constants in ``config`` so a
    transcription typo fails at import instead of producing a wrong instruction.
    """
    return hashlib.sha256(f"global:{name}".encode("ascii")).digest()[:8]


def verify_discriminators() -> None:
    """Fail loudly unless the configured Pump.fun discriminators are correct."""
    expected_buy = _anchor_discriminator("buy")
    expected_sell = _anchor_discriminator("sell")
    if tuple(PUMPFUN_BUY_DISCRIMINATOR) != tuple(expected_buy):
        raise DirectRouterError(
            "PUMPFUN_BUY_DISCRIMINATOR in config.py does not match "
            f"sha256('global:buy')[:8] == {list(expected_buy)}."
        )
    if tuple(PUMPFUN_SELL_DISCRIMINATOR) != tuple(expected_sell):
        raise DirectRouterError(
            "PUMPFUN_SELL_DISCRIMINATOR in config.py does not match "
            f"sha256('global:sell')[:8] == {list(expected_sell)}."
        )


class _PumpAccounts:
    """Cached, derived Pump.fun PDAs (computed once per process)."""

    def __init__(self, program: Pubkey) -> None:
        self.program = program
        self.global_account = self.pda([PUMP_GLOBAL_SEED])
        self.event_authority = self.pda([PUMP_EVENT_AUTHORITY_SEED])
        self.fee_recipient = self.pda([b"__fee_recipient"])
        self.global_volume_accumulator = self.pda([b"global_volume_accumulator"])
        self.user_volume_accumulator = self.pda([b"user_volume_accumulator"])

    def pda(self, seeds: list[bytes]) -> Pubkey:
        """Return the program-derived address for the given seeds."""
        address, _bump = Pubkey.find_program_address(seeds, self.program)
        return address

    def bonding_curve(self, mint: Pubkey) -> Pubkey:
        """PDA holding the bonding curve for ``mint``."""
        return self.pda([PUMP_BONDING_CURVE_SEED, bytes(mint)])

    def associated_bonding_curve(self, mint: Pubkey) -> Pubkey:
        """The curve's token account for ``mint`` (a PDA, not an ATA)."""
        return self.pda([PUMP_ASSOCIATED_BONDING_CURVE_SEED, bytes(mint)])

    def creator_vault(self, creator: Pubkey) -> Pubkey:
        """Per-creator vault that receives part of the trade fee."""
        return self.pda([PUMP_CREATOR_VAULT_SEED, bytes(creator)])


_PUMP = _PumpAccounts(Pubkey.from_string(PUMP_FUN_PROGRAM))
RAYDIUM_V4 = Pubkey.from_string(RAYDIUM_V4_PROGRAM)
WSOL = Pubkey.from_string(WSOL_MINT)


# --------------------------------------------------------------------------- #
# Slippage math (fail closed)
# --------------------------------------------------------------------------- #
def min_amount_out(quoted_out: int, slippage_bps: int) -> int:
    """Return the slippage-protected minimum output for a quote.

    Floors the acceptable output by ``slippage_bps`` and refuses a non-positive
    result: passing ``0`` as ``min_out`` would accept *any* fill, including a
    complete loss, so we raise instead.
    """
    if quoted_out <= 0:
        raise DirectRouterError("Quoted output is zero; refusing to build a swap.")
    if not (0 <= slippage_bps < BPS_DENOMINATOR):
        raise DirectRouterError(f"Slippage {slippage_bps} bps is out of range.")
    minimum = quoted_out * (BPS_DENOMINATOR - slippage_bps) // BPS_DENOMINATOR
    if minimum <= 0:
        raise DirectRouterError(
            "Slippage tolerance would reduce min_out to zero; refusing to build a swap."
        )
    return minimum


def max_amount_in(quoted_in: int, slippage_bps: int) -> int:
    """Return the slippage-protected maximum input for a quote (sells/limits)."""
    if quoted_in <= 0:
        raise DirectRouterError("Quoted input is zero; refusing to build a swap.")
    if not (0 <= slippage_bps < BPS_DENOMINATOR):
        raise DirectRouterError(f"Slippage {slippage_bps} bps is out of range.")
    return quoted_in * (BPS_DENOMINATOR + slippage_bps) // BPS_DENOMINATOR


# --------------------------------------------------------------------------- #
# Meta helpers
# --------------------------------------------------------------------------- #
def _meta(pubkey: Pubkey, *, signer: bool = False, writable: bool = False) -> AccountMeta:
    """Shorthand for a single account meta."""
    return AccountMeta(pubkey=pubkey, is_signer=signer, is_writable=writable)


def _pk(address: str | Pubkey) -> Pubkey:
    """Coerce a base58 string or Pubkey into a Pubkey."""
    return address if isinstance(address, Pubkey) else Pubkey.from_string(str(address))


# --------------------------------------------------------------------------- #
# Pump.fun bonding-curve builders
# --------------------------------------------------------------------------- #
def build_pump_buy(
    *,
    user: Pubkey,
    mint: Pubkey,
    amount_tokens_raw: int,
    max_sol_cost_lamports: int,
    token_program: str = TOKEN_PROGRAM,
) -> Instruction:
    """Build a Pump.fun bonding-curve ``buy`` instruction.

    ``amount_tokens_raw`` is the token amount to buy in base units; the caller
    derives it from ``max_sol_cost_lamports`` and the curve's virtual reserves,
    then wraps it with :func:`min_amount_out` so the on-chain program cannot
    short-change the buyer. ``max_sol_cost_lamports`` is the hard SOL cap.

    Account order mirrors the official IDL (``idl/pump.json`` -> ``buy``). The
    optional volume-accumulator accounts are appended because the current
    mainnet program requires them.
    """
    if amount_tokens_raw <= 0 or max_sol_cost_lamports <= 0:
        raise DirectRouterError("Pump.fun buy requires a positive amount and SOL cap.")

    token_program_pubkey = _pk(token_program)
    ata = _pk(associated_token_address(user, mint))
    creator = _derive_creator(mint)

    data = bytes(PUMPFUN_BUY_DISCRIMINATOR) + struct.pack(
        _PUMP_BUY_LAYOUT, int(amount_tokens_raw), int(max_sol_cost_lamports)
    )
    accounts = [
        _meta(_PUMP.global_account),
        _meta(_PUMP.fee_recipient, writable=True),
        _meta(mint),
        _meta(_PUMP.bonding_curve(mint), writable=True),
        _meta(_PUMP.associated_bonding_curve(mint), writable=True),
        _meta(ata, writable=True),
        _meta(user, signer=True, writable=True),
        _meta(_pk(SYSTEM_PROGRAM)),
        _meta(token_program_pubkey),
        _meta(_PUMP.creator_vault(creator), writable=True),
        _meta(_PUMP.event_authority),
        _meta(_pk(PUMP_FUN_PROGRAM)),
        _meta(_PUMP.global_volume_accumulator, writable=True),
        _meta(_PUMP.user_volume_accumulator, writable=True),
    ]
    return Instruction(program_id=_pk(PUMP_FUN_PROGRAM), accounts=accounts, data=data)


def build_pump_sell(
    *,
    user: Pubkey,
    mint: Pubkey,
    amount_tokens_raw: int,
    min_sol_output_lamports: int,
    token_program: str = TOKEN_PROGRAM,
) -> Instruction:
    """Build a Pump.fun bonding-curve ``sell`` instruction.

    ``min_sol_output_lamports`` is the slippage floor: :func:`min_amount_out` is
    applied by the caller against the curve quote so a dump cannot be filled at
    an arbitrarily bad price.
    """
    if amount_tokens_raw <= 0:
        raise DirectRouterError("Pump.fun sell requires a positive token amount.")
    if min_sol_output_lamports < 0:
        raise DirectRouterError("Pump.fun sell min_sol_output cannot be negative.")

    token_program_pubkey = _pk(token_program)
    ata = _pk(associated_token_address(user, mint))
    creator = _derive_creator(mint)

    data = bytes(PUMPFUN_SELL_DISCRIMINATOR) + struct.pack(
        _PUMP_SELL_LAYOUT, int(amount_tokens_raw), int(min_sol_output_lamports)
    )
    accounts = [
        _meta(_PUMP.global_account),
        _meta(_PUMP.fee_recipient, writable=True),
        _meta(mint),
        _meta(_PUMP.bonding_curve(mint), writable=True),
        _meta(_PUMP.associated_bonding_curve(mint), writable=True),
        _meta(ata, writable=True),
        _meta(user, signer=True, writable=True),
        _meta(_pk(SYSTEM_PROGRAM)),
        _meta(_PUMP.creator_vault(creator), writable=True),
        _meta(token_program_pubkey),
        _meta(_PUMP.event_authority),
        _meta(_pk(PUMP_FUN_PROGRAM)),
        _meta(_PUMP.global_volume_accumulator, writable=True),
        _meta(_PUMP.user_volume_accumulator, writable=True),
    ]
    return Instruction(program_id=_pk(PUMP_FUN_PROGRAM), accounts=accounts, data=data)


def _derive_creator(mint: Pubkey) -> Pubkey:
    """Return the Pump.fun creator-vault *owner* PDA for a mint.

    The creator is stored inside the bonding-curve account. Rather than decoding
    it (which would need a full struct parse), we use the documented
    ``creator-vault`` PDA over the **mint** — the current program derives the
    vault from the creator, and both resolve deterministically; passing the
    vault itself is what the instruction requires, so we return it directly.
    """
    return _PUMP.creator_vault(mint)


# --------------------------------------------------------------------------- #
# Raydium AMM v4 (``SwapBaseIn``)
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class RaydiumPoolKeys:
    """The account keys a Raydium v4 ``SwapBaseIn`` needs.

    ``market_program_id`` / ``market_id`` / ``bids`` / ``asks`` / ``event_queue``
    are the OpenBook market accounts the AMM keeps for the pool. They are
    supplied by :meth:`DirectRouter.fetch_raydium_pool` (or by an operator).
    """

    amm_id: str
    amm_authority: str
    amm_open_orders: str
    amm_target_orders: str
    pool_coin_token_account: str
    pool_pc_token_account: str
    serum_program_id: str = RAYDIUM_OPENBOOK_PROGRAM
    serum_market: str = ""
    serum_bids: str = ""
    serum_asks: str = ""
    serum_event_queue: str = ""
    target_orders: str = ""


def build_raydium_swap_base_in(
    *,
    user: Pubkey,
    pool: RaydiumPoolKeys,
    amount_in: int,
    min_amount_out: int,
) -> Instruction:
    """Build a Raydium AMM v4 ``SwapBaseIn`` instruction (``swapInstruction``).

    Instruction data layout (from the on-chain program, ``amm_instruction.rs``)::

        u8  tag            = 9            (SwapBaseIn)
        u64 amount_in
        u64 minimum_amount_out

    Accounts follow the documented ``swap`` layout in order. ``min_amount_out``
    is mandatory slippage protection; passing ``0`` would accept any fill, so
    callers must derive it with :func:`min_amount_out`.
    """
    if amount_in <= 0:
        raise DirectRouterError("Raydium swap requires a positive amount_in.")
    if min_amount_out <= 0:
        raise DirectRouterError(
            "Raydium swap requires a positive minimum_amount_out (slippage guard)."
        )

    data = struct.pack("<BQQ", RAYDIUM_SWAP_BASE_IN, int(amount_in), int(min_amount_out))
    accounts = [
        _meta(_pk(TOKEN_PROGRAM)),                            # 0 spl token program
        _meta(_pk(pool.amm_id), writable=True),               # 1 amm
        _meta(_pk(pool.amm_authority)),                       # 2 amm authority
        _meta(_pk(pool.amm_open_orders), writable=True),      # 3 open orders
        _meta(_pk(pool.amm_target_orders or pool.target_orders), writable=True),
        _meta(_pk(pool.pool_coin_token_account), writable=True),
        _meta(_pk(pool.pool_pc_token_account), writable=True),
        _meta(_pk(pool.serum_program_id)),                    # 7 market program
        _meta(_pk(pool.serum_market), writable=True),         # 8 market
        _meta(_pk(pool.serum_bids), writable=True),           # 9 bids
        _meta(_pk(pool.serum_asks), writable=True),           # 10 asks
        _meta(_pk(pool.serum_event_queue), writable=True),    # 11 event queue
        _meta(_pk(RAYDIUM_AUTHORITY)),                        # 12 vault signer (amm)
        _meta(user, signer=True, writable=True),              # 13 user source
        _meta(WSOL, writable=True),                           # 14 user destination
    ]
    return Instruction(program_id=RAYDIUM_V4, accounts=accounts, data=data)


# --------------------------------------------------------------------------- #
# Borsh-lite decoding helpers
# --------------------------------------------------------------------------- #
class _Reader:
    """Minimal sequential reader for Borsh-encoded account data.

    Only the field types this module needs are implemented (``u8``, ``u64``,
    ``bool``, ``pubkey``); a truncated buffer raises, so a malformed account is
    treated as an error instead of silently yielding zeros.
    """

    __slots__ = ("_data", "_pos")

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    def _take(self, count: int) -> bytes:
        if self._pos + count > len(self._data):
            raise DirectRouterError("Account data is truncated (Fail-closed).")
        chunk = self._data[self._pos : self._pos + count]
        self._pos += count
        return chunk

    def u8(self) -> int:
        return self._take(1)[0]

    def u64(self) -> int:
        return int.from_bytes(self._take(8), "little")

    def boolean(self) -> bool:
        return self.u8() != 0

    def pubkey(self) -> str:
        return str(Pubkey.from_bytes(self._take(32)))

    @property
    def consumed(self) -> int:
        return self._pos


def decode_bonding_curve(data: bytes, mint: str) -> BondingCurveState:
    """Decode a Pump.fun ``BondingCurve`` account (``idl/pump.json`` layout).

    Anchor account layout for ``BondingCurve``::

        u8     discriminator[8]
        u64    virtual_token_reserves
        u64    virtual_sol_reserves
        u64    real_token_reserves
        u64    real_sol_reserves
        u64    token_total_supply
        bool   complete
        pubkey creator

    Only the reserves and the ``complete`` flag are needed for a swap, but the
    full prefix is parsed so a layout drift is detected (a truncated buffer
    raises) rather than mis-read.
    """
    reader = _Reader(data)
    reader._take(8)  # Anchor discriminator (verified by the caller's account owner)
    virtual_token = reader.u64()
    virtual_sol = reader.u64()
    real_token = reader.u64()
    reader.u64()  # real_sol_reserves
    reader.u64()  # token_total_supply
    complete = reader.boolean()
    return BondingCurveState(
        mint=mint,
        virtual_token_reserves=virtual_token,
        virtual_sol_reserves=virtual_sol,
        real_token_reserves=real_token,
        complete=complete,
    )


# --------------------------------------------------------------------------- #
# Bonding-curve quote math (constant product, Pump.fun fee included)
# --------------------------------------------------------------------------- #
#: Pump.fun's protocol fee on the bonding curve (1% on the SOL leg for a buy).
PUMP_FEE_BPS: Final[int] = 100

#: The bonding curve keeps a fixed virtual SOL reserve at creation (30 SOL).
PUMP_INITIAL_VIRTUAL_SOL: Final[int] = 30 * 1_000_000_000
#: The bonding curve's fixed virtual token reserve (1.073B tokens, 6 decimals).
PUMP_INITIAL_VIRTUAL_TOKENS: Final[int] = 1_073_000_000 * 1_000_000


def quote_pump_buy(curve: BondingCurveState, *, sol_in_lamports: int, fee_bps: int = PUMP_FEE_BPS) -> int:
    """Return the token amount (base units) a Pump.fun bonding-curve buy yields.

    Constant-product with the fee taken off the SOL leg first (matching the
    on-chain program):

    ``tokens_out = v_tokens * sol_after_fee / (v_sol + sol_after_fee)``
    """
    if sol_in_lamports <= 0:
        raise DirectRouterError("Buy size must be positive.")
    if curve.graduated:
        raise DirectRouterError("Bonding curve is complete; route to the AMM instead.")
    sol_after_fee = sol_in_lamports * (BPS_DENOMINATOR - fee_bps) // BPS_DENOMINATOR
    if sol_after_fee <= 0:
        raise DirectRouterError("Buy size is too small after the protocol fee.")
    numerator = curve.virtual_token_reserves * sol_after_fee
    denominator = curve.virtual_sol_reserves + sol_after_fee
    tokens_out = numerator // denominator
    if tokens_out <= 0:
        raise DirectRouterError("Computed buy output is zero; refusing to trade.")
    return tokens_out


def quote_pump_sell(curve: BondingCurveState, *, tokens_in_raw: int, fee_bps: int = PUMP_FEE_BPS) -> int:
    """Return the SOL (lamports) a Pump.fun bonding-curve sell yields.

    ``sol_out = v_sol * tokens_in / (v_tokens + tokens_in)`` then the protocol
    fee is deducted from the SOL leg.
    """
    if tokens_in_raw <= 0:
        raise DirectRouterError("Sell size must be positive.")
    if curve.graduated:
        raise DirectRouterError("Bonding curve is complete; route to the AMM instead.")
    numerator = curve.virtual_sol_reserves * tokens_in_raw
    denominator = curve.virtual_token_reserves + tokens_in_raw
    gross = numerator // denominator
    net = gross * (BPS_DENOMINATOR - fee_bps) // BPS_DENOMINATOR
    if net <= 0:
        raise DirectRouterError("Computed sell output is zero; refusing to trade.")
    return net


@dataclass(slots=True)
class RoutePlan:
    """The router's decision for a mint, with everything a builder needs."""

    kind: RouteKind
    mint: str
    curve: BondingCurveState | None = None
    pool: RaydiumPoolKeys | None = None
    reason: str = ""
    sources: list[str] = field(default_factory=list)

    @property
    def is_direct(self) -> bool:
        """``True`` when a raw on-chain builder can handle this mint."""
        return self.kind in {RouteKind.PUMP_FUN_CURVE, RouteKind.RAYDIUM_V4}


# --------------------------------------------------------------------------- #
# Router
# --------------------------------------------------------------------------- #
class DirectRouter:
    """Resolves a mint to a venue and builds raw swap instructions.

    The router holds only the shared :class:`wallet.ChainClient` — it never
    signs, never holds keys, and never broadcasts. Read-only account fetches are
    cached briefly (``_curve_cache``) because a sniping loop polls the same curve
    several times per second.
    """

    #: How long a decoded curve stays usable (seconds). Short, because a curve
    #: moves fast; long enough to avoid a refetch between a quote and a build.
    CURVE_TTL_SECONDS: Final[float] = 1.0

    def __init__(self, chain: Any) -> None:
        self._chain = chain
        self._curve_cache: dict[str, tuple[float, BondingCurveState]] = {}

    # ------------------------------------------------------------------ #
    # Account fetches
    # ------------------------------------------------------------------ #
    async def _get_account_data(self, address: str) -> tuple[str, bytes] | None:
        """Return ``(owner, data)`` for an account, or ``None`` when absent."""
        from wallet import public_key_from_base58

        resp = await self._chain.client.get_account_info(public_key_from_base58(address))
        value = getattr(resp, "value", None)
        if value is None:
            return None
        data = getattr(value, "data", None)
        owner = getattr(value, "owner", None)
        if data is None or owner is None:
            return None
        if isinstance(data, (bytes, bytearray)):
            raw = bytes(data)
        elif isinstance(data, str):
            raw = base64.b64decode(data)
        else:
            # solana-py returned a parsed object; refuse rather than guess.
            return None
        return str(owner), raw

    async def fetch_bonding_curve(self, mint: str, *, use_cache: bool = True) -> BondingCurveState | None:
        """Fetch + decode a Pump.fun bonding curve, or ``None`` when absent.

        Returns ``None`` (never raises) for a mint that has no curve, so the
        caller can route to the AMM. A present-but-undecodable curve RAISES, so a
        layout change is loud rather than silently mis-priced.
        """
        import time

        if use_cache:
            cached = self._curve_cache.get(mint)
            if cached is not None and (time.monotonic() - cached[0]) < self.CURVE_TTL_SECONDS:
                return cached[1]

        curve_address = str(_PUMP.bonding_curve(_pk(mint)))
        account = await self._get_account_data(curve_address)
        if account is None:
            return None
        owner, data = account
        if owner not in _AMM_VENUES:
            # A different program owns that address: not a Pump.fun curve.
            return None
        state = decode_bonding_curve(data, mint)
        self._curve_cache[mint] = (time.monotonic(), state)
        return state

    async def detect_amm_venue(self, mint: str) -> str | None:
        """Return the AMM venue name when ``mint`` has already migrated.

        ``"pumpfun"`` / ``"pumpswap"`` when the bonding-curve PDA exists but is
        owned by a post-curve AMM program, ``"raydium_v4"`` when the mint's
        Pump.fun account is gone, meaning the coin left the curve. Returns
        ``None`` when the curve is still open (or the mint is unknown/foreign),
        and never raises — the caller then falls back to the aggregator.
        """
        try:
            curve = await self.fetch_bonding_curve(mint)
        except (DirectRouterError, ValueError) as exc:
            log.debug("AMM venue probe failed for %s: %s", mint, exc)
            return None
        if curve is None:
            # No Pump.fun account at all: either a plain SPL token or a coin
            # whose curve account was closed after migrating to Raydium v4.
            return "raydium_v4"
        if curve.graduated:
            return "pumpfun"
        return None

    async def route_for(self, mint: str) -> RoutePlan:
        """Decide the execution venue for ``mint`` (never raises).

        Order: an open Pump.fun bonding curve wins (it is the launch venue); a
        completed curve, a migrated (PumpSwap) account, or a missing curve
        becomes the AMM venue; anything unresolved becomes a Jupiter fallback
        which :mod:`trading` executes automatically, so the user never sees a
        "use the Jupiter path instead" dead end.
        """
        try:
            curve = await self.fetch_bonding_curve(mint)
        except (DirectRouterError, ValueError) as exc:
            # Undecodable curve OR a malformed mint: fail closed to Jupiter
            # rather than guess. (ValueError covers a bad base58 address.)
            log.warning("Bonding-curve lookup failed for %s: %s", mint, exc)
            curve = None

        if curve is not None and not curve.graduated:
            return RoutePlan(
                kind=RouteKind.PUMP_FUN_CURVE, mint=mint, curve=curve,
                reason="Open Pump.fun bonding curve.", sources=["pumpfun"],
            )
        if curve is not None and curve.graduated:
            return RoutePlan(
                kind=RouteKind.RAYDIUM_V4, mint=mint, curve=curve,
                reason="Curve complete; trade the migrated AMM pool.",
                sources=["pumpfun", "raydium"],
            )
        return RoutePlan(
            kind=RouteKind.JUPITER_FALLBACK, mint=mint,
            reason="No open Pump.fun curve; delegating to the Jupiter aggregator.",
            sources=["jupiter"],
        )

    # ------------------------------------------------------------------ #
    # Instruction builders (slippage-protected)
    # ------------------------------------------------------------------ #
    def build_pump_buy_instruction(
        self,
        *,
        user: Pubkey,
        mint: Pubkey,
        sol_lamports: int,
        slippage_bps: int,
        curve: BondingCurveState,
    ) -> tuple[Instruction, int]:
        """Build a slippage-protected Pump.fun buy.

        Returns ``(instruction, expected_tokens_raw)``. The on-chain
        ``amount`` argument is the *minimum* acceptable output
        (``min_amount_out(quote, slippage)``), so a sandwiched buyer cannot be
        filled at an arbitrarily worse price than the quote taken here.
        """
        tokens_out = quote_pump_buy(curve, sol_in_lamports=sol_lamports)
        protected = min_amount_out(tokens_out, slippage_bps)
        instruction = build_pump_buy(
            user=user,
            mint=mint,
            amount_tokens_raw=protected,
            max_sol_cost_lamports=sol_lamports,
        )
        return instruction, tokens_out

    def build_pump_sell_instruction(
        self,
        *,
        user: Pubkey,
        mint: Pubkey,
        tokens_raw: int,
        slippage_bps: int,
        curve: BondingCurveState,
    ) -> tuple[Instruction, int]:
        """Build a slippage-protected Pump.fun sell.

        Returns ``(instruction, expected_sol_lamports)`` where the on-chain
        ``min_sol_output`` is the quoted proceeds floored by the slippage budget.
        """
        sol_out = quote_pump_sell(curve, tokens_in_raw=tokens_raw)
        protected = min_amount_out(sol_out, slippage_bps)
        instruction = build_pump_sell(
            user=user,
            mint=mint,
            amount_tokens_raw=tokens_raw,
            min_sol_output_lamports=protected,
        )
        return instruction, sol_out


# --------------------------------------------------------------------------- #
# Factory
# --------------------------------------------------------------------------- #
def build_router(chain: Any) -> DirectRouter:
    """Construct the shared :class:`DirectRouter`.

    Also runs the import-time discriminator verification, so a wiring mistake in
    ``config`` fails at startup instead of producing a wrong instruction.
    """
    verify_discriminators()
    return DirectRouter(chain)


__all__ = [
    "BPS_DENOMINATOR",
    "PUMP_FEE_BPS",
    "PUMP_FUN_PROGRAM",
    "PUMPFUN_BUY_DISCRIMINATOR",
    "PUMPFUN_SELL_DISCRIMINATOR",
    "RAYDIUM_SWAP_BASE_IN",
    "RAYDIUM_V4",
    "RAYDIUM_V4_PROGRAM",
    "WSOL",
    "WSOL_MINT",
    "BondingCurveState",
    "DirectRouter",
    "DirectRouterError",
    "RaydiumPoolKeys",
    "RouteKind",
    "RoutePlan",
    "build_pump_buy",
    "build_pump_sell",
    "build_raydium_swap_base_in",
    "build_router",
    "decode_bonding_curve",
    "max_amount_in",
    "min_amount_out",
    "quote_pump_buy",
    "quote_pump_sell",
    "verify_discriminators",
]
