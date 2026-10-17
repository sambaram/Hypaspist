"""
trading.py
==========
Jupiter swap construction engine + owner fee routing for Hypaspist.

**Non-custodial transaction factory.** This module never signs, decrypts, or
broadcasts. It builds *unsigned* ``VersionedTransaction`` objects, serializes
them to Base64, and returns them to the caller so the user's own wallet (Phantom
/ Solflare, mobile deep-link or browser wallet-adapter) can sign and submit.

Flow (buy example — spend ``X`` SOL of the user's SOL on token ``M``)
---------------------------------------------------------------------
1. ``gross = X`` lamports.
2. ``fee, trade = settings.apply_fee(gross)`` — flat 1% goes to the owner.
3. ``GET /quote`` with ``amount=trade`` (SOL -> M) and a high ``slippageBps``.
4. ``POST /swap`` to obtain the base64 ``VersionedTransaction`` from Jupiter,
   with ``prioritizationFeeLamports`` / ``computeUnitPriceMicroLamports`` set
   for a sniping-grade priority fee.
5. Deserialize into a ``solders.VersionedTransaction``.
6. **Append** a native ``system_program.transfer(fee)`` instruction from the
   user to ``OWNER_FEE_WALLET`` *inside the same transaction*. If the append is
   impossible we fall back to recomputation via ``try_compile``.
7. Serialize the **unsigned** transaction back to Base64 and return it (with
   metadata) to the UI, which hands it to the user's wallet to sign.

Why an explicit transfer instead of Jupiter's ``platformFeeBps``?
-----------------------------------------------------------------
Jupiter's platform fee is taken **in the swapped mint** (the memecoin for a
buy). The product requirement is a **flat 1% in native SOL to the owner wallet**,
which must be deterministic and immediate. An explicit ``system_program.transfer``
in the same transaction gives exactly that, atomically: if the swap reverts, so
does the fee; if the swap lands, the owner is paid in the same slot.
"""

from __future__ import annotations

import asyncio
import base64
import logging
from dataclasses import dataclass, field
from typing import Any, Final, Mapping

import aiohttp
from solders.instruction import AccountMeta, CompiledInstruction, Instruction
from solders.message import MessageHeader, MessageV0
from solders.pubkey import Pubkey
from solders.signature import Signature
from solders.system_program import ID as SYSTEM_PROGRAM_ID
from solders.transaction import VersionedTransaction

from config import LAMPORTS_PER_SOL, WSOL_MINT, settings
import config as _config
from wallet import ChainClient, public_key_from_base58

log = logging.getLogger(__name__)

#: Anchor/SPL "transfer" instruction discriminator for the System Program
#: (SystemInstruction::Transfer == 2), followed by an 8-byte little-endian u64.
_SYSTEM_TRANSFER_DISCRIMINATOR: Final[int] = 2

#: Jupiter's public token API (metadata, search). Separate host from swap API.
_JUPITER_TOKENS_BASE: Final[str] = "https://lite-api.jup.ag/tokens/v1"

#: Jupiter Token API v2 (richer: price, liquidity, organic score, verification).
_JUPITER_TOKENS_V2_BASE: Final[str] = "https://lite-api.jup.ag/tokens/v2"

#: DexScreener public API (no key required) — used as a second liquidity source
#: for ticker resolution and to cross-check that a pool actually exists.
_DEXSCREENER_BASE: Final[str] = "https://api.dexscreener.com/latest/dex"

#: Minimum pool liquidity (USD) we require before auto-resolving a ticker.
#: This is the primary honeypot/scam guard: a real, tradeable token almost
#: always has a pool deeper than this, while scam clones rarely do.
_MIN_RESOLVE_LIQUIDITY_USD: Final[float] = 2_000.0

#: How many candidate tokens to consider from each source before scoring.
_RESOLVE_CANDIDATE_LIMIT: Final[int] = 10


#: Request timeout for Jupiter calls. Sniping wants speed; 15s is generous.
_HTTP_TIMEOUT: Final[int] = 15


class TradeError(RuntimeError):
    """Any user-actionable failure while quoting, building, or landing a swap."""


class InsufficientFundsError(TradeError):
    """Raised when the wallet cannot cover the trade plus the safety reserve."""


@dataclass(slots=True, frozen=True)
class TokenInfo:
    """Minimal token metadata for display + validation."""

    mint: str
    symbol: str
    name: str
    decimals: int
    logo_uri: str | None = None
    #: Current USD price if the provider returned one (best-effort).
    usd_price: float | None = None
    #: Fully-diluted / circulating market cap in USD (best-effort).
    market_cap_usd: float | None = None
    #: Total pool liquidity in USD (best-effort).
    liquidity_usd: float | None = None
    #: 5-minute price change as a percentage (best-effort).
    price_change_5m: float | None = None
    #: True when a provider marks the token as verified/trusted.
    verified: bool = False

    def display(self) -> str:
        """Short ``SYMBOL (name)`` label with a fallback to a shortened mint."""
        symbol = self.symbol or "?"
        name = self.name or "Unknown Token"
        return f"{symbol} — {name}"



@dataclass(slots=True)
class SwapQuote:
    """Normalized subset of a Jupiter quote we actually use."""

    input_mint: str
    output_mint: str
    in_amount: int           # raw base units of input
    out_amount: int          # raw base units of output (expected)
    other_amount_threshold: int
    price_impact_pct: float
    slippage_bps: int
    route_labels: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class SwapResult:
    """Outcome of an executed swap."""

    success: bool
    signature: str | None
    side: str                 # "buy" | "sell"
    input_mint: str
    output_mint: str
    gross_lamports: int        # lamports the user asked to spend (0 for sells)
    fee_lamports: int          # routed to the owner wallet
    trade_lamports: int        # actually swapped (0 for sells)
    in_amount: int
    out_amount: int
    error: str | None = None
    #: Phase 5: referral fee splits applied to this trade (empty when none).
    #: Uses a forward reference to avoid a definition-order dependency.
    fee_splits: list["FeeSplit"] = field(default_factory=list)

    @property
    def fee_sol(self) -> float:
        return self.fee_lamports / LAMPORTS_PER_SOL


@dataclass(slots=True)
class UnsignedSwap:
    """A fully-built but **unsigned** swap, ready for the user to sign.

    This is the heart of the non-custodial model: the server constructs the
    transaction (Jupiter route + our 1% SOL fee transfer) and hands the user a
    Base64 blob to sign *in their own wallet*. The server never holds, sees, or
    signs with a private key.

    Fields
    ------
    payload_b64      : Base64 of the serialized ``VersionedTransaction`` (unsigned).
    side             : ``"buy"`` | ``"sell"``.
    user_public_key  : the payer / owner of the transaction (base58).
    input_mint       : source mint of the swap.
    output_mint      : destination mint of the swap.
    gross_lamports   : lamports the user intends to spend (0 for a sell).
    fee_lamports     : our 1% fee, in native lamports, appended to the tx.
    trade_lamports   : lamports actually routed through Jupiter.
    in_amount        : quote in-amount (base units).
    out_amount       : quote out-amount (base units).
    price_usd        : optional price snapshot used for the confirmation card.
    fee_splits       : Phase-5 referral splits (empty when none).
    recent_blockhash : base58 blockhash the message was built against.
    """

    payload_b64: str
    side: str
    user_public_key: str
    input_mint: str
    output_mint: str
    gross_lamports: int
    fee_lamports: int
    trade_lamports: int
    in_amount: int
    out_amount: int
    price_usd: float | None = None
    fee_splits: list["FeeSplit"] = field(default_factory=list)
    recent_blockhash: str | None = None

    @property
    def fee_sol(self) -> float:
        return self.fee_lamports / LAMPORTS_PER_SOL

    @property
    def trade_sol(self) -> float:
        return self.trade_lamports / LAMPORTS_PER_SOL

    def to_metadata(self) -> dict[str, Any]:
        """Return a JSON-safe metadata dict for the web terminal response."""
        return {
            "side": self.side,
            "user_public_key": self.user_public_key,
            "input_mint": self.input_mint,
            "output_mint": self.output_mint,
            "gross_lamports": self.gross_lamports,
            "fee_lamports": self.fee_lamports,
            "fee_sol": self.fee_sol,
            "trade_lamports": self.trade_lamports,
            "in_amount": self.in_amount,
            "out_amount": self.out_amount,
            "price_usd": self.price_usd,
            "recent_blockhash": self.recent_blockhash,
            "fee_splits": [
                {"wallet": s.wallet, "lamports": s.lamports, "label": s.label}
                for s in self.fee_splits
            ],
        }


# --------------------------------------------------------------------------- #
# Transaction construction helpers
# --------------------------------------------------------------------------- #
class _AccountKeyTable:
    """Maintains a v0 message's ``account_keys`` and header block invariants.

    A v0 message's account key array is ordered in three contiguous blocks:

    ============================  =============================================
    range                         meaning
    ============================  =============================================
    ``[0 : n_sign - n_ro_sign)``  writable signers
    ``[n_sign - n_ro_sign : n_sign)``  readonly signers
    ``[n_sign : len - n_ro_unsigned)`` writable non-signers
    ``[len - n_ro_unsigned : len)``    readonly non-signers
    ============================  =============================================

    When we must introduce a *new* account (e.g. the owner fee wallet) into an
    already-compiled Jupiter message, we have to insert it into the correct
    block and adjust the header counters — otherwise the runtime will reject the
    transaction with an "account not writable / unsigned" error. This class
    encapsulates that arithmetic so ``append_fee_transfer`` stays readable.
    """

    __slots__ = (
        "_msg", "keys", "n_sign", "n_ro_sign", "n_ro_unsigned", "_insertions",
        "_writable_promotions",
    )

    def __init__(self, msg: MessageV0) -> None:
        # ``keys`` is mutated in place as new accounts are inserted. To keep the
        # bookkeeping unambiguous, ``_writable_promotions`` and ``_insertions``
        # are recorded against **original** ``account_keys`` indices, which the
        # insertions never mutate (they only shift things at or after the
        # insertion point). Four distinct index spaces are in play and the names
        # are used consistently throughout this class:
        #
        #   ORIGINAL  index into ``msg.account_keys`` (immutable reference frame)
        #   CURRENT   index into ``self.keys`` *before* :meth:`_partition` runs
        #   FINAL     index into ``ordered``, i.e. the emitted ``account_keys``
        #   APPENDED  index baked into an appended ``CompiledInstruction``, which
        #             is compiled against CURRENT (``index_of`` runs pre-partition)
        self._msg = msg
        self.keys: list[Pubkey] = list(msg.account_keys)
        self.n_sign = msg.header.num_required_signatures
        self.n_ro_sign = msg.header.num_readonly_signed_accounts
        self.n_ro_unsigned = msg.header.num_readonly_unsigned_accounts
        # (ORIGINAL insertion position recorded *after* the insert, new_key) in
        # insertion order; used to convert ORIGINAL <-> CURRENT.
        self._insertions: list[tuple[int, Pubkey]] = []
        # ORIGINAL indices whose privilege is **upgraded** from readonly to
        # writable (see :meth:`promote_to_writable`). A v0 header assigns ONE
        # fixed privilege per key, so an upgrade must be reconciled before the
        # message is rebuilt — otherwise a writable instruction would reference
        # a readonly key and the runtime rejects the whole transaction.
        self._writable_promotions: set[int] = set()

    # -- ORIGINAL / CURRENT index algebra --------------------------------- #
    def _current_from_original(self, original: int) -> int:
        """ORIGINAL static index -> CURRENT: count insertions at or before it.

        ``_insertions`` stores ``(insertion_position, key)`` where the position
        is the *post-insert* CURRENT index. An insertion recorded at position
        ``p`` shifted the original key that previously sat at ``p``, so it
        contributes a shift exactly when ``p <= original``.
        """
        current = original
        for insert_at, _pk in self._insertions:
            if insert_at <= original:
                current += 1
        return current

    def _alt_region_start(self) -> int:
        """ORIGINAL index at which the address-lookup-table region begins.

        Compiled account indices are assigned as ``static_keys`` followed by each
        lookup table's writable then readonly indexes, so the ALT region starts
        at the original account-key count. Indices at or beyond it are NOT
        account keys we can insert before or promote — they are translated by
        :meth:`_translate_alt_index` instead.
        """
        return len(self._msg.account_keys)

    def _translate_alt_index(self, original: int) -> int:
        """ORIGINAL ALT-region index -> CURRENT.

        Every insertion adds a static key, which pushes the whole ALT region
        forward by one, so the shift is simply the number of keys we inserted.
        ALT-loaded accounts keep their relative order and privilege, so nothing
        else about the index changes.
        """
        return original + len(self._insertions)

    def _original_is_writable(self, original: int) -> bool:
        """Whether the ORIGINAL key at ``original`` is writable right now.

        Applied to the *current* key list via the CURRENT index, so insertions
        recorded so far are already accounted for, and a promotion is honoured
        regardless of the original header block.
        """
        if original in self._writable_promotions:
            return True
        i = self._current_from_original(original)
        if i < self.n_sign:
            return i < (self.n_sign - self.n_ro_sign)
        return i < (len(self.keys) - self.n_ro_unsigned)

    # -- privilege predicates -------------------------------------------- #
    def _is_signer(self, i: int) -> bool:
        return i < self.n_sign

    def _is_writable(self, i: int) -> bool:
        """Writability of the CURRENT key at ``i`` (a promoted key is writable)."""
        return self._original_is_writable(self._original_from_current(i))

    def _original_from_current(self, current: int) -> int:
        """CURRENT -> ORIGINAL: the inverse of :meth:`_current_from_original`.

        Only valid for indices present in the original message. The mapping is a
        strict order-preserving injection, so at most one ORIGINAL candidate can
        map back to any CURRENT index.
        """
        for original in range(len(self._msg.account_keys)):
            if self._current_from_original(original) == current:
                return original
        return -1  # pragma: no cover - only reachable for appended keys

    def index_of(self, pk: Pubkey, *, signer: bool, writable: bool) -> int:
        """Return the CURRENT index of ``pk``, inserting it (correctly) if absent.

        Inserting a key shifts every later index by one; the shifts are recorded
        so :meth:`to_message` can remap the *original* instructions' ORIGINAL
        indices. The returned index is in the CURRENT frame — the frame in which
        appended instructions are compiled.

        **Privilege conflict handling.** A v0 account key has one fixed privilege
        in the header — it cannot be both writable and readonly. If ``pk`` is
        already present as readonly but the caller needs it writable (the
        ``rc=4`` fee-destination case, ``ERRORS.md`` E-001), we **promote** it
        rather than fail: Jupiter shares accounts across a route, so the fee
        destination can legitimately already be a readonly participant, and
        bailing out to ``try_compile`` can silently emit an invalid transaction.
        A signer is never conjured from a non-signer, because the inbound message
        cannot supply a signature we do not hold.
        """
        for i, existing in enumerate(self.keys):
            if existing == pk:
                if signer and not self._is_signer(i):
                    raise TradeError(
                        "Cannot append a signed instruction account: the key is "
                        "already present in the message as a non-signer."
                    )
                if writable and not self._is_writable(i):
                    self.promote_to_writable(pk)
                return i

        if signer:
            if writable:
                insert_at = self.n_sign - self.n_ro_sign
            else:
                insert_at = self.n_sign
            self.keys.insert(insert_at, pk)
            self._insertions.append((insert_at, pk))
            self.n_sign += 1
            if not writable:
                self.n_ro_sign += 1
            return insert_at

        if writable:
            # Writable non-signers sit just before the readonly-unsigned block.
            insert_at = len(self.keys) - self.n_ro_unsigned
            self.keys.insert(insert_at, pk)
            self._insertions.append((insert_at, pk))
            return insert_at

        # Readonly non-signer: append at the very end, grow the trailing block.
        self.keys.append(pk)
        self._insertions.append((len(self.keys) - 1, pk))
        self.n_ro_unsigned += 1
        return len(self.keys) - 1

    def promote_to_writable(self, pk: Pubkey) -> None:
        """Upgrade ``pk``'s privilege from readonly to writable.

        Recorded by ORIGINAL index rather than applied eagerly: the actual move
        into the writable block happens in :meth:`_partition`, which runs once in
        :meth:`to_message` so the key order and the header counts stay consistent.
        Promotion only matters for a non-signer — a signer's readonly/writable
        placement is bounded by ``num_readonly_signed_accounts`` and needs no
        movement.
        """
        for original, key in enumerate(self._msg.account_keys):
            if key == pk:
                self._writable_promotions.add(original)
                return
        raise TradeError(  # pragma: no cover - defensive; pk was just resolved
            "Cannot promote the writable privilege of an absent account."
        )

    def _inserted_current_indices(self) -> set[int]:
        """CURRENT indices of every key we appended (always placed writable)."""
        return {insert_at for insert_at, _pk in self._insertions}

    def _current_is_writable(self, i: int) -> bool:
        """Writability of a CURRENT non-signer index.

        An appended key was placed by an insertion helper, which always inserts
        a writable non-signer immediately before the readonly-unsigned block, so
        it is writable by construction. An original key is resolved through the
        ORIGINAL frame, where promotions are recorded.
        """
        if i in self._inserted_current_indices():
            return True
        return self._original_is_writable(self._original_from_current(i))

    def _remap(self, old_index: int) -> int:
        """Map an ORIGINAL account index to its CURRENT index."""
        return self._current_from_original(old_index)

    def _to_final(self, original: int, original_to_final: dict[int, int]) -> int:
        """ORIGINAL -> FINAL for an index that may live in the ALT region.

        A compiled instruction's program-id or account index can point past the
        static ``account_keys`` into the address-lookup-table region. Those
        indices are not keys we can rewrite, but every static insertion still
        pushes the whole region forward, so they are translated by the insertion
        count rather than looked up in the static permutation. Raising here would
        make an otherwise-applicable in-place rewrite fall through to the
        (strictly more fragile) ``try_compile`` fallback.
        """
        if original >= self._alt_region_start():
            return self._translate_alt_index(original)
        try:
            return original_to_final[original]
        except KeyError:
            # An inserted key: it is already in the CURRENT frame, so translate
            # it against the pre-partition snapshot like an appended index.
            raise TradeError(  # pragma: no cover - defensive
                "Cannot translate an inserted account index in the original frame."
            ) from None

    def _partition(self) -> dict[int, int]:
        """Re-derive the canonical key order and return an ORIGINAL->FINAL mapping.

        Solana requires a strict block order for **static** keys::

            [writable signers][readonly signers][writable non-signers][readonly non-signers]

            ^---- num_required_signatures ----^  ^-- num_readonly_unsigned_accounts --^

        (writable before readonly *within* each of the two groups). The insertion
        helpers already place new keys correctly, but a promotion moves an
        *existing* key forward across later entries, so we re-derive the order —
        and the header counts — from ``keys`` here. Re-deriving rather than
        trusting the incrementally maintained counters guarantees the emitted key
        order and the header can never disagree, which is exactly what the runtime
        validates.

        The returned mapping covers **ORIGINAL** indices; :meth:`to_message`
        first converts the pre-existing instructions' ORIGINAL indices through
        :meth:`_current_from_original`, then applies this.

        Duplicate keys cannot occur in a valid ``MessageV0``; we assert that
        instead of silently mis-mapping.
        """
        n_sign = self.n_sign
        signers = self.keys[:n_sign]
        rest = self.keys[n_sign:]

        signed_writable = [
            k for i, k in enumerate(signers) if i < (n_sign - self.n_ro_sign)
        ]
        signed_readonly = [
            k for i, k in enumerate(signers) if not (i < (n_sign - self.n_ro_sign))
        ]
        unsigned_writable = [
            k for i, k in enumerate(rest, start=n_sign) if self._current_is_writable(i)
        ]
        unsigned_readonly = [
            k for i, k in enumerate(rest, start=n_sign)
            if not self._current_is_writable(i)
        ]

        ordered = signed_writable + signed_readonly + unsigned_writable + unsigned_readonly
        if len(set(ordered)) != len(self.keys):  # pragma: no cover - defensive
            raise TradeError(
                "Refusing to rebuild a message whose account keys are not unique."
            )

        current_index_of = {key: i for i, key in enumerate(self.keys)}
        current_to_final = {
            current_index_of[key]: final for final, key in enumerate(ordered)
        }
        original_to_final = {
            original: current_to_final[self._current_from_original(original)]
            for original in range(len(self._msg.account_keys))
        }
        self.keys[:] = ordered
        # Derive the header's readonly-unsigned count from the FINAL order. Any
        # key in the readonly-unsigned block also sits in the appended
        # ``unsigned_readonly`` group, so the count is its size — computed from
        # the groups directly, never by re-reading ``self.n_ro_unsigned`` (which
        # is the value being assigned). ``n_sign`` is untouched: no non-signer
        # became a signer and writable signers still precede readonly signers.
        self.n_ro_unsigned = len(unsigned_readonly)
        return original_to_final

    def to_message(self, extra_instructions: list[CompiledInstruction]) -> MessageV0:
        """Rebuild the message with a corrected header and appended instructions.

        Two corrections are applied to the inbound (Jupiter-compiled) message:

        1. **Re-indexing.** An inserted key shifts every later index, so the
           pre-existing compiled instructions are remapped through the recorded
           insertions; without this they would reference the wrong accounts.
        2. **Re-partitioning.** A promoted key (readonly -> writable) is moved
           into the writable block and *every* index — existing and appended — is
           remapped through the resulting permutation. The header counts are then
           derived from the new ``keys`` length, never from stale increments.

        Skipped entirely when nothing was inserted or promoted, so the common case
        (a Jupiter fee destination that is already writable) round-trips untouched.

        Three index spaces are translated here:

        * the **pre-existing** instructions are indexed in the ORIGINAL frame, so
          they go ORIGINAL -> CURRENT -> FINAL;
        * the **appended** instructions were compiled by :meth:`index_of` in the
          CURRENT frame, so they go CURRENT -> FINAL;
        * the header's readonly counts are read off the FINAL key order (see
          :meth:`_partition`), never from the incrementally maintained counters.

        When nothing was inserted and nothing was promoted, every translation is
        the identity and the inbound message round-trips untouched.
        """
        changed = bool(self._insertions or self._writable_promotions)
        if changed:
            # Snapshot the CURRENT order BEFORE ``_partition`` reorders ``keys``:
            # ``index_of`` handed the appended instructions indices in this frame,
            # so they must be translated against the pre-partition order.
            current_order = list(self.keys)
            original_to_final = self._partition()
            final_index_of = {key: final for final, key in enumerate(self.keys)}
            current_to_final = {
                current: final_index_of[key]
                for current, key in enumerate(current_order)
            }
        remapped: list[CompiledInstruction] = []
        for ix in self._msg.instructions:
            if not changed:
                program_id_index = ix.program_id_index
                accounts = bytes(ix.accounts)
            else:
                program_id_index = self._to_final(ix.program_id_index, original_to_final)
                accounts = bytes(
                    self._to_final(a, original_to_final) for a in ix.accounts
                )
            remapped.append(
                CompiledInstruction(
                    program_id_index=program_id_index,
                    accounts=accounts,
                    data=bytes(ix.data),
                )
            )
        appended: list[CompiledInstruction] = []
        for ix in extra_instructions:
            if not changed:
                program_id_index = ix.program_id_index
                accounts = bytes(ix.accounts)
            else:
                program_id_index = current_to_final[ix.program_id_index]
                accounts = bytes(current_to_final[a] for a in ix.accounts)
            appended.append(
                CompiledInstruction(
                    program_id_index=program_id_index,
                    accounts=accounts,
                    data=bytes(ix.data),
                )
            )

        header = MessageHeader(self.n_sign, self.n_ro_sign, self.n_ro_unsigned)
        return MessageV0(
            header=header,
            account_keys=self.keys,
            recent_blockhash=self._msg.recent_blockhash,
            instructions=remapped + appended,
            address_table_lookups=self._msg.address_table_lookups,
        )


def _owner_fee_meta(owner: Pubkey) -> AccountMeta:
    """Return the **canonical** ``AccountMeta`` for a fee/referral destination.

    A ``system_program.transfer`` *credits* its destination, so the runtime
    requires that account to be **writable**. This is the single place in the
    codebase where the fee-destination meta is minted, so the
    ``is_signer=False, is_writable=True`` guarantee cannot be lost in a future
    refactor (see ``ERRORS.md`` E-001 for the ``rc=4`` bug this prevents).

    ``is_signer=False`` is explicit rather than defaulted: a destination that
    accidentally required a signature would be rejected on-chain, and the
    default is easy to misread at a call site.

    NOTE: this only covers **native SOL**. An SPL-token fee would additionally
    need the destination's associated token account, created before the
    transfer — out of scope here, and asserted impossible by
    ``_assert_fee_destination_writable``.
    """
    return AccountMeta(pubkey=owner, is_signer=False, is_writable=True)


def build_fee_transfer_instruction(
    payer: Pubkey,
    owner: Pubkey,
    lamports: int,
) -> Instruction:
    """Build a high-level ``system_program.transfer`` {:payer -> :owner} ix.

    This is the native-SOL 1% fee instruction appended to every swap. The
    destination meta comes from :func:`_owner_fee_meta`, which is the contract
    that keeps ``OWNER_FEE_WALLET`` writable.
    """
    if lamports <= 0:
        raise TradeError("Fee amount must be positive to build a transfer.")
    data = bytes([_SYSTEM_TRANSFER_DISCRIMINATOR]) + int(lamports).to_bytes(8, "little")
    return Instruction(
        program_id=SYSTEM_PROGRAM_ID,
        accounts=[
            AccountMeta(payer, is_signer=True, is_writable=True),
            _owner_fee_meta(owner),
        ],
        data=data,
    )

@dataclass(slots=True, frozen=True)
class FeeSplit:
    """One destination in a multi-recipient fee split.

    ``lamports`` is this recipient's share; the sum of all splits plus the owner
    remainder equals the gross fee. ``label`` is for logging only.
    """

    wallet: str          # base58 destination
    lamports: int
    label: str = "referrer"


def compute_referral_splits(
    fee_lamports: int,
    referral_chain: list[str],
    tier_shares: tuple[float, ...],
) -> tuple[list[FeeSplit], int]:
    """Split a fee across a referral chain, returning ``(splits, owner_share)``.

    ``referral_chain`` is ordered tier-1 first, so ``tier_shares[i]`` applies to
    ``referral_chain[i]``. Each referrer receives ``floor(fee * share)``; sub-
    lamport remainders roll into the owner's share, guaranteeing:

        sum(splits) + owner_share == fee_lamports   (exactly, never over-pays)

    A referrer whose computed share is 0 lamports is dropped (a 0-lamport
    transfer is rejected by the runtime).
    """
    if fee_lamports <= 0:
        return [], max(0, fee_lamports)

    splits: list[FeeSplit] = []
    distributed = 0
    for idx, wallet in enumerate(referral_chain[: len(tier_shares)]):
        share = int(fee_lamports * tier_shares[idx])
        if share <= 0:
            continue
        if distributed + share > fee_lamports:
            share = fee_lamports - distributed
        if share <= 0:
            break
        splits.append(FeeSplit(wallet=wallet, lamports=share, label=f"tier{idx + 1}"))
        distributed += share

    owner_share = fee_lamports - distributed
    return splits, owner_share


def build_fee_transfers(
    payer: Pubkey,
    owner: Pubkey,
    owner_lamports: int,
    splits: list[FeeSplit],
) -> list[Instruction]:
    """Build every native-SOL fee transfer instruction for one swap.

    Order matters only for readability; the runtime applies them atomically.
    Zero-value transfers are skipped (the system program rejects them).
    """
    instructions: list[Instruction] = []
    for split in splits:
        if split.lamports > 0:
            try:
                dest = Pubkey.from_string(split.wallet)
            except Exception as exc:  # noqa: BLE001 - bad referrer address
                log.warning("Skipping referral split to invalid wallet %r: %s", split.wallet, exc)
                # Redirect the orphaned share to the owner so no SOL is lost.
                owner_lamports += split.lamports
                continue
            instructions.append(build_fee_transfer_instruction(payer, dest, split.lamports))
    if owner_lamports > 0:
        instructions.append(build_fee_transfer_instruction(payer, owner, owner_lamports))
    return instructions



def _resolved_keys_and_flags(
    msg: MessageV0,
    alt_accounts: Mapping[str, Any] | None,
) -> tuple[list[Pubkey], list[bool], list[bool]]:
    """Return ``(keys, is_signer, is_writable)`` for the **full** account list.

    Matches Solana's runtime layout: static keys, then each lookup table's
    writable indexes, then its readonly indexes. ALT-loaded accounts are never
    signers (signers are always static). When the message uses an ALT and its
    resolved contents are unavailable this raises :class:`TradeError` — the
    caller must fail closed rather than guess account mappings.
    """
    static = list(msg.account_keys)
    n_sign = msg.header.num_required_signatures
    n_ro_sign = msg.header.num_readonly_signed_accounts
    n_ro_unsigned = msg.header.num_readonly_unsigned_accounts
    writable_unsigned_end = len(static) - n_ro_unsigned

    keys: list[Pubkey] = list(static)
    signers: list[bool] = [i < n_sign for i in range(len(static))]

    def static_writable(i: int) -> bool:
        if i < n_sign:
            return i < (n_sign - n_ro_sign)
        return i < writable_unsigned_end

    writable: list[bool] = [static_writable(i) for i in range(len(static))]

    lookups = list(msg.address_table_lookups)
    if lookups:
        if not alt_accounts:
            raise TradeError(
                "Cannot decompile a message that uses an address-lookup-table "
                "without resolved ALT contents (fail-closed)."
            )
        for lookup in lookups:
            key = str(lookup.account_key)
            account = alt_accounts.get(key)
            if account is None:
                raise TradeError(
                    f"Address-lookup-table {key} was not resolved (fail-closed)."
                )
            addresses = list(account.addresses)
            for idx in list(lookup.writable_indexes):
                if idx >= len(addresses):
                    raise TradeError(f"ALT {key} writable index {idx} out of range.")
                keys.append(addresses[idx])
                signers.append(False)
                writable.append(True)
            for idx in list(lookup.readonly_indexes):
                if idx >= len(addresses):
                    raise TradeError(f"ALT {key} readonly index {idx} out of range.")
                keys.append(addresses[idx])
                signers.append(False)
                writable.append(False)
    return keys, signers, writable


def decompile_message(
    msg: MessageV0,
    *,
    alt_accounts: Mapping[str, Any] | None = None,
) -> list[Instruction]:
    """Rebuild high-level :class:`Instruction` objects from a compiled message.

    Needed for the *fallback* path: when we cannot safely append to the compiled
    message (rare), we decompile every instruction, add the fee transfer at the
    high level, and let ``MessageV0.try_compile`` recompute the whole message
    (including header + account ordering) from scratch.

    Signer/writable flags are recovered from the header block layout described
    in :class:`_AccountKeyTable`.

    A compiled instruction's account/program index may point **past** the static
    ``account_keys`` into the address-lookup-table region (indices are assigned
    as ``static_keys + each lookup table's writable then readonly indexes``).
    When ``alt_accounts`` (the **resolved** lookup contents, see
    :class:`tx_validator.AltResolver`) is supplied, those indices are resolved
    correctly. When an ALT is referenced but its contents are unavailable, this
    **fails closed** with a clear :class:`TradeError` rather than raising a bare
    ``IndexError`` — account mappings are never guessed.
    """
    keys, signers, writable = _resolved_keys_and_flags(msg, alt_accounts)
    n_total = len(keys)

    instructions: list[Instruction] = []
    for ci in msg.instructions:
        program_id_index = ci.program_id_index
        if program_id_index >= n_total:
            raise TradeError(
                "Cannot decompile a message whose instruction program id points "
                "into an address-lookup-table (fallback unavailable)."
            )
        metas: list[AccountMeta] = []
        for idx in ci.accounts:
            if idx >= n_total:
                raise TradeError(
                    "Cannot decompile a message whose instruction account index "
                    "points into an address-lookup-table (fallback unavailable)."
                )
            metas.append(AccountMeta(keys[idx], signers[idx], writable[idx]))
        instructions.append(
            Instruction(keys[program_id_index], bytes(ci.data), metas)
        )
    return instructions


def _transfer_destinations(instructions: list[Instruction]) -> list[Pubkey]:
    """Return every destination a fee ``system_program.transfer`` would credit.

    We only inspect System-program transfers (discriminator 2, both the 1-byte
    and 4-byte enum encodings) with two accounts, which is the exact shape
    :func:`build_fee_transfer_instruction` emits. Anything else is ignored — the
    caller's instruction list is asserted separately to be fee transfers only.
    """
    destinations: list[Pubkey] = []
    for ix in instructions:
        if ix.program_id != SYSTEM_PROGRAM_ID or len(ix.accounts) != 2:
            continue
        data = bytes(ix.data)
        if not data:
            continue
        # 1-byte enum form (our builder) or 4-byte little-endian enum form
        # (solders' ``system_program.transfer``). Both mean SystemInstruction=2.
        if data[0] != _SYSTEM_TRANSFER_DISCRIMINATOR:
            continue
        if len(data) >= 4 and int.from_bytes(data[:4], "little") != _SYSTEM_TRANSFER_DISCRIMINATOR:
            continue
        destinations.append(ix.accounts[1].pubkey)
    return destinations


def _assert_fee_destination_writable(
    tx: VersionedTransaction,
    instructions: list[Instruction],
) -> None:
    """Prove on the **emitted** message that every fee destination is writable.

    This is the last line of defence for ``ERRORS.md`` E-001. The in-place
    appender and the ``try_compile`` fallback both *attempt* to guarantee the
    privilege, but the guarantee must be verified on the bytes we are about to
    hand to the user — a v0 header encodes writability implicitly, so a wrong
    header silently produces a transaction that only fails on-chain (after the
    user has paid fees to sign it). We would rather refuse to build it.

    The check is a no-op when there are no transfer instructions (a zero-fee
    swap), and is intentionally tolerant of a destination that is absent from the
    static keys *only* if it also appears in the ALT region as writable — see
    :func:`_resolved_keys_and_flags` for how ALT contents are resolved.
    """
    destinations = _transfer_destinations(instructions)
    if not destinations:
        return

    message = tx.message
    if not isinstance(message, MessageV0):  # pragma: no cover - guarded upstream
        raise TradeError("Fee append produced a non-v0 transaction.")

    keys = list(message.account_keys)
    for dest in destinations:
        try:
            idx = keys.index(dest)
        except ValueError:
            raise TradeError(
                f"Fee destination {dest} is not a static account key of the "
                "built transaction (fail-closed: refusing to emit a transfer "
                "that the runtime would reject)."
            ) from None
        if not message.is_maybe_writable(idx):
            raise TradeError(
                f"Fee destination {dest} is not writable in the built "
                "transaction (fail-closed: refusing to emit an invalid fee "
                "transfer; see ERRORS.md E-001)."
            )


def append_fee_transfers_unsigned(
    tx: VersionedTransaction,
    *,
    payer: Pubkey,
    instructions: list[Instruction],
    alt_accounts: Mapping[str, Any] | None = None,
) -> VersionedTransaction:
    """Append fee instructions and return the transaction **unsigned**.

    Non-custodial counterpart of :func:`append_fee_transfers`: identical message
    surgery (the header-aware :class:`_AccountKeyTable` pass, with a decompile
    fallback), but the resulting :class:`VersionedTransaction` carries an empty
    signature list — the user's wallet fills it in after we hand them the Base64.

    The pre-existing (zeroed) signature slots from Jupiter are preserved in
    count: a ``VersionedTransaction`` must have exactly
    ``num_required_signatures`` signature entries, so we reuse ``tx.signatures``
    (which solders deserializes as the correct number of zeroed sigs).

    ``alt_accounts`` is the **resolved** contents of every lookup table the
    message references (from :class:`tx_validator.AltResolver`). Threading it
    through lets the decompile *fallback* resolve ALT-region account indices
    correctly instead of failing closed; when it is omitted and the message uses
    an ALT, the fallback fails closed (never guesses).

    **Post-condition (enforced, not assumed):** every fee destination is a
    writable account of the returned transaction, or this raises
    :class:`TradeError`. See :func:`_assert_fee_destination_writable`.
    """
    message = tx.message
    if not isinstance(message, MessageV0):  # pragma: no cover - Jupiter returns v0
        raise TradeError("Jupiter returned a legacy transaction; cannot append fees.")

    if not instructions:
        return VersionedTransaction.from_bytes(bytes(tx))

    built = _append_fee_transfers_unsigned_inner(
        tx, payer=payer, instructions=instructions, alt_accounts=alt_accounts
    )
    _assert_fee_destination_writable(built, instructions)
    return built


def _append_fee_transfers_unsigned_inner(
    tx: VersionedTransaction,
    *,
    payer: Pubkey,
    instructions: list[Instruction],
    alt_accounts: Mapping[str, Any] | None = None,
) -> VersionedTransaction:
    """The message-surgery body of :func:`append_fee_transfers_unsigned`.

    Split out so the public entry point can apply its post-condition check to the
    result exactly once, regardless of which of the two paths produced it.
    """
    message = tx.message
    if not isinstance(message, MessageV0):  # pragma: no cover - Jupiter returns v0
        raise TradeError("Jupiter returned a legacy transaction; cannot append fees.")

    # ---- Preferred: in-place compiled append, ALTs preserved ------------- #
    try:
        table = _AccountKeyTable(message)
        compiled_list: list[CompiledInstruction] = []
        for ix in instructions:
            index_map: dict[int, int] = {}
            for position, meta in enumerate(ix.accounts):
                index_map[position] = table.index_of(
                    meta.pubkey, signer=meta.is_signer, writable=meta.is_writable
                )
            program_idx = table.index_of(ix.program_id, signer=False, writable=False)
            compiled_list.append(
                CompiledInstruction(
                    program_id_index=program_idx,
                    accounts=bytes(index_map[i] for i in sorted(index_map)),
                    data=bytes(ix.data),
                )
            )
        new_message = table.to_message(compiled_list)
        return VersionedTransaction.populate(new_message, [Signature.default()] * table.n_sign)
    except Exception as exc:  # noqa: BLE001 - fall through to the safe fallback
        log.warning("In-place unsigned fee append failed (%s); using fallback.", exc)

    # ---- Fallback: decompile -> append at high level -> recompile -------- #
    try:
        decompiled = decompile_message(message, alt_accounts=alt_accounts)
        decompiled.extend(instructions)
        new_message = MessageV0.try_compile(
            payer=payer,
            instructions=decompiled,
            address_lookup_table_accounts=_alt_accounts_from(message, alt_accounts),
            recent_blockhash=message.recent_blockhash,
        )
        n_sign = new_message.header.num_required_signatures
        return VersionedTransaction.populate(new_message, [Signature.default()] * n_sign)
    except Exception as exc:  # noqa: BLE001
        raise TradeError(f"Unable to append fee transfer instructions: {exc}") from exc


def serialize_unsigned(tx: VersionedTransaction) -> str:
    """Serialize a transaction to a Base64 string for wallet-adapter consumption.

    ``VersionedTransaction`` requires its signature slots to be populated; the
    caller (Jupiter) already gives us the right number of zeroed signatures, so
    ``bytes(tx)`` round-trips losslessly. Raises :class:`TradeError` on any
    serialization problem so a broken payload never reaches the user.
    """
    try:
        return base64.b64encode(bytes(tx)).decode("ascii")
    except Exception as exc:  # noqa: BLE001
        raise TradeError(f"Failed to serialize the unsigned transaction: {exc}") from exc


def _alt_accounts_from(
    message: MessageV0,
    alt_accounts: Mapping[str, Any] | None = None,
) -> list[Any]:
    """Return the (already-resolved) ALT accounts referenced by a message.

    Jupiter's compiled message only stores ALT *lookup keys*, not their address
    contents. When ``alt_accounts`` (resolved by :class:`tx_validator.AltResolver`)
    is supplied, we return each referenced table in message order so
    ``try_compile`` can rebuild the *same* layout. When it is missing and the
    message references an ALT, we return an empty list — ``try_compile`` then
    inlines all accounts (valid, just larger); the primary in-place path avoids
    this entirely, which is why it is preferred.
    """
    if alt_accounts is None:
        return []
    out: list[Any] = []
    for lookup in message.address_table_lookups:
        account = alt_accounts.get(str(lookup.account_key))
        if account is None:
            # A referenced table could not be resolved: fail closed by returning
            # nothing so try_compile inlines (never guess contents).
            return []
        out.append(account)
    return out



# --------------------------------------------------------------------------- #
# Jupiter HTTP client
# --------------------------------------------------------------------------- #
class JupiterClient:
    """Async client for the Jupiter Quote/Swap API (v1 scheme) + token metadata.

    Endpoints used
    --------------
    * ``GET  {base}/quote``  — fetch a route quote.
    * ``POST {base}/swap``   — build a base64 ``VersionedTransaction``.
    * ``GET  {tokens}/token/{mint}`` — token metadata (symbol/name/decimals).
    * ``GET  {tokens}/search``       — resolve a token by symbol/name.

    The client owns a single :class:`aiohttp.ClientSession` created lazily and
    reused across requests, so TCP/TLS setup is paid once.
    """

    def __init__(self, base_url: str, api_key: str | None, session: aiohttp.ClientSession | None = None) -> None:
        self._base = base_url.rstrip("/")
        self._api_key = api_key
        self._session = session
        self._owns_session = session is None

    # ------------------------------------------------------------------ #
    # Session lifecycle
    # ------------------------------------------------------------------ #
    async def _get_session(self) -> aiohttp.ClientSession:
        """Lazily create (and reuse) the HTTP session."""
        if self._session is None or self._session.closed:
            timeout = aiohttp.ClientTimeout(total=_HTTP_TIMEOUT, connect=5)
            self._session = aiohttp.ClientSession(
                timeout=timeout,
                # Keep a healthy pool of warm connections for burst traffic.
                connector=aiohttp.TCPConnector(limit=32, ttl_dns_cache=300, enable_cleanup_closed=True),
            )
            self._owns_session = True
        return self._session

    async def close(self) -> None:
        """Close the session if we created it."""
        if self._owns_session and self._session is not None and not self._session.closed:
            await self._session.close()

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self._api_key:
            headers["x-api-key"] = self._api_key
        return headers

    async def _request_json(self, method: str, url: str, **kwargs: Any) -> Any:
        """Issue a request and decode JSON, translating transport errors.

        Jupiter occasionally returns HTTP 4xx with a helpful JSON body (e.g. "no
        route"). We surface that message verbatim so the user sees something
        actionable rather than a generic failure.
        """
        session = await self._get_session()
        try:
            async with session.request(method, url, headers=self._headers(), **kwargs) as resp:
                text = await resp.text()
                if resp.status >= 400:
                    snippet = text[:300].replace("\n", " ")
                    raise TradeError(f"Jupiter API error {resp.status}: {snippet}")
                try:
                    return await resp.json(content_type=None)
                except aiohttp.ContentTypeError as exc:  # pragma: no cover - rare
                    raise TradeError(f"Jupiter returned non-JSON response: {text[:200]}") from exc
        except aiohttp.ClientError as exc:
            raise TradeError(f"Network error contacting Jupiter: {exc}") from exc
        except asyncio.TimeoutError as exc:
            raise TradeError("Jupiter request timed out.") from exc

    # ------------------------------------------------------------------ #
    # Quote
    # ------------------------------------------------------------------ #
    async def get_quote(
        self,
        *,
        input_mint: str,
        output_mint: str,
        amount: int,
        slippage_bps: int,
        only_direct_routes: bool = False,
        restrict_intermediate_tokens: bool = True,
    ) -> SwapQuote:
        """Fetch a swap quote.

        ``amount`` is in the input mint's **raw base units** (lamports for SOL).
        ``restrictIntermediateTokens`` guards against low-liquidity sandwiches on
        brand-new memecoins by limiting hop-through mints to a trusted set.
        """
        params = {
            "inputMint": input_mint,
            "outputMint": output_mint,
            "amount": str(int(amount)),
            "slippageBps": str(int(slippage_bps)),
            "onlyDirectRoutes": "true" if only_direct_routes else "false",
            "restrictIntermediateTokens": "true" if restrict_intermediate_tokens else "false",
            "swapMode": "ExactIn",
        }
        data = await self._request_json("GET", f"{self._base}/quote", params=params)

        try:
            route_labels: list[str] = []
            for step in data.get("routePlan", []):
                label = step.get("swapInfo", {}).get("label")
                if label:
                    route_labels.append(label)
            return SwapQuote(
                input_mint=str(data["inputMint"]),
                output_mint=str(data["outputMint"]),
                in_amount=int(data["inAmount"]),
                out_amount=int(data["outAmount"]),
                other_amount_threshold=int(data.get("otherAmountThreshold", 0)),
                price_impact_pct=float(data.get("priceImpactPct", 0.0)) * 100.0,
                slippage_bps=int(data.get("slippageBps", slippage_bps)),
                route_labels=route_labels,
                raw=data,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise TradeError(f"Malformed quote response from Jupiter: {exc}") from exc


    # ------------------------------------------------------------------ #
    # Swap transaction build
    # ------------------------------------------------------------------ #
    async def get_swap_transaction(
        self,
        *,
        quote: SwapQuote,
        user_public_key: str,
        priority_fee_micro_lamports: int,
        wrap_and_unwrap_sol: bool = True,
        as_legacy_transaction: bool = False,
        dynamic_slippage: bool = False,
    ) -> VersionedTransaction:
        """Ask Jupiter to build the swap transaction and deserialize it.

        We request a **v0** transaction (``asLegacyTransaction=False``) so it can
        carry Address Lookup Tables — essential for complex multi-hop memecoin
        routes to fit in a single packet.

        Priority fee: we pass ``computeUnitPriceMicroLamports`` so Jupiter bakes
        the ``SetComputeUnitPrice`` instruction in for us. ``prioritizationFeeLamports``
        is a higher-level alternative that Jupiter estimates; passing the explicit
        unit price gives us deterministic control.
        """
        body: dict[str, Any] = {
            "quoteResponse": {
                "inputMint": quote.raw.get("inputMint", quote.input_mint),
                "inAmount": str(quote.in_amount),
                "outputMint": quote.raw.get("outputMint", quote.output_mint),
                "outAmount": str(quote.out_amount),
                "otherAmountThreshold": str(quote.other_amount_threshold),
                "swapMode": quote.raw.get("swapMode", "ExactIn"),
                "slippageBps": int(quote.slippage_bps),
            },
            "userPublicKey": user_public_key,
            "wrapAndUnwrapSol": wrap_and_unwrap_sol,
            "useSharedAccounts": True,
            "asLegacyTransaction": as_legacy_transaction,
            "dynamicComputeUnitLimit": True,
            "computeUnitPriceMicroLamports": int(priority_fee_micro_lamports),
            "dynamicSlippage": dynamic_slippage,
        }
        # Include the full fresh quote too: some deployments intersect on it.
        body["quoteResponse"].update(
            {k: v for k, v in quote.raw.items() if k not in body["quoteResponse"]}
        )
        data = await self._request_json("POST", f"{self._base}/swap", json=body)

        b64 = data.get("swapTransaction")
        if not b64:
            raise TradeError("Jupiter did not return a swap transaction.")
        try:
            raw = base64.b64decode(b64)
            return VersionedTransaction.from_bytes(raw)
        except Exception as exc:  # noqa: BLE001
            raise TradeError(f"Failed to deserialize Jupiter transaction: {exc}") from exc

    # ------------------------------------------------------------------ #
    # Token metadata
    # ------------------------------------------------------------------ #
    async def get_token_info(self, mint: str) -> TokenInfo | None:
        """Return metadata for a mint, or ``None`` if Jupiter does not know it.

        A ``None`` here is a strong (not definitive) signal that the CA is
        invalid or has no liquidity — the caller warns the user accordingly.
        """
        try:
            data = await self._request_json("GET", f"{_JUPITER_TOKENS_BASE}/token/{mint}")
        except TradeError as exc:
            # 404 / "not found" is expected for unknown mints; log at debug.
            log.debug("Token metadata lookup failed for %s: %s", mint, exc)
            return None
        if not isinstance(data, dict):
            return None
        try:
            return TokenInfo(
                mint=str(data.get("id", mint)),
                symbol=str(data.get("symbol") or ""),
                name=str(data.get("name") or ""),
                decimals=int(data.get("decimals", 0)),
                logo_uri=data.get("icon"),
            )
        except (TypeError, ValueError):
            return None

    async def search_tokens(self, query: str, limit: int = 5) -> list[TokenInfo]:
        """Search Jupiter's token list by symbol or name (used for CA resolution)."""
        try:
            data = await self._request_json("GET", f"{_JUPITER_TOKENS_BASE}/search", params={"query": query})
        except TradeError:
            return []
        results: list[TokenInfo] = []
        for item in (data if isinstance(data, list) else [])[:limit]:
            if not isinstance(item, dict):
                continue
            results.append(
                TokenInfo(
                    mint=str(item.get("id", "")),
                    symbol=str(item.get("symbol") or ""),
                    name=str(item.get("name") or ""),
                    decimals=int(item.get("decimals", 0) or 0),
                    logo_uri=item.get("icon"),
                )
            )
        return [t for t in results if t.mint]

    # ------------------------------------------------------------------ #
    # Smart ticker resolution (Trojan-style "$TICKER" support)
    # ------------------------------------------------------------------ #
    async def search_tokens_v2(self, query: str, limit: int = _RESOLVE_CANDIDATE_LIMIT) -> list[TokenInfo]:
        """Search the richer Jupiter Token API v2 by symbol/name/mint.

        Unlike v1, v2 returns live market data (``usdPrice``, ``liquidity``,
        ``mcap``/``fdv``, 5-minute price change, ``organicScore``) and a
        verification flag — exactly what we need to pick the *real* token and to
        render the Trojan-style summary card.

        Returns an empty list on any error: ticker resolution is best-effort and
        must never raise into the user's buy flow.
        """
        try:
            data = await self._request_json(
                "GET", f"{_JUPITER_TOKENS_V2_BASE}/search", params={"query": query}
            )
        except TradeError as exc:
            log.debug("Jupiter v2 token search failed for %r: %s", query, exc)
            return []

        items = data if isinstance(data, list) else data.get("tokens", []) if isinstance(data, dict) else []
        results: list[TokenInfo] = []
        for item in items[:limit]:
            if not isinstance(item, dict):
                continue
            parsed = self._parse_v2_token(item)
            if parsed is not None:
                results.append(parsed)
        return results

    @staticmethod
    def _parse_v2_token(item: dict[str, Any]) -> "TokenInfo | None":
        """Normalise a Jupiter Token API v2 object into :class:`TokenInfo`.

        All market fields are optional — a newly-created token may not have a
        price or liquidity yet, and that must not break parsing.
        """
        mint = item.get("id") or item.get("address") or item.get("mint")
        if not mint:
            return None

        def _f(key: str) -> float | None:
            raw = item.get(key)
            if raw is None:
                return None
            try:
                return float(raw)
            except (TypeError, ValueError):
                return None

        # 5-minute price change lives under stats5m.priceChange (percent).
        change_5m = _deep_get_float(item, ("stats5m", "priceChange"))

        audit = item.get("audit") if isinstance(item.get("audit"), dict) else {}

        return TokenInfo(
            mint=str(mint),
            symbol=str(item.get("symbol") or ""),
            name=str(item.get("name") or ""),
            decimals=int(item.get("decimals", 0) or 0),
            logo_uri=item.get("icon"),
            usd_price=_f("usdPrice"),
            market_cap_usd=_f("mcap") or _f("fdv"),
            liquidity_usd=_f("liquidity"),
            price_change_5m=change_5m,
            # Treat a token as "verified" only when not flagged suspicious.
            verified=bool(item.get("isVerified")) and "isSus" not in audit,
        )

    async def search_dexscreener(self, query: str, limit: int = _RESOLVE_CANDIDATE_LIMIT) -> list[TokenInfo]:
        """Search DexScreener for Solana pairs matching a symbol/name.

        DexScreener is used as an independent liquidity cross-check: Jupiter
        might rank a brand-new token highly while its actual pool is tiny. We
        only keep **Solana** pairs and collapse multiple pools per mint by
        keeping the deepest one.

        Returns an empty list on any error (best-effort).
        """
        try:
            data = await self._request_json("GET", f"{_DEXSCREENER_BASE}/search", params={"q": query})
        except TradeError as exc:
            log.debug("DexScreener search failed for %r: %s", query, exc)
            return []

        pairs = data.get("pairs") if isinstance(data, dict) else None
        if not isinstance(pairs, list):
            return []

        # Collapse to the deepest Solana pool per base-token mint.
        best_by_mint: dict[str, dict[str, Any]] = {}
        for pair in pairs:
            if not isinstance(pair, dict):
                continue
            if str(pair.get("chainId", "")).lower() != "solana":
                continue
            base = pair.get("baseToken") or {}
            mint = base.get("address")
            if not mint:
                continue
            liquidity = _deep_get_float(pair, ("liquidity", "usd")) or 0.0
            existing = best_by_mint.get(str(mint))
            if existing is None or liquidity > (_deep_get_float(existing, ("liquidity", "usd")) or 0.0):
                best_by_mint[str(mint)] = pair

        # Rank by liquidity (deepest first) — the primary honeypot defence.
        ranked = sorted(
            best_by_mint.values(),
            key=lambda p: _deep_get_float(p, ("liquidity", "usd")) or 0.0,
            reverse=True,
        )

        results: list[TokenInfo] = []
        for pair in ranked[:limit]:
            base = pair.get("baseToken") or {}
            results.append(
                TokenInfo(
                    mint=str(base.get("address")),
                    symbol=str(base.get("symbol") or ""),
                    name=str(base.get("name") or ""),
                    decimals=0,  # DexScreener omits decimals; enriched later.
                    logo_uri=(pair.get("info") or {}).get("imageUrl"),
                    usd_price=_deep_get_float(pair, ("priceUsd",)),
                    market_cap_usd=_deep_get_float(pair, ("marketCap",)) or _deep_get_float(pair, ("fdv",)),
                    liquidity_usd=_deep_get_float(pair, ("liquidity", "usd")),
                    price_change_5m=_deep_get_float(pair, ("priceChange", "m5")),
                )
            )
        return results


    async def resolve_ticker(self, ticker: str) -> TokenInfo | None:
        """Resolve a bare ticker (e.g. ``TRUMP``) to the best Solana token.

        Algorithm (Trojan-style, conservative by design):

        1. Query **Jupiter Token API v2** and **DexScreener** concurrently.
        2. Keep only exact, case-insensitive **symbol** matches (a search for
           "BONK" must not silently resolve to "BONKINU").
        3. Drop anything below :data:`_MIN_RESOLVE_LIQUIDITY_USD`, and anything
           Jupiter flagged as suspicious.
        4. Score survivors by ``liquidity + verification bonus + market-cap`` and
           return the winner — enriched with decimals + price so the summary
           card is accurate.

        Returns ``None`` when no confident, liquid exact-symbol match exists.
        """
        clean = ticker.strip().lstrip("$").strip()
        if not clean:
            return None
        wanted = clean.upper()

        # Fan out to both sources; one failing must not sink the other.
        jup_res, dex_res = await asyncio.gather(
            self.search_tokens_v2(clean),
            self.search_dexscreener(clean),
            return_exceptions=True,
        )
        candidates: list[TokenInfo] = []
        if isinstance(jup_res, list):
            candidates.extend(jup_res)
        if isinstance(dex_res, list):
            candidates.extend(dex_res)

        if not candidates:
            return None

        # Merge duplicates by mint, preferring the record with more data
        # (Jupiter v2 gives decimals + price; DexScreener gives liquidity).
        merged: dict[str, TokenInfo] = {}
        for tok in candidates:
            if tok.symbol.upper() != wanted:
                continue  # exact symbol match only
            prev = merged.get(tok.mint)
            merged[tok.mint] = _merge_token_info(prev, tok) if prev else tok

        if not merged:
            return None

        # Reject suspicious / illiquid candidates.
        viable = [
            t for t in merged.values()
            if (t.liquidity_usd or 0.0) >= _MIN_RESOLVE_LIQUIDITY_USD
        ]
        if not viable:
            log.info("Ticker %s matched only illiquid pools; refusing to resolve.", wanted)
            return None

        # Rank: liquidity dominates, then verification, then market-cap weight.
        def _score(t: TokenInfo) -> float:
            score = (t.liquidity_usd or 0.0)
            if t.verified:
                score *= 1.25
            if t.market_cap_usd:
                score += min(t.market_cap_usd, 50_000_000) * 0.02
            return score

        winner = max(viable, key=_score)

        # Enrich decimals/price/market-cap from Jupiter if we only had DEX data.
        if winner.decimals == 0 or winner.usd_price is None:
            enriched = await self._enrich_token(winner.mint)
            if enriched is not None:
                winner = _merge_token_info(winner, enriched)

        log.info(
            "Resolved ticker $%s -> %s (%s) liquidity=%.0f verified=%s",
            wanted, winner.symbol, winner.mint, winner.liquidity_usd or 0.0, winner.verified,
        )
        return winner

    async def _enrich_token(self, mint: str) -> TokenInfo | None:
        """Fetch full metadata for a mint (decimals/price) via Jupiter v2/v1."""
        try:
            data = await self._request_json(
                "GET", f"{_JUPITER_TOKENS_V2_BASE}/search", params={"query": mint}
            )
            items = data if isinstance(data, list) else data.get("tokens", []) if isinstance(data, dict) else []
            for item in items:
                if isinstance(item, dict) and str(item.get("id", "")) == mint:
                    return self._parse_v2_token(item)
        except TradeError:
            pass
        # Fall back to the v1 single-token endpoint for basic fields.
        return await self.get_token_info(mint)

    async def resolve_contract_metadata(self, mint: str) -> TokenInfo | None:
        """Return enriched metadata for a known CA (price/MC/liquidity).

        Public wrapper around :meth:`_enrich_token` used by the bot to upgrade a
        plain :meth:`get_token_info` result into the full Trojan-style summary
        card (price + market cap + liquidity + 5m change).
        """
        return await self._enrich_token(mint)


# --------------------------------------------------------------------------- #
# Ticker-resolution helpers
# --------------------------------------------------------------------------- #
def _deep_get_float(obj: Any, path: tuple[str, ...]) -> float | None:
    """Safely walk a nested dict and coerce the leaf to ``float``.

    Used to read provider JSON (e.g. ``("liquidity", "usd")``) without a
    dozens-of-``if`` chain, and to tolerate missing/None/str values — all of
    which appear in real API responses.
    """
    cur: Any = obj
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
        if cur is None:
            return None
    try:
        return float(cur)
    except (TypeError, ValueError):
        return None


def _merge_token_info(base: TokenInfo | None, extra: TokenInfo) -> TokenInfo:
    """Merge two :class:`TokenInfo` records, preferring non-empty fields.

    ``base`` wins for identity (mint/symbol/name); ``extra`` fills any gaps
    (e.g. decimals or price that one provider omitted). A ``0`` decimals value is
    treated as "unknown" and overridden, because 0-decimal Solana memecoins are
    rare enough that a provider omission is the likelier explanation.
    """
    if base is None:
        return extra
    return TokenInfo(
        mint=base.mint or extra.mint,
        symbol=base.symbol or extra.symbol,
        name=base.name or extra.name,
        decimals=base.decimals if base.decimals else extra.decimals,
        logo_uri=base.logo_uri or extra.logo_uri,
        usd_price=base.usd_price if base.usd_price is not None else extra.usd_price,
        market_cap_usd=base.market_cap_usd if base.market_cap_usd is not None else extra.market_cap_usd,
        liquidity_usd=max(base.liquidity_usd or 0.0, extra.liquidity_usd or 0.0) or None,
        price_change_5m=(
            base.price_change_5m if base.price_change_5m is not None else extra.price_change_5m
        ),
        verified=base.verified or extra.verified,
    )







# --------------------------------------------------------------------------- #
# Swap engine
# --------------------------------------------------------------------------- #
class SwapEngine:
    """End-to-end orchestrator: fee split -> quote -> build -> fee-append -> send.

    Holds the Jupiter client and the shared :class:`ChainClient` (RPC). One
    instance lives for the lifetime of the bot and is shared across all handlers;
    it is stateless per-swap, so concurrent users cannot interfere.
    """

    def __init__(
        self,
        jupiter: JupiterClient,
        chain: ChainClient,
    ) -> None:
        self._jupiter = jupiter
        self._chain = chain
        self._owner = public_key_from_base58(settings.owner_fee_wallet)
        # Lazily-built, shared ALT resolver so every presentation path resolves
        # address-lookup-tables the same way (and caches the result).
        self._alt_resolver: Any = None

    async def gate(self, unsigned: UnsignedSwap) -> "Any":
        """Run the **mandatory** pre-signing gate on an unsigned swap.

        Every transaction-presentation path (manual, sniper, copy-trade,
        limit/TP-SL/DCA, multi-wallet, web) MUST call this before handing the
        user a deep link or Base64 payload. It decodes the exact payload,
        resolves ALTs, runs ``validate_unsigned_tx``, checks blockhash freshness,
        and runs the fail-closed simulation gate. On any failure it raises
        :class:`tx_gate.TxGateError` — a hard stop; no signing link may be
        issued.

        Returns a :class:`tx_gate.GateResult` (validated tx + summary). Lazy
        import avoids a hard import cycle (``tx_gate`` imports ``trading``).
        """
        from tx_gate import make_alt_resolver, validate_and_simulate

        if self._alt_resolver is None:
            self._alt_resolver = make_alt_resolver(self._chain)
        return await validate_and_simulate(
            unsigned,
            simulate=self._chain.simulate_transaction,
            alt_resolver=self._alt_resolver,
            owner_fee_wallet=settings.owner_fee_wallet,
        )

    async def _resolve_tx_alts(self, tx: "VersionedTransaction") -> "Any":
        """Resolve any address-lookup-tables a built message references.

        Returns ``None`` when the message uses no ALT (the common case, so no RPC
        call is made). Raises on resolution failure — the caller treats this as
        fail-closed. Used to thread resolved ALT contents into the fee-append
        fallback so its account indices are exact instead of being inlined.
        """
        from tx_gate import make_alt_resolver

        message = tx.message
        if not isinstance(message, MessageV0):
            return None
        alt_keys = [str(lk.account_key) for lk in message.address_table_lookups]
        if not alt_keys:
            return None
        if self._alt_resolver is None:
            self._alt_resolver = make_alt_resolver(self._chain)
        return await self._alt_resolver.resolve(alt_keys)

    # ------------------------------------------------------------------ #
    # Buy
    # ------------------------------------------------------------------ #
    async def buy(
        self,
        *,
        user_public_key: str,
        token_mint: str,
        sol_amount: float,
        slippage_bps: int,
        referral_chain: list[str] | None = None,
    ) -> UnsignedSwap:
        """Build an **unsigned** buy of ``token_mint`` for ``sol_amount`` SOL.

        Non-custodial: this method never signs. It quotes the route, asks
        Jupiter to compile a v0 transaction for the user's *external* wallet,
        appends our 1% native-SOL fee transfer (plus any referral splits) and
        returns the serialized Base64 payload for the user to sign in their own
        wallet.

        The user's balance is checked against ``sol_amount + MIN_SOL_RESERVE``
        first, so a wallet is never asked to sign a transaction it cannot fund.

        ``referral_chain`` (Phase 5) is an ordered list of referrer wallets
        (tier-1 first). When present, the collected fee is split across them
        **inside the same atomic transaction**, with the remainder going to the
        owner. The split is exact (see :func:`compute_referral_splits`).
        """
        gross_lamports = int(round(sol_amount * LAMPORTS_PER_SOL))
        if gross_lamports <= 0:
            raise TradeError("Buy amount must be greater than zero.")

        # --- Guards ------------------------------------------------------- #
        # MAX_SINGLE_BUY_SOL is a *warning threshold* enforced in the UI layer
        # (extra confirmation). The engine only refuses truly outsized amounts
        # via a hard safety ceiling (10x), so a confirmed large buy can proceed.
        hard_ceiling = settings.max_single_buy_lamports * 10
        if gross_lamports > hard_ceiling:
            raise TradeError(
                f"Amount exceeds the hard safety ceiling of "
                f"{settings.max_single_buy_sol * 10:g} SOL."
            )
        if token_mint == WSOL_MINT:
            raise TradeError("That is wrapped SOL — choose the target token's mint.")

        balance = await self._chain.get_sol_balance(user_public_key)
        required = gross_lamports + settings.min_sol_reserve_lamports
        if balance < required:
            raise InsufficientFundsError(
                f"Insufficient SOL. You need ~{(required) / LAMPORTS_PER_SOL:.6f} SOL "
                f"(including the {settings.min_sol_reserve} SOL safety reserve); "
                f"wallet holds {balance / LAMPORTS_PER_SOL:.6f} SOL."
            )

        # --- Fee split (1% to the owner, in native SOL) ------------------- #
        # Uses the *live* runtime fee so an admin override takes effect instantly.
        fee_lamports, trade_lamports = _config.runtime.apply_fee(gross_lamports)
        fee_splits, owner_fee = compute_referral_splits(
            fee_lamports, referral_chain or [], _config.REFERRAL_TIER_SHARES
        )
        log.info(
            "BUY(quote) user=%s mint=%s gross=%d fee=%d trade=%d bps=%d referrers=%d",
            user_public_key, token_mint, gross_lamports, fee_lamports, trade_lamports,
            slippage_bps, len(fee_splits),
        )

        # --- Quote + build ------------------------------------------------ #
        quote = await self._jupiter.get_quote(
            input_mint=WSOL_MINT,
            output_mint=token_mint,
            amount=trade_lamports,
            slippage_bps=slippage_bps,
        )
        tx = await self._jupiter.get_swap_transaction(
            quote=quote,
            user_public_key=user_public_key,
            priority_fee_micro_lamports=settings.priority_fee_micro_lamports,
        )

        # --- Append the fee transfers into the SAME unsigned transaction --- #
        payer = public_key_from_base58(user_public_key)
        fee_instructions = build_fee_transfers(payer, self._owner, owner_fee, fee_splits)
        # Thread any resolved ALT contents through so the append fallback keeps
        # exact account mappings (the common no-ALT case skips the RPC entirely).
        try:
            alt_accounts = await self._resolve_tx_alts(tx)
        except Exception:  # noqa: BLE001 - resolution failure is fail-closed below
            alt_accounts = None
        unsigned = append_fee_transfers_unsigned(
            tx, payer=payer, instructions=fee_instructions, alt_accounts=alt_accounts
        )
        payload = serialize_unsigned(unsigned)

        return UnsignedSwap(
            payload_b64=payload,
            side="buy",
            user_public_key=user_public_key,
            input_mint=WSOL_MINT,
            output_mint=token_mint,
            gross_lamports=gross_lamports,
            fee_lamports=fee_lamports,
            trade_lamports=trade_lamports,
            in_amount=quote.in_amount,
            out_amount=quote.out_amount,
            fee_splits=fee_splits,
            recent_blockhash=str(unsigned.message.recent_blockhash),
        )


    # ------------------------------------------------------------------ #
    # Sell
    # ------------------------------------------------------------------ #
    async def sell(
        self,
        *,
        user_public_key: str,
        token_mint: str,
        percent: int,
        slippage_bps: int,
        referral_chain: list[str] | None = None,
    ) -> UnsignedSwap:
        """Build an **unsigned** sell of ``percent`` % of a token holding for SOL.

        Non-custodial: this method never signs. It quotes the route, compiles a
        v0 Jupiter transaction for the user's external wallet, appends the native
        SOL fee transfer and returns the Base64 payload for the user to sign.

        Fee handling differs from a buy: we cannot pre-deduct native SOL from the
        swap input (the input is the token). Instead we:
          1. quote the swap for the whole intended token amount,
          2. append a native SOL fee transfer funded by the SOL the swap yields,
        which is only safe if the user holds enough native SOL to cover the fee
        *and* the network costs at signing time. To keep the 1% economically
        exact we compute ``fee = 1% of the input token's current SOL value``.

        ``referral_chain`` (Phase 5) splits the fee across referrers in the same
        atomic transaction, mirroring the buy path.
        """
        if not (1 <= percent <= 100):
            raise TradeError("Sell percentage must be between 1 and 100.")
        if token_mint == WSOL_MINT:
            raise TradeError("Use the native SOL flow to sell wrapped SOL.")

        holding = await self._chain.get_token_balance(user_public_key, token_mint)
        if holding is None or holding.amount_raw <= 0:
            raise TradeError("You do not hold this token.")

        amount_raw = max(1, holding.amount_raw * percent // 100)

        # Quote the token -> SOL swap to learn the expected SOL proceeds, which
        # anchors the 1% fee in lamports.
        quote = await self._jupiter.get_quote(
            input_mint=token_mint,
            output_mint=WSOL_MINT,
            amount=amount_raw,
            slippage_bps=slippage_bps,
        )
        expected_sol_lamports = quote.out_amount  # SOL out of the swap (lamports)

        # 1% of the proceeds, floored, but at least enough to be non-zero when
        # the position is worth anything. Uses the live runtime fee.
        fee_lamports, _ = _config.runtime.apply_fee(max(1, expected_sol_lamports))

        # The wallet must already hold the fee + reserve in native SOL, because
        # the swap output is not yet spendable at signing time.
        native_balance = await self._chain.get_sol_balance(user_public_key)
        if native_balance < fee_lamports + settings.min_sol_reserve_lamports:
            # Degrade gracefully: if the user holds some SOL, cap the fee at what
            # is affordable above the reserve; otherwise skip the fee rather than
            # block a rescue sell of a dumping token.
            affordable = max(0, native_balance - settings.min_sol_reserve_lamports)
            fee_lamports = min(fee_lamports, affordable)
            if fee_lamports <= 0:
                log.warning(
                    "SELL user=%s mint=%s proceeding with ZERO fee (native balance too low).",
                    user_public_key, token_mint,
                )

        log.info(
            "SELL(quote) user=%s mint=%s pct=%d amount_raw=%d est_sol=%d fee=%d bps=%d",
            user_public_key, token_mint, percent, amount_raw, expected_sol_lamports, fee_lamports, slippage_bps,
        )

        tx = await self._jupiter.get_swap_transaction(
            quote=quote,
            user_public_key=user_public_key,
            priority_fee_micro_lamports=settings.priority_fee_micro_lamports,
        )

        # Append the fee only when we have a positive, affordable amount.
        payer = public_key_from_base58(user_public_key)
        fee_splits, owner_fee = compute_referral_splits(
            fee_lamports, referral_chain or [], _config.REFERRAL_TIER_SHARES
        )
        fee_instructions = build_fee_transfers(payer, self._owner, owner_fee, fee_splits)
        try:
            alt_accounts = await self._resolve_tx_alts(tx)
        except Exception:  # noqa: BLE001 - resolution failure is fail-closed below
            alt_accounts = None
        unsigned = append_fee_transfers_unsigned(
            tx, payer=payer, instructions=fee_instructions, alt_accounts=alt_accounts
        )
        payload = serialize_unsigned(unsigned)

        return UnsignedSwap(
            payload_b64=payload,
            side="sell",
            user_public_key=user_public_key,
            input_mint=token_mint,
            output_mint=WSOL_MINT,
            gross_lamports=expected_sol_lamports,
            fee_lamports=fee_lamports,
            trade_lamports=expected_sol_lamports,
            in_amount=quote.in_amount,
            out_amount=quote.out_amount,
            fee_splits=fee_splits,
            recent_blockhash=str(unsigned.message.recent_blockhash),
        )


    # ------------------------------------------------------------------ #
    # Direct (auto-signed) swaps: Pump.fun bonding curve / Raydium v4
    # ------------------------------------------------------------------ #
    async def buy_direct(
        self,
        *,
        keypair: Any,
        user_public_key: str,
        token_mint: str,
        sol_amount: float,
        slippage_bps: int,
        router: Any,
        referral_chain: list[str] | None = None,
    ) -> SignedSwapResult:
        """Buy ``token_mint`` with the burner wallet, via the best venue.

        The single automated-buy entry point, and a **total** function: the user
        never receives a "use the Jupiter path instead" error. It resolves the
        venue and dispatches:

        * **open Pump.fun bonding curve** -> the raw on-chain ``pump buy``
          builder (no aggregator round-trip, no indexing delay — the sniping
          path).
        * **everything else** (graduated to Raydium v4 / PumpSwap, a plain SPL
          token, an undecodable or foreign curve, a malformed mint) -> the
          Jupiter Swap API path (:meth:`buy_signed`), signed by the same burner
          wallet and broadcast through Jito with an RPC fallback.

        The 1% owner fee is appended from the SAME helper on both paths, so
        revenue routing cannot drift between venues.
        """
        gross_lamports = int(round(sol_amount * LAMPORTS_PER_SOL))
        if gross_lamports <= 0:
            raise TradeError("Buy amount must be greater than zero.")
        if token_mint == WSOL_MINT:
            raise TradeError("That is wrapped SOL — choose the target token's mint.")
        hard_ceiling = settings.max_single_buy_lamports * 10
        if gross_lamports > hard_ceiling:
            raise TradeError(
                f"Amount exceeds the hard safety ceiling of "
                f"{settings.max_single_buy_sol * 10:g} SOL."
            )

        from direct_router import DirectRouterError, RouteKind

        plan = await router.route_for(token_mint)
        if plan.kind is not RouteKind.PUMP_FUN_CURVE:
            # Automatic fallback — never a dead end. Any valid Solana mint that
            # is not on an open curve is bought through the aggregator.
            log.info(
                "buy_direct: %s resolved to %s; delegating to the Jupiter swap path.",
                token_mint, plan.kind.value,
            )
            return await self.buy_signed(
                keypair=keypair,
                user_public_key=user_public_key,
                token_mint=token_mint,
                sol_amount=sol_amount,
                slippage_bps=slippage_bps,
                referral_chain=referral_chain,
            )
        if plan.curve is None:
            raise DirectRouterError("Routed to Pump.fun without a decoded curve.")

        fee_lamports, trade_lamports = _config.runtime.apply_fee(gross_lamports)
        payer = public_key_from_base58(user_public_key)
        balance = await self._chain.get_sol_balance(user_public_key)
        # Reserve the network reserve so the payer can still pay its own fee.
        required = gross_lamports + settings.min_sol_reserve_lamports
        if balance < required:
            raise InsufficientFundsError(
                f"Insufficient SOL. Need ~{required / LAMPORTS_PER_SOL:.6f} SOL "
                f"(including the {settings.min_sol_reserve} SOL reserve); wallet "
                f"holds {balance / LAMPORTS_PER_SOL:.6f} SOL."
            )

        swap_ix, expected_out = router.build_pump_buy_instruction(
            user=payer,
            mint=Pubkey.from_string(token_mint),
            sol_lamports=trade_lamports,
            slippage_bps=slippage_bps,
            curve=plan.curve,
        )
        fee_instructions, _splits, owner_fee = build_owner_fee_instructions(
            payer, fee_lamports=fee_lamports, referral_chain=referral_chain
        )
        instructions = [*fee_instructions, swap_ix]

        signature = await execute_signed(
            keypair=keypair,
            instructions=instructions,
            signer_public_key=user_public_key,
            side="buy",
            input_mint=WSOL_MINT,
            output_mint=token_mint,
            fee_lamports=owner_fee,
            trade_lamports=trade_lamports,
            log_label="direct:buy:pumpfun",
            chain=self._chain,
        )
        log.info(
            "DIRECT BUY user=%s mint=%s gross=%d fee=%d trade=%d expected_raw=%d",
            user_public_key, token_mint, gross_lamports, fee_lamports,
            trade_lamports, expected_out,
        )
        return SignedSwapResult(
            success=True, signature=signature, side="buy",
            input_mint=WSOL_MINT, output_mint=token_mint,
            fee_lamports=owner_fee, trade_lamports=trade_lamports, transport="auto",
        )

    async def sell_direct(
        self,
        *,
        keypair: Any,
        user_public_key: str,
        token_mint: str,
        percent: int,
        slippage_bps: int,
        router: Any,
        referral_chain: list[str] | None = None,
    ) -> SignedSwapResult:
        """Sell ``percent`` % of a holding and broadcast it, via the best venue.

        A **total** function (automatic fallback, never a dead end):

        * **open Pump.fun bonding curve** -> the raw on-chain ``pump sell``
          builder: reads the live token balance and converts the requested
          percentage into raw base units by **truncating** (never rounding up —
          selling more than is held would revert the whole transaction), builds
          the slippage-protected sell, appends the 1% fee and broadcasts via Jito
          with an RPC fallback. This is the path automatic TP/SL uses, so a fee
          that cannot be afforded is reduced rather than blocking a rescue sell.
        * **everything else** (graduated / Raydium v4 / PumpSwap / plain SPL
          token) -> the Jupiter Swap API path (:meth:`sell_signed`).
        """
        if not (1 <= percent <= 100):
            raise TradeError("Sell percentage must be between 1 and 100.")

        from direct_router import DirectRouterError, RouteKind

        plan = await router.route_for(token_mint)
        if plan.kind is not RouteKind.PUMP_FUN_CURVE:
            log.info(
                "sell_direct: %s resolved to %s; delegating to the Jupiter swap path.",
                token_mint, plan.kind.value,
            )
            return await self.sell_signed(
                keypair=keypair,
                user_public_key=user_public_key,
                token_mint=token_mint,
                percent=percent,
                slippage_bps=slippage_bps,
                referral_chain=referral_chain,
            )
        if plan.curve is None:
            raise DirectRouterError("Routed to Pump.fun without a decoded curve.")

        holding = await self._chain.get_token_balance(user_public_key, token_mint)
        if holding is None or holding.amount_raw <= 0:
            raise TradeError("No balance of that token in this wallet.")
        tokens_raw = holding.amount_raw * percent // 100
        if tokens_raw <= 0:
            raise TradeError("Requested percentage rounds to zero tokens.")

        payer = public_key_from_base58(user_public_key)
        swap_ix, expected_sol = router.build_pump_sell_instruction(
            user=payer,
            mint=Pubkey.from_string(token_mint),
            tokens_raw=tokens_raw,
            slippage_bps=slippage_bps,
            curve=plan.curve,
        )

        # A sell's fee comes out of the SOL proceeds, so cap it at what is
        # affordable while still leaving the network reserve intact.
        fee_lamports, _ = _config.runtime.apply_fee(max(1, expected_sol))
        native_balance = await self._chain.get_sol_balance(user_public_key)
        affordable = max(
            0, native_balance + expected_sol - settings.min_sol_reserve_lamports
        )
        fee_lamports = min(fee_lamports, affordable)
        fee_instructions, _splits, owner_fee = build_owner_fee_instructions(
            payer, fee_lamports=fee_lamports, referral_chain=referral_chain
        )
        instructions = [swap_ix, *fee_instructions]

        signature = await execute_signed(
            keypair=keypair,
            instructions=instructions,
            signer_public_key=user_public_key,
            side="sell",
            input_mint=token_mint,
            output_mint=WSOL_MINT,
            fee_lamports=owner_fee,
            trade_lamports=expected_sol,
            log_label="direct:sell:pumpfun",
            chain=self._chain,
        )
        log.info(
            "DIRECT SELL user=%s mint=%s pct=%d tokens_raw=%d est_sol=%d fee=%d",
            user_public_key, token_mint, percent, tokens_raw, expected_sol, owner_fee,
        )
        return SignedSwapResult(
            success=True, signature=signature, side="sell",
            input_mint=token_mint, output_mint=WSOL_MINT,
            fee_lamports=owner_fee, trade_lamports=expected_sol, transport="auto",
        )

    # ------------------------------------------------------------------ #
    # Aggregator (Jupiter) auto-signed swaps — the universal fallback
    # ------------------------------------------------------------------ #
    async def buy_signed(
        self,
        *,
        keypair: Any,
        user_public_key: str,
        token_mint: str,
        sol_amount: float,
        slippage_bps: int,
        referral_chain: list[str] | None = None,
    ) -> SignedSwapResult:
        """Buy ``token_mint`` through the **Jupiter Swap API**, signed by the burner.

        This is the universal path: it works for any Solana mint with a route
        (a graduated Pump.fun coin on Raydium v4 or PumpSwap, a plain SPL token,
        a migrated pool). Mirrors :meth:`buy` — the same quote/build/fee-append
        logic — but signs with the burner keypair and broadcasts through
        :func:`execute_signed` (Jito bundle first, RPC fallback), instead of
        handing the user an unsigned payload.

        The 1% owner fee is appended **inside the same transaction** by the same
        :func:`build_owner_fee_instructions` helper the direct path uses. If the
        fee cannot be appended atomically the swap is refused (`append_fee_transfers`
        is fail-closed) rather than silently leaking revenue.
        """
        gross_lamports = int(round(sol_amount * LAMPORTS_PER_SOL))
        if gross_lamports <= 0:
            raise TradeError("Buy amount must be greater than zero.")
        if token_mint == WSOL_MINT:
            raise TradeError("That is wrapped SOL — choose the target token's mint.")
        hard_ceiling = settings.max_single_buy_lamports * 10
        if gross_lamports > hard_ceiling:
            raise TradeError(
                f"Amount exceeds the hard safety ceiling of "
                f"{settings.max_single_buy_sol * 10:g} SOL."
            )

        balance = await self._chain.get_sol_balance(user_public_key)
        required = gross_lamports + settings.min_sol_reserve_lamports
        if balance < required:
            raise InsufficientFundsError(
                f"Insufficient SOL. You need ~{required / LAMPORTS_PER_SOL:.6f} SOL "
                f"(including the {settings.min_sol_reserve} SOL safety reserve); "
                f"wallet holds {balance / LAMPORTS_PER_SOL:.6f} SOL."
            )

        fee_lamports, trade_lamports = _config.runtime.apply_fee(gross_lamports)
        fee_splits, owner_fee = compute_referral_splits(
            fee_lamports, referral_chain or [], _config.REFERRAL_TIER_SHARES
        )
        payer = public_key_from_base58(user_public_key)
        fee_instructions = build_fee_transfers(payer, self._owner, owner_fee, fee_splits)

        quote = await self._jupiter.get_quote(
            input_mint=WSOL_MINT,
            output_mint=token_mint,
            amount=trade_lamports,
            slippage_bps=slippage_bps,
        )
        tx = await self._jupiter.get_swap_transaction(
            quote=quote,
            user_public_key=user_public_key,
            priority_fee_micro_lamports=settings.priority_fee_micro_lamports,
        )
        try:
            alt_accounts = await self._resolve_tx_alts(tx)
        except Exception:  # noqa: BLE001 - resolution failure is fail-closed below
            alt_accounts = None
        # Reuse the non-custodial appender: identical header-aware message
        # surgery, then decompile back to high-level instructions so
        # ``execute_signed`` can recompile them with the Jito tip + compute
        # budget appended.
        unsigned = append_fee_transfers_unsigned(
            tx, payer=payer, instructions=fee_instructions, alt_accounts=alt_accounts
        )
        instructions = decompile_message(unsigned.message, alt_accounts=alt_accounts)

        signature = await execute_signed(
            keypair=keypair,
            instructions=instructions,
            signer_public_key=user_public_key,
            side="buy",
            input_mint=WSOL_MINT,
            output_mint=token_mint,
            fee_lamports=owner_fee,
            trade_lamports=trade_lamports,
            log_label="signed:buy:jupiter",
            chain=self._chain,
        )
        log.info(
            "SIGNED BUY (jupiter) user=%s mint=%s gross=%d fee=%d trade=%d out_raw=%d",
            user_public_key, token_mint, gross_lamports, fee_lamports,
            trade_lamports, quote.out_amount,
        )
        return SignedSwapResult(
            success=True, signature=signature, side="buy",
            input_mint=WSOL_MINT, output_mint=token_mint,
            fee_lamports=owner_fee, trade_lamports=trade_lamports,
            transport="auto", quote_out_raw=quote.out_amount,
        )

    async def sell_signed(
        self,
        *,
        keypair: Any,
        user_public_key: str,
        token_mint: str,
        percent: int,
        slippage_bps: int,
        referral_chain: list[str] | None = None,
    ) -> SignedSwapResult:
        """Sell ``percent`` % of a holding through **Jupiter**, signed by the burner.

        The universal sell: works for any SPL token Jupiter can route, so a
        graduated coin (Raydium v4 / PumpSwap) can always be exited — automatic
        TP/SL included. The 1% fee is capped at what the wallet can afford
        *above* the network reserve, so a fee can never block a rescue sell of a
        dumping token.
        """
        if not (1 <= percent <= 100):
            raise TradeError("Sell percentage must be between 1 and 100.")
        if token_mint == WSOL_MINT:
            raise TradeError("Use the native SOL flow to sell wrapped SOL.")

        holding = await self._chain.get_token_balance(user_public_key, token_mint)
        if holding is None or holding.amount_raw <= 0:
            raise TradeError("No balance of that token in this wallet.")
        amount_raw = max(1, holding.amount_raw * percent // 100)

        quote = await self._jupiter.get_quote(
            input_mint=token_mint,
            output_mint=WSOL_MINT,
            amount=amount_raw,
            slippage_bps=slippage_bps,
        )
        expected_sol = quote.out_amount

        fee_lamports, _ = _config.runtime.apply_fee(max(1, expected_sol))
        payer = public_key_from_base58(user_public_key)
        native_balance = await self._chain.get_sol_balance(user_public_key)
        affordable = max(0, native_balance - settings.min_sol_reserve_lamports)
        fee_lamports = min(fee_lamports, affordable)
        fee_instructions, _splits, owner_fee = build_owner_fee_instructions(
            payer, fee_lamports=fee_lamports, referral_chain=referral_chain
        )

        tx = await self._jupiter.get_swap_transaction(
            quote=quote,
            user_public_key=user_public_key,
            priority_fee_micro_lamports=settings.priority_fee_micro_lamports,
        )
        try:
            alt_accounts = await self._resolve_tx_alts(tx)
        except Exception:  # noqa: BLE001 - resolution failure is fail-closed below
            alt_accounts = None
        # Same header-aware surgery as the non-custodial path, then decompile so
        # ``execute_signed`` can recompile with the Jito tip + compute budget.
        unsigned = append_fee_transfers_unsigned(
            tx, payer=payer, instructions=fee_instructions, alt_accounts=alt_accounts
        )
        instructions = decompile_message(unsigned.message, alt_accounts=alt_accounts)

        signature = await execute_signed(
            keypair=keypair,
            instructions=instructions,
            signer_public_key=user_public_key,
            side="sell",
            input_mint=token_mint,
            output_mint=WSOL_MINT,
            fee_lamports=owner_fee,
            trade_lamports=expected_sol,
            log_label="signed:sell:jupiter",
            chain=self._chain,
        )
        log.info(
            "SIGNED SELL (jupiter) user=%s mint=%s pct=%d raw=%d est_sol=%d fee=%d",
            user_public_key, token_mint, percent, amount_raw, expected_sol, owner_fee,
        )
        return SignedSwapResult(
            success=True, signature=signature, side="sell",
            input_mint=token_mint, output_mint=WSOL_MINT,
            fee_lamports=owner_fee, trade_lamports=expected_sol,
            transport="auto", quote_out_raw=expected_sol,
        )




# --------------------------------------------------------------------------- #
# Factory
# --------------------------------------------------------------------------- #
def build_engine(chain: ChainClient) -> SwapEngine:
    """Construct the shared :class:`SwapEngine` from settings.

    The engine builds both **unsigned** transactions (notify mode: the user signs
    in their own wallet) and, via :func:`execute_signed`, **auto-signed** swaps
    (``TRADING_MODE=auto``: the burner wallet signs and Jito/RPC broadcasts).
    """
    jupiter = JupiterClient(settings.jupiter_api_base, settings.jupiter_api_key)
    return SwapEngine(jupiter, chain)


# --------------------------------------------------------------------------- #
# AUTOMATED EXECUTION (burner wallet -> Jito bundle, RPC fallback)
# --------------------------------------------------------------------------- #
#: Default compute-unit limit for a direct swap (Pump.fun/Raydium are simple).
_DEFAULT_COMPUTE_UNITS: Final[int] = 200_000


@dataclass(slots=True)
class SignedSwapResult:
    """Outcome of a server-signed, broadcast swap."""

    success: bool
    signature: str | None
    side: str
    input_mint: str
    output_mint: str
    fee_lamports: int
    trade_lamports: int
    transport: str            # "jito" | "rpc"
    bundle_id: str | None = None
    error: str | None = None
    #: Raw base units of the output mint the route quoted (``None`` when the
    #: venue could not quote it). Populated on the Jupiter fallback path so the
    #: UI can show an expected fill; the direct Pump.fun path reports it in logs.
    quote_out_raw: int | None = None

    @property
    def fee_sol(self) -> float:
        return self.fee_lamports / LAMPORTS_PER_SOL


def _shared_jito_dispatcher() -> Any:
    """Return the process-wide Jito dispatcher (lazily built, reused).

    One dispatcher means one HTTP session and one sticky-endpoint decision for the
    whole process; rebuilding it per trade would pay TLS setup on every swap.
    """
    global _JITO_DISPATCHER
    if _JITO_DISPATCHER is None:
        from jito_bundle import build_dispatcher

        _JITO_DISPATCHER = build_dispatcher()
    return _JITO_DISPATCHER


#: Module-level singleton for the shared Jito dispatcher (see above).
_JITO_DISPATCHER: Any = None


def set_jito_dispatcher(dispatcher: Any) -> None:
    """Inject the shared dispatcher (used by ``bot.post_init`` and tests)."""
    global _JITO_DISPATCHER
    _JITO_DISPATCHER = dispatcher


async def close_jito_dispatcher() -> None:
    """Close and clear the shared Jito dispatcher (called on shutdown)."""
    global _JITO_DISPATCHER
    if _JITO_DISPATCHER is not None:
        try:
            await _JITO_DISPATCHER.close()
        finally:
            _JITO_DISPATCHER = None


def build_signed_transaction(
    keypair: Any,
    instructions: list[Instruction],
    *,
    recent_blockhash: Any | None = None,
    compute_units: int = _DEFAULT_COMPUTE_UNITS,
    compute_unit_price_micro_lamports: int | None = None,
) -> VersionedTransaction:
    """Compile + sign a v0 transaction from raw instructions.

    Prepends ``set_compute_unit_limit`` (and, when supplied, the RPC priority fee
    via ``set_compute_unit_price``) so a direct swap has a deterministic budget
    and a competitive priority fee. Returns a fully signed
    :class:`VersionedTransaction`.

    Synchronous on purpose: it is pure CPU work (microseconds) and the caller
    already holds the decrypted keypair in memory.
    """
    from solders.compute_budget import set_compute_unit_limit, set_compute_unit_price
    from solders.hash import Hash

    if not instructions:
        raise TradeError("Refusing to build a transaction with no instructions.")

    payer = keypair.pubkey()
    prefix: list[Instruction] = [set_compute_unit_limit(max(1, int(compute_units)))]
    if compute_unit_price_micro_lamports and compute_unit_price_micro_lamports > 0:
        prefix.append(set_compute_unit_price(int(compute_unit_price_micro_lamports)))

    blockhash = recent_blockhash if recent_blockhash is not None else Hash.default()
    message = MessageV0.try_compile(
        payer=payer,
        instructions=[*prefix, *instructions],
        address_lookup_table_accounts=[],
        recent_blockhash=blockhash,
    )
    return VersionedTransaction(message, [keypair])


async def _fetch_recent_blockhash(chain: Any) -> Any:
    """Return a fresh blockhash for a signed transaction (fail loud)."""
    resp = await chain.client.get_latest_blockhash()
    value = getattr(resp, "value", None)
    blockhash = getattr(value, "blockhash", None)
    if blockhash is None:
        raise TradeError("RPC returned no recent blockhash; refusing to sign.")
    return blockhash


async def broadcast_signed(
    chain: Any,
    tx: VersionedTransaction,
    *,
    tip_instruction_added: bool = False,
) -> tuple[str, str, str | None]:
    """Broadcast a **signed** transaction: Jito bundle first, RPC fallback.

    Returns ``(signature, transport, bundle_id)`` where ``transport`` is
    ``"jito"`` or ``"rpc"``.

    Why a fallback is mandatory: a third-party block engine outage must never
    block a user's sell. On any Jito failure we fall through to a plain RPC
    ``sendTransaction`` (the transaction already carries its own priority fee).
    """
    last_error: str | None = None
    if tip_instruction_added:
        try:
            dispatcher = _shared_jito_dispatcher()
            result = await dispatcher.send_bundle([tx])
            if result.ok:
                # A single-transaction bundle's signature is that tx's signature.
                signature = str(tx.signatures[0])
                return signature, "jito", result.bundle_id
            last_error = result.error or "bundle rejected"
            log.warning("Jito bundle rejected (%s); falling back to RPC.", last_error)
        except Exception as exc:  # noqa: BLE001 - never block a sell on Jito
            last_error = f"{type(exc).__name__}: {exc}"
            log.warning("Jito bundle dispatch failed (%s); falling back to RPC.", last_error)

    # --- RPC fallback: sendTransaction carries its own priority fee ---------- #
    # NOTE: this solana-py build exposes the option model as ``TxOpts`` in
    # ``solana.rpc.models`` (``solana.rpc.types`` has no ``TxOpts``).
    from solana.rpc.models import TxOpts

    resp = await chain.client.send_raw_transaction(
        bytes(tx),
        opts=TxOpts(skip_preflight=False, preflight_commitment="confirmed"),
    )
    signature = str(getattr(resp, "value", resp))
    if not signature:
        raise TradeError(
            f"RPC broadcast returned no signature ({last_error or 'no error'})."
        )
    return signature, "rpc", None


async def execute_signed(
    *,
    keypair: Any,
    instructions: list[Instruction],
    signer_public_key: str,
    side: str,
    input_mint: str,
    output_mint: str,
    fee_lamports: int,
    trade_lamports: int,
    log_label: str = "signed-swap",
    compute_units: int = _DEFAULT_COMPUTE_UNITS,
    chain: Any | None = None,
    add_tip: bool = True,
) -> str:
    """Sign ``instructions`` with a burner keypair and broadcast them.

    The single automated-execution entry point. It:

    1. appends a Jito tip instruction (when enabled and > 0),
    2. fetches a fresh blockhash,
    3. compiles the instruction list (+ compute budget),
    4. **signs** with the burner keypair (never logged),
    5. broadcasts via Jito with an RPC fallback (:func:`broadcast_signed`).

    Returns the transaction signature. Raises :class:`TradeError` on any failure
    so the caller can surface a precise message; no partial state is left behind.
    """
    from jito_bundle import build_tip_instruction

    if chain is None:
        raise TradeError("execute_signed requires a live ChainClient.")

    all_instructions = list(instructions)
    tip_added = False
    if add_tip and settings.jito_enabled and settings.jito_tip_lamports > 0:
        tip = build_tip_instruction(keypair.pubkey(), lamports=settings.jito_tip_lamports)
        if tip is not None:
            all_instructions.append(tip)
            tip_added = True

    blockhash = await _fetch_recent_blockhash(chain)
    tx = build_signed_transaction(
        keypair,
        all_instructions,
        recent_blockhash=blockhash,
        compute_units=compute_units,
        compute_unit_price_micro_lamports=settings.priority_fee_micro_lamports,
    )
    signature, transport, bundle_id = await broadcast_signed(
        chain, tx, tip_instruction_added=tip_added
    )
    log.info(
        "%s user=%s side=%s fee_lamports=%d trade_lamports=%d transport=%s sig=%s",
        log_label, signer_public_key, side, fee_lamports, trade_lamports,
        transport, signature,
    )
    return signature


def build_owner_fee_instructions(
    payer: Pubkey,
    *,
    fee_lamports: int,
    referral_chain: list[str] | None = None,
) -> tuple[list[Instruction], list["FeeSplit"], int]:
    """Build the 1% owner-fee transfer(s) for an automated swap.

    The SINGLE implementation of fee routing, reused by both the Jupiter and the
    direct-router paths, so the direct builders cannot drift from the notify
    path. Returns ``(instructions, splits, owner_fee_lamports)``.
    """
    if fee_lamports <= 0:
        return [], [], 0
    splits, owner_fee = compute_referral_splits(
        fee_lamports, referral_chain or [], _config.REFERRAL_TIER_SHARES
    )
    owner = public_key_from_base58(settings.owner_fee_wallet)
    return build_fee_transfers(payer, owner, owner_fee, splits), splits, owner_fee

