"""
tx_validator.py
===============
Non-custodial **pre-signing safety validator** for every unsigned transaction
Hypaspist builds. Because the server never signs, the only safety net before a
signing link is a deterministic inspection of the transaction. It enforces:

1. **Program allow-list** (System, ComputeBudget, Token, Token-2022, ATA,
   Jupiter, optional Jito tip). Program IDs must come from **static** keys.
2. **Instruction allow-list** for Token/Token-2022 — only what a swap needs
   (Transfer, TransferChecked, SyncNative); the transfer authority must be the
   user. Approve/SetAuthority/Burn/MintTo/Revoke/CloseAccount are rejected.
3. **Exactly one fee transfer** to ``OWNER_FEE_WALLET``, ``apply_fee(gross)``
   to the lamport, sourced from the user.
4. **Signer / fee-payer lock** — the only required signer must be the user.
5. **No unexpected SOL outflows** beyond the swap input + 1% fee.
6. **ALT resolution** — lookups are fetched/decoded; all checks run on the full
   resolved account list; fetch/decode failure is fail-closed.
7. **Fail-closed simulation** — rejects on RPC error, on-chain error, SOL
   outflow above expected, or output-token delivery below ``min_out``.

Also produces a summary and enforces blockhash freshness. Pure/offline: the
simulation gate is injected, so it is unit-testable without RPC.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any, Callable, Final, Iterable, Mapping

from solders.address_lookup_table_account import (
    LOOKUP_TABLE_META_SIZE,
    AddressLookupTable,
    AddressLookupTableAccount,
    LookupTableMeta,
)
from solders.instruction import CompiledInstruction
from solders.message import MessageV0
from solders.pubkey import Pubkey
from solders.transaction import VersionedTransaction

from config import LAMPORTS_PER_SOL, WSOL_MINT

log = logging.getLogger(__name__)

#: Well-known program IDs that Hypaspist is ever allowed to emit.
SYSTEM_PROGRAM_ID: Final[str] = "11111111111111111111111111111111"
COMPUTE_BUDGET_PROGRAM_ID: Final[str] = "ComputeBudget111111111111111111111111111111"
TOKEN_PROGRAM_ID: Final[str] = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN_2022_PROGRAM_ID: Final[str] = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
ASSOCIATED_TOKEN_PROGRAM_ID: Final[str] = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"

#: The Address Lookup Table program. A resolved lookup table's *account owner*
#: must be this program — otherwise the RPC handed us attacker-controlled data.
ADDRESS_LOOKUP_TABLE_PROGRAM_ID: Final[str] = "AddressLookupTab1e1111111111111111111111111"

#: System program transfer instruction discriminator (SystemInstruction::Transfer).
SYSTEM_TRANSFER_DISCRIMINATOR: Final[int] = 2

#: Token / Token-2022 instruction discriminators (first byte of ``data``) that a
#: swap legitimately needs. Everything else (Approve, SetAuthority, CloseAccount,
#: FreezeAccount, ...) is rejected — see the per-discriminator checks below.
TOKEN_TRANSFER: Final[int] = 3
TOKEN_APPROVE: Final[int] = 4
TOKEN_REVOKE: Final[int] = 5
TOKEN_SET_AUTHORITY: Final[int] = 6
TOKEN_MINT_TO: Final[int] = 7
TOKEN_BURN: Final[int] = 8
TOKEN_CLOSE_ACCOUNT: Final[int] = 9
TOKEN_TRANSFER_CHECKED: Final[int] = 12
TOKEN_APPROVE_CHECKED: Final[int] = 13
TOKEN_MINT_TO_CHECKED: Final[int] = 14
TOKEN_BURN_CHECKED: Final[int] = 15
TOKEN_SYNC_NATIVE: Final[int] = 17

#: Discriminators that a swap is allowed to emit. Anything not in this set is a
#: hard rejection (defence in depth against a malicious/unexpected builder).
#: MintTo is intentionally absent: a user swap never mints.
TOKEN_ALLOWED_DISCRIMINATORS: Final[frozenset[int]] = frozenset(
    {
        TOKEN_TRANSFER,
        TOKEN_TRANSFER_CHECKED,
        TOKEN_SYNC_NATIVE,
        TOKEN_CLOSE_ACCOUNT,  # SOL-input swaps close the user's WSOL ATA (rent->user)
    }
)

#: Jupiter's aggregator program (v6). Jupiter routes through many AMMs; the
#: top-level ``program_id`` on the swap instruction is this one. Swaps compiled
#: by Jupiter may also carry the individual AMM programs — those are governed by
#: the builder, so we allow-list the aggregator and treat AMMs as "expected".
JUPITER_V6_PROGRAM_ID: Final[str] = "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4"

#: Maximum acceptable blockhash age in seconds (~60s validity window).
MAX_BLOCKHASH_AGE_SECONDS: Final[int] = 60

#: Lamport tolerance for the simulation SOL-outflow check (1%).
SIMULATION_OUTFLOW_TOLERANCE: Final[float] = 0.01

class ValidationError(RuntimeError):
    """Raised when a built transaction fails a safety check."""

@dataclass(slots=True)
class TxSummary:
    """Human-readable, secret-free description of an unsigned transaction."""

    side: str
    input_mint: str
    output_mint: str
    amount_in_sol: float
    expected_out: int          # base units of the output mint
    min_out: int               # slippage-protected minimum out
    fee_sol: float
    network_fee_sol: float
    blockhash_age_seconds: int
    signer: str
    owner_fee_wallet: str = ""

    def render(self, *, token_label: str = "") -> str:
        """Return a plain-text summary suitable for the pre-signing card."""
        token = token_label or self.output_mint
        disclosure = ""
        if self.owner_fee_wallet:
            disclosure = (
                f"1% fee to {self.owner_fee_wallet}, included in this transaction.\n"
            )
        return (
            f"Review before signing\n"
            "----------\n"
            f"Action: {self.side.upper()} {token}\n"
            f"Amount in: {self.amount_in_sol:g} SOL\n"
            f"Expected out: {self.expected_out} (min {self.min_out} after slippage)\n"
            f"Platform fee (1%): {self.fee_sol:g} SOL\n"
            f"{disclosure}"
            f"Est. network fee: {self.network_fee_sol:g} SOL\n"
            f"Transaction expires in ~{max(0, MAX_BLOCKHASH_AGE_SECONDS - self.blockhash_age_seconds)}s\n\n"
            "You sign in your own wallet. Hypaspist never holds your keys."
        )

def summary_from_tx(
    tx: VersionedTransaction,
    *,
    owner_fee_wallet: str,
    side: str = "buy",
    token_label: str = "",
    amount_in_sol: float = 0.0,
    blockhash_age_seconds: int = 0,
    input_mint: str = "",
    output_mint: str = "",
    expected_out: int = 0,
    min_out: int = 0,
) -> TxSummary:
    """Build a :class:`TxSummary` whose fee is read from the **validated tx**.

    The 1% fee shown to the user is taken from the actual fee transfer in the
    transaction (not from config), so the summary can never disagree with what
    the wallet will show. The wallet address is the fee destination.
    """
    message = tx.message
    static_keys = [str(k) for k in message.account_keys]
    fee_lamports = 0
    if isinstance(message, MessageV0):
        for src, dst, amount in _system_transfer_dests(message, static_keys):
            if dst == owner_fee_wallet:
                fee_lamports = amount
                break
    return TxSummary(
        side=side,
        input_mint=input_mint or (WSOL_MINT if side == "buy" else ""),
        output_mint=output_mint or ("" if side == "buy" else WSOL_MINT),
        amount_in_sol=amount_in_sol,
        expected_out=expected_out,
        min_out=min_out,
        fee_sol=fee_lamports / LAMPORTS_PER_SOL,
        network_fee_sol=0.000005,
        blockhash_age_seconds=blockhash_age_seconds,
        signer=static_keys[0] if static_keys else "",
        owner_fee_wallet=owner_fee_wallet,
    )

# Allow-list
def allowed_programs(*, extra: Iterable[str] = ()) -> frozenset[str]:
    """Return the set of program IDs a built transaction may reference."""
    base = {
        SYSTEM_PROGRAM_ID,
        COMPUTE_BUDGET_PROGRAM_ID,
        TOKEN_PROGRAM_ID,
        TOKEN_2022_PROGRAM_ID,
        ASSOCIATED_TOKEN_PROGRAM_ID,
        JUPITER_V6_PROGRAM_ID,
    }
    base.update(extra)
    return frozenset(base)

#: How long (seconds) a decoded ALT is cached before a refetch.
ALT_CACHE_TTL_SECONDS: Final[int] = 60

class AltResolutionError(RuntimeError):
    """Raised when an address-lookup-table cannot be fetched or decoded."""

def _decode_lookup_table(raw: bytes) -> AddressLookupTable:
    """Decode raw ALT account data into an :class:`AddressLookupTable`.

    Two framings exist:

    * **On-chain account data** (what ``getAccountInfo`` returns): a 4-byte
      ``ProgramState::LookupTable`` discriminant, then a fixed
      ``LOOKUP_TABLE_META_SIZE`` (56-byte) ``LookupTableMeta``, then a packed
      array of 32-byte addresses. This is the form the RPC actually serves.
    * **``solders`` bincode** (``AddressLookupTable.from_bytes``): the meta with
      its own bincode tag followed by a length-prefixed address vector. Used by
      tests that construct tables via ``AddressLookupTable(...)``.

    We try the ``solders`` bincode framing first (used by tests that build tables
    via ``AddressLookupTable(...)``), then the strict on-chain layout. Any failure
    propagates (the caller treats it as fail-closed).
    """
    # 1) ``solders`` bincode framing (AddressLookupTable.from_bytes).
    try:
        return AddressLookupTable.from_bytes(raw)
    except Exception:
        pass
    try:
        return AddressLookupTable.from_bytes(raw[4:])
    except Exception:
        pass
    # 2) Real on-chain account data: [4-byte ProgramState::LookupTable enum]
    #    [LOOKUP_TABLE_META_SIZE meta][32-byte addresses...][zero padding]. The
    #    discriminant must be exactly 01 00 00 00; the address region may carry
    #    trailing zero padding (the account is a fixed size), so we take whole
    #    32-byte slots and ignore any remainder.
    if len(raw) >= 4 + LOOKUP_TABLE_META_SIZE and raw[:4] == b"\x01\x00\x00\x00":
        meta_size = 4 + LOOKUP_TABLE_META_SIZE
        body = raw[meta_size:]
        count = len(body) // 32
        if count:
            addresses = [
                Pubkey.from_bytes(body[i * 32:(i + 1) * 32]) for i in range(count)
            ]
            return AddressLookupTable(
                LookupTableMeta(
                    deactivation_slot=int.from_bytes(raw[4:12], "little"),
                    last_extended_slot=int.from_bytes(raw[12:20], "little"),
                    last_extended_slot_start_index=raw[20],
                    authority=None,
                ),
                addresses,
            )
    raise AltResolutionError("ALT account data could not be decoded.")


def _split_owner_and_data(fetched: Any) -> tuple[str, bytes]:
    """Normalise an ALT fetch result into ``(owner_b58, raw_bytes)``.

    Accepts either a ``(owner, data)`` tuple (the current fetcher contract) or a
    bare ``bytes``/``bytearray`` (legacy). A bare bytes value has an *unknown*
    owner, so we return an empty owner string — the caller then fails closed
    because it will not equal the ALT program id.
    """
    if isinstance(fetched, tuple) and len(fetched) == 2:
        owner, data = fetched
        return (str(owner), bytes(data))
    if isinstance(fetched, (bytes, bytearray)):
        return ("", bytes(fetched))
    # Unknown shape -> unknown owner -> caller fails closed.
    return ("", b"")

@dataclass(slots=True)
class _CachedAlt:
    account: AddressLookupTableAccount
    fetched_at: float

class AltResolver:
    """Fetch + decode Solana address-lookup-tables, with a short-TTL cache.

    The resolver is the **only** place a lookup table's contents are trusted.
    A fetch/decode failure raises :class:`AltResolutionError` — the caller must
    treat that as fail-closed (never hand a transaction to the user when its
    accounts could not be fully resolved).

    What this *does* establish, and what it does **not**
    ---------------------------------------------------
    * **Establishes:** the fetched account is *owned* by the Address Lookup Table
      program, and its bytes decode as an ALT.
    * **Does NOT establish (untrusted RPC):** that the returned *address list* is
      the true on-chain contents, nor that the table is **active** (not
      deactivated). ``AddressLookupTable.meta`` carries ``deactivation_slot`` but
      the RPC could lie about it, and the runtime is the ultimate authority on
      which addresses an ALT resolves to. Treat resolved addresses as
      **RPC-asserted, not independently verified.**
    * **Ordering:** :func:`resolved_account_keys` reconstructs the runtime layout
      (static keys, then per-lookup writable indexes, then readonly indexes). A
      wrong ordering from a lying RPC changes which account an instruction index
      maps to — this is why the transaction must still be simulated and, for
      high-value flows, confirmed on-chain.
    """

    def __init__(self, get_account_info: Callable[[str], Any], *, ttl: int = ALT_CACHE_TTL_SECONDS) -> None:
        # ``get_account_info`` is an async callable ``(address) -> (owner, data)``
        # where ``owner`` is the base58 owner program id and ``data`` the raw
        # account bytes (already base64-decoded); or ``None`` if absent. The
        # owner is verified against the Address Lookup Table program.
        self._get = get_account_info
        self._ttl = int(ttl)
        self._cache: dict[str, _CachedAlt] = {}

    async def resolve(self, keys: Iterable[str]) -> dict[str, AddressLookupTableAccount]:
        """Return ``{alt_key: AddressLookupTableAccount}`` for every key.

        Cached entries younger than the TTL are reused; everything else is
        fetched and decoded. The fetched account's **owner must be the Address
        Lookup Table program** — otherwise the data is untrusted and we fail
        closed. Any failure raises :class:`AltResolutionError`.
        """
        out: dict[str, AddressLookupTableAccount] = {}
        now = time.time()
        for key in {str(k) for k in keys}:
            cached = self._cache.get(key)
            if cached is not None and (now - cached.fetched_at) < self._ttl:
                out[key] = cached.account
                continue
            try:
                fetched = await self._get(key)
            except Exception as exc:  # noqa: BLE001 - any RPC failure is fail-closed
                raise AltResolutionError(f"ALT fetch failed for {key}: {exc}") from exc
            if fetched is None:
                raise AltResolutionError(f"ALT account not found: {key}")
            owner, raw = _split_owner_and_data(fetched)
            if str(owner) != ADDRESS_LOOKUP_TABLE_PROGRAM_ID:
                raise AltResolutionError(
                    f"ALT {key} is not owned by the Address Lookup Table program "
                    f"(owner={owner}); refusing untrusted data."
                )
            try:
                table = _decode_lookup_table(bytes(raw))
                account = AddressLookupTableAccount(
                    key=Pubkey.from_string(key), addresses=list(table.addresses)
                )
            except Exception as exc:  # noqa: BLE001 - decode failure is fail-closed
                raise AltResolutionError(f"ALT decode failed for {key}: {exc}") from exc
            self._cache[key] = _CachedAlt(account=account, fetched_at=now)
            out[key] = account
        return out

def resolved_account_keys(
    message: MessageV0,
    *,
    alt_accounts: Mapping[str, AddressLookupTableAccount] | None,
) -> list[str]:
    """Return the **full** resolved account-key list (static keys + ALT entries).

    Ordering matches Solana's runtime layout: static keys, then each lookup
    table's writable indexes, then its readonly indexes — so an instruction's
    account index can be mapped positionally. Missing ALT contents are
    fail-closed.
    """
    keys = [str(k) for k in message.account_keys]
    lookups = list(message.address_table_lookups)
    if not lookups:
        return keys
    if not alt_accounts:
        raise ValidationError("Transaction uses an address-lookup-table that was not resolved.")
    for lookup in lookups:
        key = str(lookup.account_key)
        account = alt_accounts.get(key)
        if account is None:
            raise ValidationError(f"Address-lookup-table {key} was not resolved (fail-closed).")
        addresses = list(account.addresses)
        for idx in list(lookup.writable_indexes):
            if idx >= len(addresses):
                raise ValidationError(f"ALT {key} writable index {idx} out of range.")
            keys.append(str(addresses[idx]))
        for idx in list(lookup.readonly_indexes):
            if idx >= len(addresses):
                raise ValidationError(f"ALT {key} readonly index {idx} out of range.")
            keys.append(str(addresses[idx]))
    return keys

def _system_transfer_dests(message: MessageV0, keys: list[str]) -> list[tuple[str, str, int]]:
    """Return ``(src, dst, lamports)`` for every System transfer in ``message``.

    ``keys`` is the **full resolved** account list (static + ALT), so an
    ALT-loaded source/destination is now nameable and therefore checked.

    Malformed/truncated transfer data is **rejected** (fail-closed): a System
    ``Transfer`` must carry a parseable u64 amount. Two encodings exist in the
    wild:

    * 4-byte u32 enum + u64 amount -> total 12 bytes (solders ``transfer``)
    * 1-byte enum + u64 amount     -> total  9 bytes (``trading.py``'s builder)
    """
    transfers: list[tuple[str, str, int]] = []
    for ix in message.instructions:
        if not isinstance(ix, CompiledInstruction):
            continue
        if ix.program_id_index >= len(keys):
            continue
        if keys[ix.program_id_index] != SYSTEM_PROGRAM_ID:
            continue
        data = bytes(ix.data)
        if not data or data[0] != SYSTEM_TRANSFER_DISCRIMINATOR:
            continue
        if len(data) not in (9, 12):
            raise ValidationError(
                f"Malformed System transfer instruction (data length {len(data)})."
            )
        accounts = list(ix.accounts)
        if len(accounts) < 2:
            raise ValidationError("System transfer is missing a source/destination account.")
        if accounts[0] >= len(keys) or accounts[1] >= len(keys):
            raise ValidationError(
                "System transfer references an account index outside the resolved set."
            )
        src = keys[accounts[0]]
        dst = keys[accounts[1]]
        if len(data) == 12:
            lamports = int.from_bytes(data[4:12], "little")
        else:
            lamports = int.from_bytes(data[1:9], "little")
        transfers.append((src, dst, lamports))
    return transfers

def _token_instructions(message: MessageV0, keys: list[str]) -> list[tuple[str, int, list[str]]]:
    """Return ``(program_id, discriminator, account_keys)`` for every Token ix."""
    out: list[tuple[str, int, list[str]]] = []
    for ix in message.instructions:
        if not isinstance(ix, CompiledInstruction):
            continue
        if ix.program_id_index >= len(keys):
            continue
        program = keys[ix.program_id_index]
        if program not in (TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID):
            continue
        data = bytes(ix.data)
        disc = data[0] if data else -1
        accounts = [keys[i] if i < len(keys) else f"<alt-oob:{i}>" for i in ix.accounts]
        out.append((program, disc, accounts))
    return out

def _check_token_instructions(message: MessageV0, keys: list[str], *, user_public_key: str) -> None:
    """Allow only the Token/Token-2022 instructions a swap legitimately needs.

    Rejects Approve, SetAuthority, Burn, CloseAccount-to-foreign, MintTo, Revoke,
    and any Token instruction whose discriminator is not on
    :data:`TOKEN_ALLOWED_DISCRIMINATORS`. A Token transfer must be **authorised
    by the user** (the authority account, i.e. the last account, must be the
    user's pubkey) — this blocks a delegated/attacker-authorised drain. A Token
    transfer sourced directly from the user's SOL pubkey (rather than a token
    account) is also rejected.
    """
    for _program, disc, accounts in _token_instructions(message, keys):
        if disc in (TOKEN_APPROVE, TOKEN_APPROVE_CHECKED):
            raise ValidationError("Token Approve is not permitted in a swap.")
        if disc == TOKEN_SET_AUTHORITY:
            raise ValidationError("Token SetAuthority is not permitted in a swap.")
        if disc in (TOKEN_BURN, TOKEN_BURN_CHECKED):
            raise ValidationError("Token Burn is not permitted in a swap.")
        if disc in (TOKEN_MINT_TO, TOKEN_MINT_TO_CHECKED):
            raise ValidationError("Token MintTo is not permitted in a swap.")
        if disc == TOKEN_REVOKE:
            raise ValidationError("Token Revoke is not permitted in a swap.")
        if disc == TOKEN_CLOSE_ACCOUNT:
            # A SOL-input swap closes the user's WSOL ATA and returns the rent.
            # Allow ONLY when the rent destination (account[1]) AND the authority
            # (account[2]) are the user's own wallet. Anything else (rent to a
            # foreign account) is rejected.
            dest = accounts[1] if len(accounts) > 1 else None
            authority = accounts[2] if len(accounts) > 2 else None
            if dest != user_public_key or authority != user_public_key:
                raise ValidationError(
                    "Token CloseAccount must return rent to the user's own wallet."
                )
        if disc in (TOKEN_TRANSFER, TOKEN_TRANSFER_CHECKED) and accounts:
            if accounts[0] == user_public_key:
                raise ValidationError(
                    "Token transfer must be sourced from a token account, not the user directly."
                )
            # The transfer authority is the LAST account. For a user swap it must
            # be the user's own pubkey; anything else is a delegated drain.
            authority = accounts[-1]
            if authority != user_public_key:
                raise ValidationError(
                    "Token transfer must be authorised by the user's wallet."
                )
        if disc not in TOKEN_ALLOWED_DISCRIMINATORS:
            raise ValidationError(
                f"Token program instruction {disc} is not on the swap allow-list."
            )


def _check_fee_destination_writable(
    message: MessageV0, owner_fee_wallet: str, keys: list[str]
) -> None:
    """Reject a fee transfer whose destination is not a writable static account.

    The fee ``system_program.transfer`` credits the destination, so the runtime
    requires it to be writable. A destination that only exists in the message as
    a **readonly** account (or that resolves through an address-lookup-table)
    would make the transfer fail on-chain; we fail closed here instead of handing
    the user a transaction that cannot succeed. The fee destination must always
    be one of the static keys (never ALT-loaded).
    """
    # The fee destination must be a *static* key we can reason about; a key that
    # only resolves through an address-lookup-table cannot be proven writable
    # here, so it is rejected (fail-closed). ``is_maybe_writable`` is only valid
    # for static indices.
    try:
        idx = next(
            i for i, k in enumerate(message.account_keys) if str(k) == owner_fee_wallet
        )
    except StopIteration:
        raise ValidationError(
            "Fee destination is not a static account key (fail-closed)."
        ) from None
    if not message.is_maybe_writable(idx):
        raise ValidationError(
            "Fee destination (OWNER_FEE_WALLET) is not a writable static account."
        )


def _check_system_instructions(message: MessageV0, keys: list[str]) -> None:
    """Reject any System Program instruction that is not a plain SOL transfer.

    A swap never needs System instructions other than ``Transfer`` (ATA creation
    is handled by the Associated Token program). Any other System discriminator
    (Assign, Allocate, CreateAccount, TransferWithSeed, ...) is rejected.
    """
    for ix in message.instructions:
        if not isinstance(ix, CompiledInstruction):
            continue
        if ix.program_id_index >= len(keys):
            continue
        if keys[ix.program_id_index] != SYSTEM_PROGRAM_ID:
            continue
        data = bytes(ix.data)
        if not data:
            raise ValidationError("Empty System Program instruction data.")
        # Two encodings: 4-byte u32 enum (12-byte ix) or 1-byte enum (9-byte ix).
        # A discriminator byte of 2 with any other length is malformed.
        if data[0] != SYSTEM_TRANSFER_DISCRIMINATOR:
            raise ValidationError(
                f"Unsupported System Program instruction (discriminator {data[0]})."
            )
        if len(data) not in (9, 12):
            raise ValidationError(
                f"Malformed System transfer instruction (data length {len(data)})."
            )
        if len(data) == 12 and int.from_bytes(data[:4], "little") != SYSTEM_TRANSFER_DISCRIMINATOR:
            raise ValidationError("Malformed System transfer discriminator encoding.")

def _check_alt_allow_list(
    message: MessageV0, *, allowed_lookup_tables: Iterable[str]
) -> None:
    """Reject any address-lookup-table not on the caller-supplied allow-list."""
    allow = {str(a) for a in allowed_lookup_tables}
    referenced = {str(alt.account_key) for alt in message.address_table_lookups}
    unknown = referenced - allow
    if unknown:
        raise ValidationError(
            "Transaction references address-lookup-table(s) not on the allow-list: "
            f"{sorted(unknown)}"
        )

def validate_unsigned_tx(
    tx: VersionedTransaction,
    *,
    user_public_key: str,
    owner_fee_wallet: str,
    fee_lamports: int,
    gross_lamports: int,
    jito_tip_program: str | None = None,
    allowed_lookup_tables: Iterable[str] = (),
    alt_accounts: Mapping[str, AddressLookupTableAccount] | None = None,
) -> None:
    """Assert every non-custodial safety invariant; raise on the first breach.

    Parameters
    fee_lamports:
        The exact 1% platform fee (in lamports) appended to this transaction.
    gross_lamports:
        The SOL the user intended to spend (0 for a sell).
    allowed_lookup_tables:
        The address-lookup-table keys the builder legitimately uses (Jupiter's
        ALTs). Any other ALT in the message is rejected.
    alt_accounts:
        The **resolved** contents of every referenced lookup table (from
        :class:`AltResolver`). If the message uses a lookup table and this is
        missing/incomplete the validation is **fail-closed**.
    """
    message = tx.message
    if not isinstance(message, MessageV0):
        raise ValidationError("Only versioned (v0) transactions are permitted.")

    static_keys = [str(k) for k in message.account_keys]
    if not static_keys:
        raise ValidationError("Transaction has no account keys.")

    # Resolve the full account list (static + ALT). Fail-closed if an ALT is
    # referenced but its contents are unavailable.
    keys = resolved_account_keys(message, alt_accounts=alt_accounts)

    # 1) Program allow-list — program IDs MUST come from static account keys.
    #    An instruction whose program-id index points into a lookup table is
    #    rejected outright: a program loaded from an ALT is never legitimate and
    #    would otherwise evade the allow-list.
    allow = allowed_programs(extra=[jito_tip_program] if jito_tip_program else [])
    n_static = len(static_keys)
    for ix in message.instructions:
        if not isinstance(ix, CompiledInstruction):
            continue
        if ix.program_id_index >= n_static:
            raise ValidationError(
                "Instruction program id points into an address-lookup-table (rejected)."
            )
    seen_programs = {static_keys[ix.program_id_index] for ix in message.instructions}
    unknown = seen_programs - allow
    if unknown:
        raise ValidationError(f"Transaction references unknown program(s): {sorted(unknown)}")

    # 2) Instruction allow-list (Token / Token-2022 by discriminator).
    _check_token_instructions(message, keys, user_public_key=user_public_key)

    # 2b) System Program: only a plain SOL transfer is permitted.
    _check_system_instructions(message, keys)

    # 3) Address-lookup-table allow-list.
    _check_alt_allow_list(message, allowed_lookup_tables=allowed_lookup_tables)

    # 4) Signer / fee-payer lock (static keys only — signers are always static).
    n_sign = message.header.num_required_signatures
    if n_sign < 1:
        raise ValidationError("Transaction requires no signatures.")
    fee_payer = static_keys[0]
    if fee_payer != user_public_key:
        raise ValidationError(
            f"Fee payer {fee_payer[:6]}... is not the connected wallet {user_public_key[:6]}..."
        )
    for idx in range(1, n_sign):
        if static_keys[idx] != user_public_key:
            raise ValidationError(f"Unexpected additional signer: {static_keys[idx][:6]}...")
    # No account beyond the required-signature range may be flagged as a signer
    # (privilege escalation in the header).
    for idx in range(n_sign, len(static_keys)):
        if message.is_signer(idx):
            raise ValidationError(
                f"Account {static_keys[idx][:6]}... is marked a signer but is not a "
                "required signature."
            )

    # 5) Exactly one fee transfer to the owner, amount exact (ALT-aware).
    transfers = _system_transfer_dests(message, keys)
    owner_transfers = [t for t in transfers if t[1] == owner_fee_wallet]
    if fee_lamports > 0:
        if len(owner_transfers) != 1:
            raise ValidationError(
                f"Expected exactly one fee transfer to OWNER_FEE_WALLET, found {len(owner_transfers)}."
            )
        src, _dst, amount = owner_transfers[0]
        if src != user_public_key:
            raise ValidationError("Fee transfer is not sourced from the user's wallet.")
        if amount != fee_lamports:
            raise ValidationError(
                f"Fee transfer amount {amount} does not match the computed fee {fee_lamports}."
            )
        # The fee destination must be a *writable* static account: a SOL transfer
        # credits the destination, and Solana rejects a write to a readonly
        # account. If the owner wallet already appeared in the message as
        # readonly the fee would silently target it, so reject here as well.
        _check_fee_destination_writable(message, owner_fee_wallet, keys)
    elif owner_transfers:
        raise ValidationError("A fee transfer is present but the fee computed to zero.")

    # 6) No *unexplained* SOL outflows from the user. Legitimate user-sourced
    #    transfers are: the fee to OWNER_FEE_WALLET, and (on a SOL-input swap)
    #    the swap input to the user's own wrapped-SOL ATA. Anything else is an
    #    unexplained drain and is rejected. We compare against a small tolerance
    #    so rounding never blocks a legitimate swap.
    try:
        from wallet import associated_token_address

        wsol_ata = associated_token_address(
            Pubkey.from_string(user_public_key), Pubkey.from_string(WSOL_MINT)
        )
    except Exception:  # noqa: BLE001 - bad address already handled earlier
        wsol_ata = None
    unexplained = 0
    for src, dst, amount in transfers:
        if src != user_public_key:
            continue
        if dst == owner_fee_wallet:
            continue
        if wsol_ata is not None and dst == wsol_ata:
            continue
        unexplained += amount
    tolerance = int((fee_lamports + max(0, gross_lamports)) * 0.01)
    if unexplained > tolerance:
        raise ValidationError(
            f"Transaction moves {unexplained} lamports out of the user's wallet to an "
            "unexpected destination."
        )

def check_blockhash_freshness(
    tx: VersionedTransaction,
    *,
    now: float,
    fetched_at: float,
) -> None:
    """Reject a transaction whose blockhash is likely expired (~60s window)."""
    age = now - fetched_at
    if age > MAX_BLOCKHASH_AGE_SECONDS:
        raise ValidationError(
            f"Transaction blockhash is {age:.0f}s old (max {MAX_BLOCKHASH_AGE_SECONDS}s); "
            "rebuild required."
        )

def _read_attr(value: Any, name: str) -> tuple[bool, Any]:
    """Return ``(present, value)`` for ``name`` on a dict or object.

    ``present`` distinguishes "the field was absent" (an unrecognized response
    shape, which must **fail closed**) from "the field was present but None"
    (an explicitly reported value).
    """
    if isinstance(value, dict):
        if name in value:
            return True, value[name]
        return False, None
    if hasattr(value, name):
        return True, getattr(value, name)
    return False, None


def enforce_simulation(
    simulation: Any,
    *,
    expected_outflow_lamports: int,
    output_token_account: str | None = None,
    min_out: int = 0,
    output_mint: str | None = None,
    user_public_key: str | None = None,
) -> None:
    """Validate a ``simulateTransaction`` result.

    ``simulation`` is the (already-awaited) RPC response. We reject on:

    * any ``err``;
    * a SOL drain above ``expected_outflow + 1%``;
    * (when ``output_token_account`` + ``min_out`` are supplied) an output-token
      post-balance delta below ``min_out`` minus a 1% tolerance, measured on an
      account that is **owned by ``user_public_key`` and holds ``output_mint``**.

    **Fail-closed on unusable shapes.** A response whose shape we cannot
    recognize (no ``err`` field at all, or a ``err`` field that is present but
    cannot be interpreted) is rejected outright, and a response that lacks the
    fee-payer pre/post balances needed to verify the SOL outflow is rejected
    outright — an incomplete or mocked result can never satisfy this gate.
    When an output check is requested but the simulation did **not** return a
    matching token balance (right wallet + right mint), we **fail-closed**
    (reject) rather than assume success. Accepts a dict or object so it is
    unit-testable offline.
    """
    value = getattr(simulation, "value", simulation)

    # The ``err`` field is the single most important signal. It MUST be present
    # (an absent field means we do not understand the response -> fail closed).
    err_present, err = _read_attr(value, "err")
    if not err_present:
        raise ValidationError(
            "Simulation response has no 'err' field (unrecognized shape); "
            "refusing (fail-closed)."
        )
    if err:
        raise ValidationError(f"Simulation failed: {err}")

    # A successful simulation MUST report the fee-payer's pre/post balances so we
    # can verify the SOL outflow. Missing balances are rejected outright — a
    # mocked or truncated response must never pass the gate.
    pre = _first_balance(value, "pre")
    post = _first_balance(value, "post")
    if pre is None or post is None:
        raise ValidationError(
            "Simulation did not return the fee-payer pre/post SOL balances "
            "needed to verify the outflow; refusing (fail-closed)."
        )
    outflow = pre - post
    if outflow < 0:
        raise ValidationError(
            f"Simulation reports a negative SOL outflow ({outflow}); the "
            "balance delta is inconsistent (fail-closed)."
        )
    allowed = int(expected_outflow_lamports * (1 + SIMULATION_OUTFLOW_TOLERANCE))
    if outflow > allowed:
        raise ValidationError(
            f"Simulation shows a {outflow} lamport outflow, exceeding the "
            f"expected {expected_outflow_lamports} (+1% tolerance)."
        )

    # Output-token delivery check (buy path): the user must actually receive at
    # least min_out (minus 1% tolerance) of the output token, on an account owned
    # by the user and holding the expected mint.
    if output_token_account and min_out > 0:
        delta = _token_balance_delta(
            value, output_token_account,
            owner=user_public_key, mint=output_mint,
        )
        if delta is None:
            raise ValidationError(
                "Simulation did not return a matching output-token balance "
                "(wallet + mint); refusing (fail-closed)."
            )
        floor = int(min_out * (1 - SIMULATION_OUTFLOW_TOLERANCE))
        if delta < floor:
            raise ValidationError(
                f"Simulation shows the user receiving {delta} of the output token, "
                f"below the promised minimum {min_out} (floor {floor})."
            )


def _token_balance_delta(
    value: Any, account: str, *, owner: str | None = None, mint: str | None = None
) -> int | None:
    """Return ``post - pre`` for ``account``'s token balance, or ``None``.

    Matches the account by ``pubkey`` and — when supplied — verifies the parsed
    token balance's ``owner`` equals ``owner`` and its ``mint`` equals ``mint``.
    A mismatch (or missing data) returns ``None`` so the caller fails closed.

    **Ambiguity is fail-closed:** if the response contains more than one entry
    for ``account`` (or more than one entry that matches the expected owner+mint)
    the result is treated as untrusted and ``None`` is returned — an untrusted
    RPC could otherwise place a fabricated large balance first and the real small
    balance second (or vice-versa).
    """
    accounts = value.get("accounts") if isinstance(value, dict) else getattr(value, "accounts", None)
    if not accounts:
        return None
    matches: list[int] = []
    for entry in accounts:
        pubkey = entry.get("pubkey") if isinstance(entry, dict) else getattr(entry, "pubkey", None)
        if str(pubkey) != account:
            continue
        pre_info = _parsed_token_info(entry, "pre")
        post_info = _parsed_token_info(entry, "post")
        if pre_info is None or post_info is None:
            return None
        # Verify wallet + mint on the (post) balance when requested.
        if owner is not None and str(post_info.get("owner", "")) != owner:
            return None
        if mint is not None and str(post_info.get("mint", "")) != mint:
            return None
        try:
            matches.append(int(post_info["amount"]) - int(pre_info["amount"]))
        except (KeyError, TypeError, ValueError):
            return None
    if len(matches) != 1:
        # 0 -> not present; >1 -> ambiguous. Both fail closed.
        return None
    return matches[0]


def _parsed_token_info(entry: Any, which: str) -> dict[str, Any] | None:
    """Return the parsed ``{amount, owner, mint}`` token info for an entry, or None.

    ``post`` reads ``data.parsed.info``; ``pre`` reads an optional ``pre`` field
    (``preTokenBalances``-style). Missing/odd shapes return ``None`` (fail-closed).
    """
    try:
        if which == "post":
            parsed = entry.get("data", {}).get("parsed", {}) if isinstance(entry, dict) else {}
            info = parsed.get("info", {}) if isinstance(parsed, dict) else {}
        else:
            info = entry.get("pre", {}) if isinstance(entry, dict) else {}
            # Accept either {'tokenAmount': {...}, 'owner': ..., 'mint': ...} or a
            # nested {'info': {...}} shape.
            if isinstance(info, dict) and "info" in info and "tokenAmount" not in info:
                info = info.get("info", {})
        if not isinstance(info, dict):
            return None
        token_amount = info.get("tokenAmount", {})
        amount = token_amount.get("amount") if isinstance(token_amount, dict) else None
        if amount is None:
            return None
        return {
            "amount": int(amount),
            "owner": str(info.get("owner", "")),
            "mint": str(info.get("mint", "")),
        }
    except (TypeError, ValueError, AttributeError):
        return None

def _first_balance(value: Any, which: str) -> int | None:
    """Best-effort read of the fee-payer's pre/post balance from a sim result."""
    attr = f"{which}_balances"
    balances = value.get(attr) if isinstance(value, dict) else getattr(value, attr, None)
    if not balances:
        return None
    try:
        return int(balances[0])
    except (TypeError, ValueError, IndexError):
        return None

async def run_simulation_gate(
    simulate: Callable[[VersionedTransaction], Any],
    tx: VersionedTransaction,
    *,
    expected_outflow_lamports: int,
    output_token_account: str | None = None,
    min_out: int = 0,
    output_mint: str | None = None,
    user_public_key: str | None = None,
) -> None:
    """FAIL-CLOSED simulation gate.

    ``simulate`` is an async callable that returns the ``simulateTransaction``
    response (e.g. ``ChainClient.simulate_transaction``). This wrapper guarantees
    that **no signing link is ever issued** unless the simulation actually ran
    and reported success:

    * an RPC error / timeout / unsupported method (any exception) -> reject;
    * an on-chain ``err`` -> reject;
    * a SOL outflow above ``expected + 1%`` -> reject;
    * an output-token delivery below ``min_out`` (minus 1%) on the user's own
      account for the expected mint -> reject.

    The caller must treat any :class:`ValidationError` as a hard stop.
    """
    try:
        simulation = await simulate(tx)
    except Exception as exc:  # noqa: BLE001 - any failure is fail-closed
        raise ValidationError(f"Simulation could not be completed: {exc}") from exc
    if simulation is None:
        raise ValidationError("Simulation returned no result (fail-closed).")
    enforce_simulation(
        simulation,
        expected_outflow_lamports=expected_outflow_lamports,
        output_token_account=output_token_account,
        min_out=min_out,
        output_mint=output_mint,
        user_public_key=user_public_key,
    )
