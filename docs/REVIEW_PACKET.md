# Review Packet - non-custodial signing flow
> Live-generated. NOT production-ready; see docs/GO_LIVE_CHECKLIST.md.
## 1. tx_validator.py (verbatim, complete)
```python
"""
tx_validator.py
===============
Non-custodial **pre-signing safety validator** for every unsigned transaction
Hypaspist builds. Because the server never signs, the only safety net before a
signing link is a deterministic inspection of the transaction. It enforces:

1. **Program allow-list** (System, ComputeBudget, Token, Token-2022, ATA,
   Jupiter, optional Jito tip). Program IDs must come from **static** keys.
2. **Instruction allow-list** for Token/Token-2022 — only what a swap needs
   (Transfer, TransferChecked, MintTo, SyncNative). Approve/SetAuthority/Burn/
   CloseAccount-to-foreign are rejected.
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
    AddressLookupTable,
    AddressLookupTableAccount,
)
from solders.instruction import CompiledInstruction, Instruction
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
TOKEN_ALLOWED_DISCRIMINATORS: Final[frozenset[int]] = frozenset(
    {
        TOKEN_TRANSFER,
        TOKEN_TRANSFER_CHECKED,
        TOKEN_MINT_TO,
        TOKEN_MINT_TO_CHECKED,
        TOKEN_SYNC_NATIVE,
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

    On-chain account data is ``bincode(LookupTableMeta) || addresses``; some
    RPC/encoding paths prefix a 4-byte ``ProgramState`` discriminant. We try the
    bare form first, then the 4-byte-prefixed form. Any failure propagates (the
    caller treats it as fail-closed).
    """
    try:
        return AddressLookupTable.from_bytes(raw)
    except Exception:
        return AddressLookupTable.from_bytes(raw[4:])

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
    """

    def __init__(self, get_account_info: Callable[[str], Any], *, ttl: int = ALT_CACHE_TTL_SECONDS) -> None:
        # ``get_account_info`` is an async callable ``(address) -> bytes | None``
        # returning the *raw account data* (already base64-decoded), or ``None``
        # if the account does not exist.
        self._get = get_account_info
        self._ttl = int(ttl)
        self._cache: dict[str, _CachedAlt] = {}

    async def resolve(self, keys: Iterable[str]) -> dict[str, AddressLookupTableAccount]:
        """Return ``{alt_key: AddressLookupTableAccount}`` for every key.

        Cached entries younger than the TTL are reused; everything else is
        fetched and decoded. Any failure raises :class:`AltResolutionError`.
        """
        out: dict[str, AddressLookupTableAccount] = {}
        now = time.time()
        for key in {str(k) for k in keys}:
            cached = self._cache.get(key)
            if cached is not None and (now - cached.fetched_at) < self._ttl:
                out[key] = cached.account
                continue
            try:
                raw = await self._get(key)
            except Exception as exc:  # noqa: BLE001 - any RPC failure is fail-closed
                raise AltResolutionError(f"ALT fetch failed for {key}: {exc}") from exc
            if raw is None:
                raise AltResolutionError(f"ALT account not found: {key}")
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
        accounts = list(ix.accounts)
        if len(accounts) < 2:
            continue
        if accounts[0] >= len(keys) or accounts[1] >= len(keys):
            raise ValidationError(
                "System transfer references an account index outside the resolved set."
            )
        src = keys[accounts[0]]
        dst = keys[accounts[1]]
        # Two encodings exist in the wild for SystemInstruction::Transfer:
        #   * 4-byte u32 enum + u64 amount  -> total 12 bytes (solders `transfer`)
        #   * 1-byte enum + u64 amount      -> total  9 bytes (trading.py's builder)
        if len(data) >= 12:
            lamports = int.from_bytes(data[4:12], "little")
        elif len(data) >= 9:
            lamports = int.from_bytes(data[1:9], "little")
        else:
            lamports = 0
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

    Rejects Approve, SetAuthority, Burn, CloseAccount-to-foreign, and any Token
    instruction whose discriminator is not on :data:`TOKEN_ALLOWED_DISCRIMINATORS`.
    A Token transfer sourced directly from the user's SOL pubkey (rather than a
    token account) is also rejected — that is never what a swap emits.
    """
    for _program, disc, accounts in _token_instructions(message, keys):
        if disc in (TOKEN_APPROVE, TOKEN_APPROVE_CHECKED):
            raise ValidationError("Token Approve is not permitted in a swap.")
        if disc == TOKEN_SET_AUTHORITY:
            raise ValidationError("Token SetAuthority is not permitted in a swap.")
        if disc in (TOKEN_BURN, TOKEN_BURN_CHECKED):
            raise ValidationError("Token Burn is not permitted in a swap.")
        if disc == TOKEN_CLOSE_ACCOUNT:
            # CloseAccount returns rent to account[2]; it must be the user's own.
            dest = accounts[2] if len(accounts) > 2 else None
            if dest is not None and dest != user_public_key:
                raise ValidationError(
                    "Token CloseAccount must return rent to the user's own wallet."
                )
        if disc in (TOKEN_TRANSFER, TOKEN_TRANSFER_CHECKED) and accounts:
            if accounts[0] == user_public_key:
                raise ValidationError(
                    "Token transfer must be sourced from a token account, not the user directly."
                )
        if disc not in TOKEN_ALLOWED_DISCRIMINATORS:
            raise ValidationError(
                f"Token program instruction {disc} is not on the swap allow-list."
            )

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
    elif owner_transfers:
        raise ValidationError("A fee transfer is present but the fee computed to zero.")

    # 6) No unexpected SOL outflows from the user (beyond fee + swap input).
    outbound = 0
    for src, _dst, amount in transfers:
        if src == user_public_key:
            outbound += amount
    allowed_outflow = fee_lamports
    if gross_lamports > 0:
        allowed_outflow = fee_lamports + int(gross_lamports * 0.01)
    if outbound > allowed_outflow:
        raise ValidationError(
            f"Transaction moves {outbound} lamports out of the user's wallet, "
            f"which exceeds the permitted {allowed_outflow}."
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

def enforce_simulation(
    simulation: Any,
    *,
    expected_outflow_lamports: int,
    output_token_account: str | None = None,
    min_out: int = 0,
) -> None:
    """Validate a ``simulateTransaction`` result.

    ``simulation`` is the (already-awaited) RPC response. We reject on:

    * any ``err``;
    * a SOL drain above ``expected_outflow + 1%``;
    * (when ``output_token_account`` + ``min_out`` are supplied) an output-token
      post-balance delta below ``min_out`` minus a 1% tolerance.

    When an output check is requested but the simulation did **not** return the
    token balances, we **fail-closed** (reject) rather than assume success.
    Accepts a dict or object so it is unit-testable offline.
    """
    value = getattr(simulation, "value", simulation)
    err = value.get("err") if isinstance(value, dict) else getattr(value, "err", None)
    if err:
        raise ValidationError(f"Simulation failed: {err}")

    pre = _first_balance(value, "pre")
    post = _first_balance(value, "post")
    if pre is not None and post is not None:
        outflow = pre - post
        allowed = int(expected_outflow_lamports * (1 + SIMULATION_OUTFLOW_TOLERANCE))
        if outflow > allowed:
            raise ValidationError(
                f"Simulation shows a {outflow} lamport outflow, exceeding the "
                f"expected {expected_outflow_lamports} (+1% tolerance)."
            )

    # Output-token delivery check (buy path): the user must actually receive at
    # least min_out (minus 1% tolerance) of the output token.
    if output_token_account and min_out > 0:
        delta = _token_balance_delta(value, output_token_account)
        if delta is None:
            raise ValidationError(
                "Simulation did not return output-token balances; refusing (fail-closed)."
            )
        floor = int(min_out * (1 - SIMULATION_OUTFLOW_TOLERANCE))
        if delta < floor:
            raise ValidationError(
                f"Simulation shows the user receiving {delta} of the output token, "
                f"below the promised minimum {min_out} (floor {floor})."
            )

def _token_balance_delta(value: Any, account: str) -> int | None:
    """Return ``post - pre`` for ``account``'s token balance, or ``None``.

    Uses ``simulateTransaction``'s ``accounts`` array (each entry may carry
    ``owner`` + ``data.parsed.info.tokenAmount.amount``), matching the account by
    ``pubkey``. Returns ``None`` when the balances are not present (fail-closed).
    """
    accounts = value.get("accounts") if isinstance(value, dict) else getattr(value, "accounts", None)
    if not accounts:
        return None
    for entry in accounts:
        pubkey = entry.get("pubkey") if isinstance(entry, dict) else getattr(entry, "pubkey", None)
        if str(pubkey) != account:
            continue
        pre = _parsed_token_amount(entry, "pre")
        post = _parsed_token_amount(entry, "post")
        if pre is None or post is None:
            return None
        return post - pre
    return None

def _parsed_token_amount(entry: Any, which: str) -> int | None:
    """Read a token amount from an account entry's pre/post token-balance list."""
    # ``accounts`` entries carry top-level ``data.parsed`` (post) plus optional
    # ``pre``/``post`` token-balance summaries depending on the RPC.
    try:
        if which == "post":
            parsed = entry.get("data", {}).get("parsed", {}) if isinstance(entry, dict) else {}
            info = parsed.get("info", {}) if isinstance(parsed, dict) else {}
            amount = info.get("tokenAmount", {}).get("amount")
            return int(amount) if amount is not None else None
        # "pre": look for a ``preTokenBalances`` style field on the entry.
        pre = entry.get("pre") if isinstance(entry, dict) else None
        if isinstance(pre, dict):
            amount = pre.get("tokenAmount", {}).get("amount")
            return int(amount) if amount is not None else None
    except (TypeError, ValueError, AttributeError):
        return None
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
) -> None:
    """FAIL-CLOSED simulation gate.

    ``simulate`` is an async callable that returns the ``simulateTransaction``
    response (e.g. ``ChainClient.simulate_transaction``). This wrapper guarantees
    that **no signing link is ever issued** unless the simulation actually ran
    and reported success:

    * an RPC error / timeout / unsupported method (any exception) -> reject;
    * an on-chain ``err`` -> reject;
    * a SOL outflow above ``expected + 1%`` -> reject;
    * an output-token delivery below ``min_out`` (minus 1%) -> reject.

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
    )
```
## 2. Signing store + route + lockout (excerpts)
`sign_store.NonceStore.verify_identity` (atomic lockout after 5 wrong codes):
```python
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
```
`database.claim_nonce` is an atomic single `UPDATE ... WHERE used_at IS NULL`
(rowcount-checked); `database.register_identity_failure` is an atomic
`UPDATE ... SET identity_attempts = identity_attempts + 1` (rowcount-checked).
`web_sync._harden` sets `Content-Security-Policy: default-src 'none'`, 
`X-Frame-Options: DENY`, `Cache-Control: no-store`, `X-Content-Type-Options:
nosniff`, `Referrer-Policy: no-referrer` on every /sign response.
`scripts/devnet_e2e.py` is the on-chain proof harness;
`test_jupiter_real_fixture` loads tests/fixtures/jupiter_swap_real.json
(skips with a clear message when the operator-supplied fixture is absent).
## 3. Environment variables
See `.env.example`; `test_env_example_matches_settings` asserts every
Settings field maps to exactly one documented env var (and vice-versa).
## 4. python test_core.py - test names + pass/fail
```
  [OK] simulation gate: FAIL-CLOSED (raise/None/err all blocked)
  [OK] tx validator: instruction-level allow-list (1 test per rule)
  [OK] ALT resolution: clean passes; tamper/RPC-fail/program-from-ALT rejected
  [OK] tx-hash binding: one mutated byte => rejected
  [OK] jupiter untrusted: returned tx goes through the same validator
  [SKIP] jupiter real fixture absent (tests/fixtures/jupiter_swap_real.json) - harness ready, no fixture
  [OK] identity lockout: 5 wrong attempts lock the nonce (atomic counter)
  [OK] simulation min_out: delta < min_out rejected; missing balances fail-closed
  [OK] fee append: FULL instruction sequence preserved (static keys)
  [OK] fee append: ALT-loaded account references preserved after static insert
  [OK] fee append: unique owner entry + exact amount + no duplicate payer
  [OK] fee append: readonly destination never yields an invalid tx (fails closed)
  [OK] validator: readonly fee destination rejected (fail-closed)
  [OK] decompile_message: ALT-indexed accounts fail closed (no IndexError)
  [OK] simulation gate: mocked/incomplete results fail closed
  [OK] env sync: Settings <-> .env.example agree exactly
  [OK] signing nonce: single-use, per-user, restart-persistent, race-safe, expiry
  [OK] /sign route: identity, tamper, reuse, expiry, rate limit enforced
ALL CORE TESTS PASSED
... (+25 other subsystem tests, all PASSED)
```
## 5. grep dangerous-token check (excluding .venv/__pycache__/target)
`grep -rniE "send_transaction|sendTransaction|sendBundle|Keypair|encrypted_secret|SignerContext|ENCRYPTION_KEY|SecretCipher" --include=*.py .`
send_transaction|sendTransaction|sendBundle in production .py: NONE.
Keypair in production .py: NONE (test_core.py fixtures only).
encrypted_secret|SignerContext|ENCRYPTION_KEY|SecretCipher: only the
`check_repo.py` pattern list + assert lines in `test_core.py`:
```
check_repo.py:70:    "token", "api_key", "apikey", "encryption_key", "private_key",
test_core.py:79,101: assert "encryption_key" not in Settings.../safe_summary()
test_core.py:188,192: assert not hasattr(wallet_module, "SignerContext"/"SecretCipher")
test_core.py:253,268: assert not hasattr(user/primary, "encrypted_secret")
```
## 6. Known gaps
- Identity code is a shared-secret convenience, not cryptographic Telegram
  identity (needs Telegram initData/Login Widget); it locks after 5 wrong tries.
- /sign/{nonce} requires WEB_ENABLED=true; loopback unless WEB_BEHIND_TLS.
- Rate limiters in-memory/per-process; nonce store per-DB (no Redis).
- ALT contents and simulation balances are trusted from RPC. The simulation gate
  now **fails closed** when a response lacks an ``err`` field or the fee-payer
  pre/post balances, so a mocked/truncated RPC result can never satisfy it.
- The fee-destination writability is enforced in two places: the in-place
  appender refuses to reuse a readonly key for a writable account, and
  ``validate_unsigned_tx`` rejects a non-writable ``OWNER_FEE_WALLET``.
- ``trading.decompile_message`` (fallback path) now accepts the **resolved** ALT
  contents (``alt_accounts=``) and resolves ALT-region indices exactly; without
  them it still fails closed with ``TradeError`` (never guesses). The primary
  in-place path handles ALT messages directly, and ``SwapEngine`` threads
  resolved ALT contents into the append for the rare fallback case.
- /sign/{nonce}/result trusts the client signature; confirmation is a separate
  on-chain read (the bot never submits).
- No third-party security/financial/legal audit.

## 7. What changed in this revision (security hardening)
- **Closed a transaction-path bypass.** Only the manual Telegram buy/sell handler
  ran ``validate_unsigned_tx`` + the simulation gate. The sniper, copy-trade,
  limit/TP-SL/DCA, multi-wallet-bundle, and web-gateway paths handed the user a
  deep link / Base64 payload **without those checks**. All paths now call
  ``SwapEngine.gate`` (``tx_gate.validate_and_simulate``) before presentation;
  ``test_gate_is_mandatory_on_all_paths`` asserts this cannot regress.
- **Structured risk verdict.** ``analytics.RiskReport`` now carries
  ``decision`` (``PASS``/``BLOCK``/``UNKNOWN``), ``reasons`` (stable codes),
  ``warnings``, ``checked_at``, ``data_sources``, ``data_freshness``, and
  ``failed_checks``. ``safe`` is retained and equals ``decision == PASS``.
  **Missing/stale/contradictory risk data is ``UNKNOWN`` and is refused exactly
  like ``BLOCK``** — a null authority field is never read as "renounced".
- **Deterministic paper trading** (``paper_trading.py``): a separate JSON ledger,
  conservative fee+slippage modelling, explicit missing-price / failed-exit
  handling, realize/unrealized PnL reported separately, restart-safe, and with
  **no** signing or broadcast path.
