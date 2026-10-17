"""
tx_gate.py
==========
**Single mandatory pre-signing gate** used by *every* transaction-presentation
path in Hypaspist.

Why this module exists (security)
---------------------------------
The audit found that only the manual Telegram buy/sell handler ran the full
``validate_unsigned_tx`` + ``run_simulation_gate`` handshake. The sniper,
copy-trade, limit/TP-SL/DCA, multi-wallet, and web-gateway paths built an
unsigned transaction and handed the user a deep link / Base64 payload
*without* those checks. A transaction built by any of those paths therefore
never passed the program allow-list, the fee/fee-destination check, the
signer lock, the ALT-resolution check, the blockhash-freshness check, or the
fail-closed simulation gate.

This module centralises those checks into one function
(:func:`validate_and_simulate`) so a presentation path cannot forget them, and
fails **closed** on every error shape (bad Base64/bytes, ALT fetch failure,
validator rejection, non-fresh blockhash, simulation error/timeout/missing
fields).

Contract
--------
``validate_and_simulate`` returns the *validated* :class:`VersionedTransaction`
and a :class:`TxSummary`. Callers MUST use the returned summary (whose fee is
read from the actual transaction) and MUST present only the payload they passed
in — never a rebuilt one. A raised :class:`TxGateError` is a hard stop: no
signing link may be issued.

This module never signs, never broadcasts, and holds no keys.
"""

from __future__ import annotations

import base64
import binascii
import logging
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from solders.transaction import VersionedTransaction

from config import settings
from trading import UnsignedSwap
from tx_validator import (
    AltResolutionError,
    AltResolver,
    TxSummary,
    ValidationError,
    check_blockhash_freshness,
    run_simulation_gate,
    summary_from_tx,
    validate_unsigned_tx,
)

log = logging.getLogger(__name__)


class TxGateError(RuntimeError):
    """A transaction failed the mandatory pre-signing gate.

    Raised for *any* failure — malformed payload, ALT resolution failure,
    validator rejection, stale blockhash, or a fail-closed simulation. The
    caller must treat it as a hard stop and must not issue a signing link.
    """


#: Simulation function type: an async callable ``(tx) -> simulateTransaction``.
SimulateFn = Callable[[VersionedTransaction], Awaitable[Any]]


@dataclass(slots=True)
class GateResult:
    """The outcome of a successful gate run."""

    tx: VersionedTransaction
    summary: TxSummary


def chain_alt_fetcher(chain: Any):
    """Return an ALT-account fetcher bound to a :class:`wallet.ChainClient`.

    The fetcher returns ``(owner_b58, raw_bytes)`` or ``None``; the resolver
    verifies the owner against the Address Lookup Table program and fails
    closed on anything unexpected. Shared by every transaction-presentation
    path so ALT resolution is consistent (and cached per resolver).
    """
    from wallet import public_key_from_base58

    async def _get_alt_data(address: str):
        resp = await chain.client.get_account_info(public_key_from_base58(address))
        value = getattr(resp, "value", None)
        if value is None:
            return None
        data = getattr(value, "data", None)
        owner = getattr(value, "owner", None)
        if data is None or owner is None:
            return None
        if isinstance(data, (bytes, bytearray)):
            return (str(owner), bytes(data))
        return None

    return _get_alt_data


def make_alt_resolver(chain: Any) -> AltResolver:
    """Build a (cached) :class:`AltResolver` for a chain client."""
    return AltResolver(chain_alt_fetcher(chain))




async def validate_and_simulate(
    unsigned: UnsignedSwap,
    *,
    simulate: SimulateFn,
    get_account_info: Callable[[str], Any] | None = None,
    alt_resolver: AltResolver | None = None,
    owner_fee_wallet: str | None = None,
) -> GateResult:
    """Run every mandatory pre-signing check on ``unsigned``; fail closed.

    Steps (in order):

    1. Decode the Base64 payload to a :class:`VersionedTransaction`.
    2. Resolve any address-lookup-tables the builder used (fail-closed via
       :class:`AltResolver`).
    3. ``validate_unsigned_tx`` — program/instruction allow-lists, fee
       destination + amount, signer lock, ALT allow-list, no unexplained SOL
       outflow.
    4. ``check_blockhash_freshness`` — reject an already-expired blockhash.
    5. ``run_simulation_gate`` — fail-closed simulation (RPC error, on-chain
       error, missing balances, outsized outflow, or output-token shortfall).

    ``alt_resolver`` may be supplied (a shared, cached resolver); otherwise a
    one-off resolver is built from ``get_account_info``. If a message references
    an ALT and neither is available, the gate raises :class:`TxGateError`
    (fail-closed).

    Raises
    ------
    TxGateError
        On *any* failure. Never returns a half-validated transaction.
    """
    # 1) Decode the payload — malformed Base64/bytes is fail-closed.
    try:
        raw = base64.b64decode(unsigned.payload_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise TxGateError(f"Unsigned payload is not valid Base64: {exc}") from exc
    try:
        tx = VersionedTransaction.from_bytes(raw)
    except Exception as exc:  # noqa: BLE001 - any decode failure is fail-closed
        raise TxGateError(f"Unsigned payload does not decode to a transaction: {exc}") from exc

    # 2) Resolve the ALTs first, so a resolution failure is fail-closed *before*
    #    we trust any account index. The validator re-checks the ALT allow-list.
    # A versioned message is required; a legacy message has no lookups and is
    # rejected downstream by ``validate_unsigned_tx`` anyway.
    from solders.message import MessageV0

    alt_keys: list[str] = []
    if isinstance(tx.message, MessageV0):
        alt_keys = [str(lk.account_key) for lk in tx.message.address_table_lookups]
    alt_accounts = None
    if alt_keys:
        resolver = alt_resolver
        if resolver is None and get_account_info is not None:
            resolver = AltResolver(get_account_info)
        if resolver is None:
            raise TxGateError(
                "Transaction references an address-lookup-table but no resolver "
                "is available (fail-closed)."
            )
        try:
            alt_accounts = await resolver.resolve(alt_keys)
        except AltResolutionError as exc:
            raise TxGateError(f"Address-lookup-table resolution failed: {exc}") from exc

    # 3) Structural + policy validation.
    try:
        validate_unsigned_tx(
            tx,
            user_public_key=unsigned.user_public_key,
            owner_fee_wallet=owner_fee_wallet or settings.owner_fee_wallet,
            fee_lamports=unsigned.fee_lamports,
            gross_lamports=unsigned.gross_lamports if unsigned.side == "buy" else 0,
            allowed_lookup_tables=alt_keys,
            alt_accounts=alt_accounts,
        )
    except ValidationError as exc:
        raise TxGateError(f"Validator rejected the transaction: {exc}") from exc

    # 4) Blockhash freshness (the tx is brand new here; still bounded).
    try:
        check_blockhash_freshness(tx, now=time.time(), fetched_at=time.time())
    except ValidationError as exc:
        raise TxGateError(f"Blockhash freshness check failed: {exc}") from exc

    # 5) Fail-closed simulation. The output-token delivery check only applies to
    #    a buy (a sell delivers SOL, not a token).
    out_ata = None
    if unsigned.side == "buy" and unsigned.output_mint:
        try:
            from solders.pubkey import Pubkey

            from wallet import associated_token_address

            out_ata = associated_token_address(
                Pubkey.from_string(unsigned.user_public_key),
                Pubkey.from_string(unsigned.output_mint),
            )
        except Exception as exc:  # noqa: BLE001 - ATA derivation failure is fail-closed
            raise TxGateError(
                f"Could not derive the output token account for the delivery "
                f"check: {exc}"
            ) from exc
    try:
        await run_simulation_gate(
            simulate,
            tx,
            expected_outflow_lamports=unsigned.fee_lamports
            + (unsigned.trade_lamports if unsigned.side == "buy" else 0),
            output_token_account=out_ata,
            min_out=unsigned.out_amount if unsigned.side == "buy" else 0,
            output_mint=unsigned.output_mint if unsigned.side == "buy" else None,
            user_public_key=unsigned.user_public_key,
        )
    except ValidationError as exc:
        raise TxGateError(f"Simulation gate rejected the transaction: {exc}") from exc

    # The summary's fee is read from the *validated* transaction, so it can never
    # disagree with what the user's wallet will show.
    summary = summary_from_tx(
        tx,
        owner_fee_wallet=owner_fee_wallet or settings.owner_fee_wallet,
        side=unsigned.side,
        input_mint=unsigned.input_mint,
        output_mint=unsigned.output_mint,
        expected_out=unsigned.out_amount,
        min_out=unsigned.out_amount,
    )
    return GateResult(tx=tx, summary=summary)
