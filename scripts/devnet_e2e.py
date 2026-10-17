"""
scripts/devnet_e2e.py
=====================
Devnet end-to-end harness for the NON-CUSTODIAL signing flow, split into **two
distinct, accurately-named checks**:

* ``synthetic`` — a **validator-policy** check. It builds a narrowly-scoped mock
  transaction whose only user-sourced SOL transfers go to the two destinations
  the validator explicitly permits (the user's own wrapped-SOL ATA for the swap
  input, and ``OWNER_FEE_WALLET`` for the 1% fee). It then runs the *real*
  validator. This tests the validator's intended policy; it is **not** a real
  swap and never sends SOL to an arbitrary address.

* ``jupiter`` — a **genuine Jupiter swap integration** check. It builds an
  *unsigned* swap through the real engine (``SwapEngine.buy``: quote -> swap ->
  append fee) and runs the same validator + simulation gates. Nothing is signed
  or broadcast.

Both modes keep every transaction **unsigned** and never broadcast. The script
refuses to run unless ``NETWORK=devnet``.

Usage (PowerShell)::

    $env:NETWORK="devnet"
    python scripts/devnet_e2e.py --mode synthetic --pubkey <DEVNET_PUBKEY>
    python scripts/devnet_e2e.py --mode jupiter   --pubkey <DEVNET_PUBKEY> --mint <TOKEN_MINT>

Limitations (reported, never faked):
* Jupiter's public aggregator serves **mainnet** liquidity; there is no devnet
  Jupiter route. In ``jupiter`` mode against a devnet RPC the *quote* may
  succeed (mainnet route) but a devnet ``simulateTransaction`` of a mainnet
  route will fail — that is reported as a limitation, not a pass.
* ``synthetic`` mode needs no network; it is a policy test only.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import os
import sys
from pathlib import Path

# Allow running as ``python scripts/devnet_e2e.py`` from the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Hypaspist devnet signing-flow harness.")
    parser.add_argument("--mode", choices=("synthetic", "jupiter", "both"), default="synthetic",
                        help="which check(s) to run (default: synthetic)")
    parser.add_argument("--pubkey", required=True, help="your devnet wallet public key (base58)")
    parser.add_argument("--mint", default=None,
                        help="token mint to swap into (required for jupiter mode)")
    parser.add_argument("--sol", type=float, default=0.001, help="gross SOL to 'spend' (default 0.001)")
    parser.add_argument("--wait", type=float, default=0.0,
                        help="seconds to wait for a user signature + on-chain verify (0 = don't wait)")
    return parser.parse_args()


# --------------------------------------------------------------------------- #
# Synthetic validator-policy check (offline; no arbitrary destinations)
# --------------------------------------------------------------------------- #
def run_synthetic_policy_check(
    pubkey: str, gross_sol: float, owner_fee_wallet: str | None = None
) -> int:
    """Validate a mock swap-shaped tx whose destinations are policy-permitted.

    The mock mirrors what a real SOL-input swap looks like to the validator:
    a ``System.transfer`` of the swap input to the user's **own WSOL ATA**, plus
    the 1% fee ``System.transfer`` to ``OWNER_FEE_WALLET``. No SOL is sent to any
    arbitrary address. Runs entirely offline.

    ``owner_fee_wallet`` overrides the configured fee wallet. Callers that only
    care about *policy* pass a fresh key so the check is self-contained and
    independent of whatever ``OWNER_FEE_WALLET`` happens to be in the ambient
    environment (the ``settings`` singleton is cached for the process lifetime,
    so an in-process override would otherwise leak between checks).
    """
    from solders.compute_budget import set_compute_unit_limit
    from solders.hash import Hash
    from solders.message import MessageV0
    from solders.pubkey import Pubkey
    from solders.signature import Signature
    from solders.system_program import transfer
    from solders.transaction import VersionedTransaction

    from config import LAMPORTS_PER_SOL, WSOL_MINT, settings
    from tx_validator import ValidationError, validate_unsigned_tx
    from wallet import associated_token_address, public_key_from_base58

    user = public_key_from_base58(pubkey)
    owner = public_key_from_base58(owner_fee_wallet or settings.owner_fee_wallet)
    gross = int(round(gross_sol * LAMPORTS_PER_SOL))
    fee, trade = settings.apply_fee(max(1, gross))

    # The ONLY destinations the validator permits for user-sourced SOL: the
    # user's own WSOL ATA (swap input) and OWNER_FEE_WALLET (fee).
    wsol_ata = Pubkey.from_string(associated_token_address(user, Pubkey.from_string(WSOL_MINT)))

    def _mock(dest: Pubkey) -> VersionedTransaction:
        instructions = [
            set_compute_unit_limit(300_000),
            transfer({"from_pubkey": user, "to_pubkey": dest, "lamports": trade}),
            transfer({"from_pubkey": user, "to_pubkey": owner, "lamports": fee}),
        ]
        msg = MessageV0.try_compile(
            payer=user, instructions=instructions,
            address_lookup_table_accounts=[], recent_blockhash=Hash.default(),
        )
        return VersionedTransaction.populate(
            msg, [Signature.default()] * msg.header.num_required_signatures
        )

    print("synthetic policy check: mock swap-shaped tx (WSOL-ATA input + owner fee)")
    try:
        validate_unsigned_tx(
            _mock(wsol_ata), user_public_key=str(user), owner_fee_wallet=str(owner),
            fee_lamports=fee, gross_lamports=gross,
        )
    except ValidationError as exc:
        print(f"  [FAIL] validator rejected a policy-compliant mock: {exc}", file=sys.stderr)
        return 4
    print("  [OK] validator accepted the policy-compliant mock")

    # Negative control: an arbitrary destination (the OLD harness bug) must fail.
    try:
        validate_unsigned_tx(
            _mock(Pubkey.new_unique()), user_public_key=str(user), owner_fee_wallet=str(owner),
            fee_lamports=fee, gross_lamports=gross,
        )
        print("  [FAIL] validator accepted an arbitrary-destination transfer", file=sys.stderr)
        return 4
    except ValidationError:
        print("  [OK] validator rejected an arbitrary-destination transfer (expected)")

    # E-001 control: the app's OWN fee builder must emit a writable destination,
    # including when the route already contains OWNER_FEE_WALLET as readonly. This
    # is the ``rc=4`` case: the append must PROMOTE the key, not bail out.
    rc = _check_fee_destination_writability(user, owner, fee)
    if rc != 0:
        return rc
    return 0


def _check_fee_destination_writability(user, owner, fee_lamports: int) -> int:
    """Prove the emitted fee destination is writable, plain + ALT-shaped routes.

    Offline (no RPC): builds a route that already references ``OWNER_FEE_WALLET``
    as a **readonly** participant — exactly what Jupiter does when the fee wallet
    also appears in a pool/vault account list — appends our 1% transfer through
    the real ``append_fee_transfers_unsigned`` and asserts the owner came out
    writable. A readonly output is the pre-fix bug and must fail here.
    """
    from solders.address_lookup_table_account import AddressLookupTableAccount
    from solders.hash import Hash
    from solders.instruction import AccountMeta, Instruction
    from solders.message import MessageV0
    from solders.pubkey import Pubkey
    from solders.signature import Signature
    from solders.transaction import VersionedTransaction

    from trading import append_fee_transfers_unsigned, build_fee_transfer_instruction

    router = Pubkey.new_unique()
    pool = Pubkey.new_unique()
    fee_ix = build_fee_transfer_instruction(user, owner, fee_lamports)

    def _route(with_alt: bool) -> VersionedTransaction:
        instructions = [
            Instruction(router, bytes([1]),
                        [AccountMeta(user, True, True),
                         AccountMeta(owner, False, False),  # readonly participant
                         AccountMeta(pool, False, True)]),
        ]
        alts = []
        if with_alt:
            alts = [AddressLookupTableAccount(key=Pubkey.new_unique(), addresses=[pool])]
        msg = MessageV0.try_compile(
            payer=user, instructions=instructions,
            address_lookup_table_accounts=alts, recent_blockhash=Hash.default(),
        )
        return VersionedTransaction.populate(
            msg, [Signature.default()] * msg.header.num_required_signatures
        )

    for label, with_alt in (("static", False), ("ALT", True)):
        try:
            built = append_fee_transfers_unsigned(
                _route(with_alt), payer=user, instructions=[fee_ix]
            )
        except Exception as exc:  # noqa: BLE001 - report, never crash the harness
            print(f"  [FAIL] fee append ({label}) raised: {exc}", file=sys.stderr)
            return 5
        message = built.message
        keys = [str(k) for k in message.account_keys]
        if str(owner) not in keys:
            print(f"  [FAIL] fee append ({label}): owner absent from keys", file=sys.stderr)
            return 5
        idx = keys.index(str(owner))
        if not message.is_maybe_writable(idx):
            print(
                f"  [FAIL] fee append ({label}): OWNER_FEE_WALLET is not writable "
                "(rc=4 regression)",
                file=sys.stderr,
            )
            return 5
    print("  [OK] fee destination writable after append (static + ALT routes)")
    return 0


# --------------------------------------------------------------------------- #
# Genuine Jupiter swap integration check (unsigned; no broadcast)
# --------------------------------------------------------------------------- #
async def run_jupiter_integration_check(pubkey: str, mint: str, gross_sol: float) -> int:
    """Build a REAL unsigned Jupiter swap via the engine and run the gates.

    Uses ``SwapEngine.buy`` (quote -> Jupiter ``/swap`` -> append 1% fee) so the
    transaction is a genuine swap, then runs the *same* validator + fail-closed
    simulation gates used in production. Nothing is signed or broadcast.

    If Jupiter (or the RPC simulation) is unavailable, the limitation is
    **reported** and a non-zero status is returned — never faked as a pass.
    """
    from config import settings
    from tx_validator import (
        AltResolutionError,
        AltResolver,
        ValidationError,
        run_simulation_gate,
        validate_unsigned_tx,
    )
    from trading import TradeError, build_engine
    from wallet import ChainClient, public_key_from_base58

    if not mint:
        print("jupiter check: --mint <TOKEN_MINT> is required", file=sys.stderr)
        return 2

    user = public_key_from_base58(pubkey)
    owner = settings.owner_fee_wallet
    chain = ChainClient(settings.solana_rpc_url)
    engine = build_engine(chain)
    try:
        print(f"jupiter integration: quoting SOL->{mint[:8]}… (unsigned)")
        try:
            unsigned = await engine.buy(
                user_public_key=str(user), token_mint=mint,
                sol_amount=gross_sol, slippage_bps=settings.default_slippage_bps,
            )
        except TradeError as exc:
            print(f"  [LIMIT] Jupiter flow unavailable: {exc}", file=sys.stderr)
            return 3

        tx = __import__("solders.transaction", fromlist=["VersionedTransaction"]).VersionedTransaction.from_bytes(
            base64.b64decode(unsigned.payload_b64)
        )
        # ALT resolution (fail-closed) then the validator gate.
        try:
            alt_keys = [str(lk.account_key) for lk in tx.message.address_table_lookups]
            alt_accounts = None
            if alt_keys:
                async def _get_alt(a: str):
                    resp = await chain.client.get_account_info(public_key_from_base58(a))
                    val = getattr(resp, "value", None)
                    if val is None:
                        return None
                    return (str(getattr(val, "owner", "")), getattr(val, "data", None))

                alt_accounts = await AltResolver(_get_alt).resolve(alt_keys)
            validate_unsigned_tx(
                tx, user_public_key=str(user), owner_fee_wallet=str(owner),
                fee_lamports=unsigned.fee_lamports, gross_lamports=unsigned.gross_lamports,
                allowed_lookup_tables=alt_keys, alt_accounts=alt_accounts,
            )
            print("  [OK] validator passed (genuine Jupiter swap)")
        except (ValidationError, AltResolutionError) as exc:
            print(f"  [FAIL] validator rejected the genuine swap: {exc}", file=sys.stderr)
            return 4

        # Fail-closed simulation gate.
        try:
            await run_simulation_gate(
                chain.simulate_transaction, tx,
                expected_outflow_lamports=unsigned.fee_lamports + unsigned.trade_lamports,
            )
            print("  [OK] simulation passed")
        except ValidationError as exc:
            print(f"  [LIMIT] simulation could not confirm on this RPC: {exc}", file=sys.stderr)
            return 5
        return 0
    finally:
        await chain.close()


async def _run(mode: str, pubkey: str, mint: str | None, gross_sol: float) -> int:
    from config import settings

    if settings.network != "devnet":
        print("ERROR: set NETWORK=devnet before running this harness.", file=sys.stderr)
        return 2

    rc = 0
    if mode in ("synthetic", "both"):
        rc |= run_synthetic_policy_check(pubkey, gross_sol)
    if mode in ("jupiter", "both"):
        rc |= await run_jupiter_integration_check(pubkey, mint or "", gross_sol)
    return rc


def main() -> int:
    args = _parse_args()
    os.environ.setdefault("NETWORK", "devnet")
    return asyncio.run(_run(args.mode, args.pubkey, args.mint, args.sol))


if __name__ == "__main__":
    sys.exit(main())


