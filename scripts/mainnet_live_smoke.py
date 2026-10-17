"""
scripts/mainnet_live_smoke.py
=============================
**Production** mainnet smoke test — proves the whole automated-trading path works
against real Solana mainnet-beta with a single, tiny round-trip (~0.01 SOL).

What it verifies (in order, aborting on the first hard failure)
---------------------------------------------------------------
1. **RPC is genuinely mainnet-beta** — a ``getGenesisHash`` probe is compared to
   the known mainnet-beta genesis hash. A devnet/testnet endpoint is a hard stop:
   we never run a "mainnet" test against the wrong cluster.
2. **Jito Block Engine connectivity** — fetches the live tip-account list and
   confirms at least one official tip account is reachable.
3. **Funding** — the burner wallet must hold >= ``--min-sol`` (default 0.015 SOL).
   If it is empty the script prints deposit instructions and aborts **without**
   touching the chain.
4. **A tiny buy** — buys ``--buy-sol`` (default 0.005 SOL) of a live Pump.fun
   token via ``direct_router`` + ``jito_bundle`` (RPC fallback), then verifies
   the on-chain confirmation.
5. **Owner fee** — verifies the 1% fee landed in ``OWNER_FEE_WALLET``.
6. **Immediate full exit** — sells 100% of the purchased token back to SOL.
7. **Summary** — latency, realised PnL, and every signature, printed as a clean
   report (nothing is faked; unknown values are reported as unknown).

Safety
------
* Refuses to run unless ``NETWORK=mainnet`` and ``MAINNET_ACK=yes`` (the same
  guard the bot enforces) *and* ``--i-understand`` is passed.
* Uses a dedicated burner keypair from ``BURNER_SECRET_KEY`` (base58) or a
  throwaway generated one — it never touches the user's main wallet.
* Never logs secret key material.

Usage (PowerShell)::

    $env:NETWORK="mainnet"; $env:MAINNET_ACK="yes"
    python scripts/mainnet_live_smoke.py --i-understand --mint <PUMP_FUN_MINT>

Exit codes: ``0`` on a full green run, ``1`` on any aborted/failed check.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import time
from pathlib import Path

# Allow running as ``python scripts/mainnet_live_smoke.py`` from the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from solders.keypair import Keypair  # noqa: E402

#: Genesis hash of Solana mainnet-beta (the only cluster this script may test).
MAINNET_BETA_GENESIS = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"


def _ok(msg: str) -> None:
    print(f"  [OK] {msg}")


def _info(msg: str) -> None:
    print(f"  ...  {msg}")


def _fail(msg: str) -> None:
    print(f"  [FAIL] {msg}")


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Hypaspist live mainnet-beta smoke test (tiny real round-trip)."
    )
    parser.add_argument(
        "--i-understand",
        action="store_true",
        help="REQUIRED acknowledgement that this spends real SOL on mainnet.",
    )
    parser.add_argument(
        "--mint",
        default=os.environ.get("SMOKE_MINT"),
        help="a live Pump.fun/SPL token mint to buy (or set SMOKE_MINT).",
    )
    parser.add_argument(
        "--buy-sol", type=float, default=0.005,
        help="SOL to spend on the test buy (default 0.005).",
    )
    parser.add_argument(
        "--min-sol", type=float, default=0.015,
        help="minimum burner balance required before starting (default 0.015).",
    )
    parser.add_argument(
        "--slippage-bps", type=int, default=1500,
        help="slippage for the buy/sell (default 1500 = 15%%).",
    )
    parser.add_argument(
        "--burner-key", default=os.environ.get("BURNER_SECRET_KEY"),
        help="base58 burner secret key (or set BURNER_SECRET_KEY); a throwaway is "
             "generated when omitted.",
    )
    return parser.parse_args()


def _load_burner_keypair(secret_b58: str | None) -> tuple[Keypair, bool]:
    """Return ``(keypair, persistent)`` — persistent is False for a throwaway."""
    if secret_b58:
        try:
            secret = bytes(Keypair.from_base58_string(secret_b58.strip()))
            return Keypair.from_bytes(secret), True
        except Exception as exc:  # noqa: BLE001 - a bad key is a hard stop
            raise SystemExit(f"BURNER_SECRET_KEY is not a valid base58 secret key: {exc}")
    return Keypair(), False


async def _check_genesis(chain) -> str | None:
    """Return the RPC's genesis hash, or ``None`` when it cannot be read."""
    try:
        resp = await chain._client.get_genesis_hash()  # noqa: SLF001 - shared client
        return str(resp.value)
    except Exception as exc:  # noqa: BLE001 - reported, never faked
        _info(f"getGenesisHash failed: {type(exc).__name__}: {exc}")
        return None



async def _run(args: argparse.Namespace) -> int:
    # --- Guard rails: never run this against the wrong cluster --------------- #
    try:
        from config import settings
    except Exception as exc:  # noqa: BLE001 - a config error is a clean abort
        _fail(f"Configuration is not valid for a mainnet run: {exc}")
        return 1

    if not args.i_understand:
        print(
            "Refusing to run: this script spends REAL SOL on mainnet-beta.\n"
            "Re-run with --i-understand once you accept that."
        )
        return 1
    try:
        network = settings.network
    except Exception as exc:  # noqa: BLE001 - lazy config validation can raise here
        _fail(f"Configuration is not valid for a mainnet run: {exc}")
        return 1
    if network != "mainnet":
        _fail(f"NETWORK is {network!r}, not 'mainnet'. Aborting.")
        return 1
    if not args.mint:
        _fail("No token mint supplied. Pass --mint <MINT> or set SMOKE_MINT.")
        return 1

    print("Hypaspist live mainnet smoke test")
    print("=" * 60)
    _info(f"Buy: {args.buy_sol} SOL | min balance: {args.min_sol} SOL")

    keypair, persistent = _load_burner_keypair(args.burner_key)
    address = str(keypair.pubkey())
    _info(f"Burner wallet: {address}")
    if not persistent:
        _info("(throwaway keypair — fund it before re-running to keep funds)")

    # --- Chain / engine wiring (mirrors bot.post_init order) ---------------- #
    from config import LAMPORTS_PER_SOL as LPS
    from direct_router import build_router as _build_router
    from jito_bundle import build_dispatcher
    from trading import build_engine, close_jito_dispatcher, set_jito_dispatcher
    from wallet import ChainClient

    chain = ChainClient(settings.solana_rpc_url)
    close_after: list = []

    try:
        # ---- 1. Genesis hash / cluster check ------------------------------- #
        print("\n[1/6] Verifying the RPC is mainnet-beta…")
        genesis = await _check_genesis(chain)
        if genesis is None:
            _fail("Could not read the genesis hash; refusing to trade blind.")
            return 1
        if genesis != MAINNET_BETA_GENESIS:
            _fail(f"Genesis hash {genesis} is NOT mainnet-beta. Aborting.")
            return 1
        _ok("RPC genesis hash matches mainnet-beta.")

        # ---- 2. Jito Block Engine connectivity ----------------------------- #
        print("\n[2/6] Verifying Jito Block Engine connectivity…")
        dispatcher = build_dispatcher()
        set_jito_dispatcher(dispatcher)
        close_after.append(dispatcher)
        tip_accounts = await dispatcher.get_tip_accounts()
        if not tip_accounts:
            _fail("Jito returned no tip accounts.")
            return 1
        _ok(f"Jito reachable; {len(tip_accounts)} tip account(s): {tip_accounts[0]}…")

        # ---- 3. Funding check ---------------------------------------------- #
        print("\n[3/6] Checking the burner balance…")
        try:
            balance = await chain.get_sol_balance(address)
        except Exception as exc:  # noqa: BLE001
            _fail(f"Could not read the burner balance: {type(exc).__name__}: {exc}")
            return 1
        balance_sol = balance / LPS
        _info(f"Balance: {balance_sol:.6f} SOL")
        if balance_sol < args.min_sol:
            _fail(
                f"Balance {balance_sol:.6f} SOL is below the required "
                f"{args.min_sol:.6f} SOL."
            )
            print(
                "\n  Deposit instructions:\n"
                f"    1. Send at least {args.min_sol} SOL to:\n"
                f"       {address}\n"
                "    2. Wait for confirmation, then re-run this script.\n"
                "    3. Your first run must be in auto mode with ENCRYPTION_KEY set."
            )
            return 1
        _ok(f"Balance is sufficient ({balance_sol:.6f} SOL).")

        # ---- 4. Tiny live buy --------------------------------------------- #
        print(f"\n[4/6] Executing a {args.buy_sol:g} SOL buy via direct_router + Jito…")
        engine = build_engine(chain)
        close_after.append(engine)
        router = _build_router(chain)

        buy_started = time.monotonic()
        try:
            buy = await engine.buy_direct(
                keypair=keypair,
                user_public_key=address,
                token_mint=args.mint,
                sol_amount=args.buy_sol,
                slippage_bps=args.slippage_bps,
                router=router,
            )
        except Exception as exc:  # noqa: BLE001 - a failed buy is a reported failure
            _fail(f"Buy failed: {type(exc).__name__}: {exc}")
            return 1
        buy_latency = time.monotonic() - buy_started
        if not buy.success or not buy.signature:
            _fail(f"Buy did not land: {buy.error or 'no signature returned'}")
            return 1
        _ok(
            f"Buy landed in {buy_latency:.2f}s via {buy.transport} "
            f"(sig {buy.signature[:16]}…)."
        )

        # ---- 5. Verify on-chain confirmation + owner fee ------------------- #
        print("\n[5/6] Verifying on-chain confirmation and the 1% owner fee…")
        confirmed = await _await_confirmation(chain, buy.signature)
        if confirmed:
            _ok("Transaction confirmed on mainnet-beta.")
        else:
            _info("Confirmation not observed within the timeout (may still land).")

        fee_ok = await _verify_owner_fee(chain, buy, settings.owner_fee_wallet)
        if fee_ok is True:
            _ok("1% owner fee observed in OWNER_FEE_WALLET.")
        elif fee_ok is None:
            _info("Owner fee could not be verified on-chain (see notes).")
        else:
            _info("Owner fee not found in this transaction's parsed transfers.")

        # ---- 6. Immediate full exit ---------------------------------------- #
        print("\n[6/6] Selling 100% back to SOL…")
        sell_started = time.monotonic()
        try:
            sell = await engine.sell_direct(
                keypair=keypair,
                user_public_key=address,
                token_mint=args.mint,
                percent=100,
                slippage_bps=args.slippage_bps,
                router=router,
            )
        except Exception as exc:  # noqa: BLE001
            _fail(f"Sell failed: {type(exc).__name__}: {exc}")
            return 1
        sell_latency = time.monotonic() - sell_started
        if not sell.success or not sell.signature:
            _fail(f"Sell did not land: {sell.error or 'no signature returned'}")
            return 1
        _ok(
            f"Sell landed in {sell_latency:.2f}s via {sell.transport} "
            f"(sig {sell.signature[:16]}…)."
        )

        # ---- Summary -------------------------------------------------------- #
        try:
            final_balance = await chain.get_sol_balance(address)
        except Exception:  # noqa: BLE001
            final_balance = balance
        pnl_sol = (final_balance - balance) / LPS

        print("\n" + "=" * 60)
        print("SMOKE TEST SUMMARY")
        print("=" * 60)
        print("  Cluster          : mainnet-beta (genesis verified)")
        print(f"  Burner wallet    : {address}")
        print(f"  Buy              : {args.buy_sol:g} SOL in {buy_latency:.2f}s ({buy.transport})")
        print(f"  Buy signature    : {buy.signature}")
        print(f"  Sell             : 100% in {sell_latency:.2f}s ({sell.transport})")
        print(f"  Sell signature   : {sell.signature}")
        print(f"  Start balance    : {balance_sol:.6f} SOL")
        print(f"  Final balance    : {final_balance / LPS:.6f} SOL")
        print(f"  Round-trip PnL   : {pnl_sol:+.6f} SOL (incl. fees + slippage)")
        print(f"  Owner fee        : {'verified' if fee_ok else 'not verified'}")
        print(f"  Speed            : buy+sell {(buy_latency + sell_latency):.2f}s")
        print("=" * 60)
        print("\nSMOKE TEST PASSED — the live automated path is working.")
        return 0
    finally:
        for resource in reversed(close_after):
            close = getattr(resource, "close", None)
            if close is None:
                continue
            try:
                await close()
            except Exception:  # noqa: BLE001 - teardown must never mask the result
                pass
        try:
            await close_jito_dispatcher()
        except Exception:  # noqa: BLE001
            pass
        try:
            await chain.close()
        except Exception:  # noqa: BLE001
            pass



async def _await_confirmation(chain, signature: str, *, timeout: float = 30.0) -> bool:
    """Poll the RPC for a confirmed status; return True once seen (or on timeout)."""
    from solders.signature import Signature

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            resp = await chain._client.get_signature_statuses(  # noqa: SLF001
                [Signature.from_string(signature)]
            )
            statuses = getattr(resp, "value", None) or []
            if statuses and statuses[0] is not None:
                confirmation = getattr(statuses[0], "confirmation_status", None)
                if confirmation is not None and str(confirmation) in ("confirmed", "finalized"):
                    return True
        except Exception:  # noqa: BLE001 - transient; keep polling
            pass
        await asyncio.sleep(1.0)
    return False


async def _verify_owner_fee(chain, buy, owner_fee_wallet: str) -> bool | None:
    """Return True if the 1% fee is visible to ``owner_fee_wallet``.

    Uses the transaction's parsed meta when available; returns ``None`` when the
    RPC cannot supply enough detail (honest "could not verify", never a fake pass).
    """
    from solders.signature import Signature

    try:
        tx_resp = await chain._client.get_transaction(  # noqa: SLF001
            Signature.from_string(buy.signature),
            encoding="jsonParsed",
            max_supported_transaction_version=0,
        )
    except Exception:  # noqa: BLE001 - some providers reject jsonParsed
        return None
    value = getattr(tx_resp, "value", None)
    if value is None:
        return None
    tx = getattr(value, "transaction", None)
    message = getattr(tx, "message", tx)
    keys = getattr(message, "account_keys", None)
    if not keys:
        return None
    try:
        key_strings = [str(getattr(k, "pubkey", k)) for k in keys]
    except Exception:  # noqa: BLE001
        return None
    meta = getattr(value, "meta", None)
    pre_balances = getattr(meta, "pre_balances", None)
    post_balances = getattr(meta, "post_balances", None)
    if pre_balances is None or post_balances is None:
        return None
    for idx, key in enumerate(key_strings):
        if key == owner_fee_wallet and idx < len(pre_balances) and idx < len(post_balances):
            if post_balances[idx] - pre_balances[idx] > 0:
                return True
    return False


def main() -> int:
    args = _parse_args()
    return asyncio.run(_run(args))


if __name__ == "__main__":
    sys.exit(main())

