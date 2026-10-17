"""
scripts/live_finalized_scan.py
==============================
Read-only scan of real Pump.fun transactions at **finalized** commitment (so
``getTransaction`` returns payloads), running the real discovery classifier and
pricing each identified mint with the real market-data adapter. This is the
same code path as ``live_discovery_audit.py`` but pinned to a consistent
commitment, to demonstrate an end-to-end live classification when the default
commitment mismatch yields nulls.

Read-only. No signing, no broadcast. Usage::

    python scripts/live_finalized_scan.py [batch] [max_tx]
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import PUMP_FUN_PROGRAM, RAYDIUM_V4_PROGRAM, settings  # noqa: E402
from discovery import NewTokenDiscovery  # noqa: E402
from market_data import MarketDataAdapter  # noqa: E402


async def _scan(batch: int, max_tx: int) -> None:
    disc = NewTokenDiscovery(rpc_url=settings.paper_sniper_rpc_url, lookback_seconds=None)
    mints: list[tuple[str, str]] = []
    try:
        for label, program in (("pumpfun", PUMP_FUN_PROGRAM), ("raydium", RAYDIUM_V4_PROGRAM)):
            sigs = await disc._rpc(  # noqa: SLF001
                "getSignaturesForAddress", [program, {"limit": batch, "commitment": "finalized"}]
            )
            print(f"[{label}] {len(sigs) if isinstance(sigs, list) else 'ERR'} signatures (finalized)")
            if not isinstance(sigs, list):
                continue
            fetched = parsed = classified = nulls = 0
            for item in sigs[:max_tx]:
                sig = item["signature"]
                tx = await disc._rpc(  # noqa: SLF001
                    "getTransaction",
                    [sig, {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 1,
                           "commitment": "finalized"}],
                )
                if not isinstance(tx, dict):
                    nulls += 1
                    continue
                fetched += 1
                cand = disc._classify(tx, sig, now=0.0)  # noqa: SLF001
                parsed += 1
                if cand is not None:
                    classified += 1
                    mints.append((label, cand.mint))
                    print(f"    CLASSIFIED {cand.mint} ({cand.source}/{cand.reason}) sig={sig[:16]}...")
            print(f"    fetched={fetched} null={nulls} parsed={parsed} classified={classified}")
    finally:
        await disc.close()

    if not mints:
        print("no classified mints in this bounded finalized sample")
        return
    adapter = MarketDataAdapter(
        network=settings.network,
        dexscreener_base=settings.paper_sniper_dexscreener_base,
        max_stale_seconds=settings.paper_sniper_max_stale_seconds,
    )
    try:
        for label, mint in mints:
            snap = await adapter.snapshot(mint)
            print(f"[md] {mint} ({label}) quality={snap.quality} price={snap.price_usd} "
                  f"liq={snap.liquidity_usd} symbol={snap.symbol!r} reasons={snap.reasons}")
    finally:
        await adapter.close()


def main() -> int:
    batch = int(sys.argv[1]) if len(sys.argv) > 1 else 25
    max_tx = int(sys.argv[2]) if len(sys.argv) > 2 else 25
    asyncio.run(_scan(batch, max_tx))
    return 0


if __name__ == "__main__":
    sys.exit(main())
