"""
scripts/live_bench_pipeline.py
==============================
Bounded, read-only benchmark of two suspected bottlenecks:
  1. sequential `getTransaction` fetching in one discovery tick;
  2. the double market-data snapshot (enrichment + entry).

It reports measured wall-clock timings only. No signing, no broadcast, no burst
concurrency (it measures the CURRENT sequential behaviour).

Usage::

    python scripts/live_bench_pipeline.py [batch]
"""

from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import PUMP_FUN_PROGRAM, RAYDIUM_V4_PROGRAM, settings  # noqa: E402
from discovery import NewTokenDiscovery  # noqa: E402
from market_data import MarketDataAdapter  # noqa: E402


async def _bench(batch: int) -> None:
    d = NewTokenDiscovery(
        rpc_url=settings.paper_sniper_rpc_url,
        programs=(PUMP_FUN_PROGRAM, RAYDIUM_V4_PROGRAM),
        batch=batch,
        lookback_seconds=None,
    )
    try:
        # --- 1. Sequential getTransaction cost --------------------------- #
        t0 = time.monotonic()
        sigs = await d._rpc(  # noqa: SLF001
            "getSignaturesForAddress",
            [PUMP_FUN_PROGRAM, {"limit": batch, "commitment": "finalized"}],
        )
        t_sig = time.monotonic() - t0
        n = len(sigs) if isinstance(sigs, list) else 0
        t0 = time.monotonic()
        fetched = 0
        for entry in sigs if isinstance(sigs, list) else []:
            tx = await d._rpc(  # noqa: SLF001
                "getTransaction",
                [entry["signature"], {"encoding": "jsonParsed",
                                      "maxSupportedTransactionVersion": 1,
                                      "commitment": "finalized"}],
            )
            if isinstance(tx, dict):
                fetched += 1
        t_tx = time.monotonic() - t0
        print(f"signatures listed: {n} in {t_sig:.2f}s")
        print(f"sequential getTransaction: {fetched} in {t_tx:.2f}s "
              f"({(t_tx / fetched * 1000) if fetched else 0:.0f} ms/tx)")
    finally:
        await d.close()

    # --- 2. Double snapshot cost (uses a known liquid mint) -------------- #
    adapter = MarketDataAdapter(
        network=settings.paper_sniper_data_network or settings.network,
        dexscreener_base=settings.paper_sniper_dexscreener_base,
        max_stale_seconds=settings.paper_sniper_max_stale_seconds,
    )
    mint = "So11111111111111111111111111111111111111112"  # WSOL: always priced
    try:
        t0 = time.monotonic()
        only_cached = await adapter.snapshot(mint, now=time.time())
        t_cached = time.monotonic() - t0
        t0 = time.monotonic()
        adapter._cache.pop(mint, None)  # noqa: SLF001
        fresh1 = await adapter.snapshot(mint, use_cache=False, now=time.time())
        t_fresh1 = time.monotonic() - t0
        t0 = time.monotonic()
        adapter._cache.pop(mint, None)  # noqa: SLF001
        fresh2 = await adapter.snapshot(mint, use_cache=False, now=time.time())
        t_fresh2 = time.monotonic() - t0
        print(f"cached snapshot: {t_cached * 1000:.0f} ms (quality={only_cached.quality})")
        print(f"fresh snapshot #1: {t_fresh1 * 1000:.0f} ms (quality={fresh1.quality})")
        print(f"fresh snapshot #2: {t_fresh2 * 1000:.0f} ms (quality={fresh2.quality})")
        print("NOTE: an entry takes fresh #1 (enrich) + fresh #2 (entry); a cached")
        print("      re-read inside the TTL would avoid the second network cost.")
    finally:
        await adapter.close()


def main() -> int:
    batch = int(sys.argv[1]) if len(sys.argv) > 1 else 25
    asyncio.run(_bench(batch))
    return 0


if __name__ == "__main__":
    sys.exit(main())
