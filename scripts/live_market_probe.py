"""
scripts/live_market_probe.py
============================
Read-only probe of the live DexScreener + Jupiter responses for a mint, to
verify that the market-data adapter's selected pair actually belongs to the
requested mint (base vs quote), and to expose mis-attribution risk.

Read-only public GETs only. Usage::

    python scripts/live_market_probe.py <MINT>
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import aiohttp  # noqa: E402

from config import settings  # noqa: E402
from market_data import MarketDataAdapter  # noqa: E402


async def _probe(mint: str) -> None:
    base = settings.paper_sniper_dexscreener_base.rstrip("/")
    url = f"{base}/tokens/{mint}"
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as s:
        async with s.get(url) as resp:
            data = await resp.json(content_type=None)
    pairs = (data.get("pairs") if isinstance(data, dict) else None) or []
    print(f"dexscreener pairs returned: {len(pairs)}")
    for p in pairs[:10]:
        b = (p.get("baseToken") or {}).get("address")
        q = (p.get("quoteToken") or {}).get("address")
        print(f"  chain={p.get('chainId')} dex={p.get('dexId')} "
              f"base={(p.get('baseToken') or {}).get('symbol')}/{b} "
              f"quote={(p.get('quoteToken') or {}).get('symbol')}/{q} "
              f"priceUsd={p.get('priceUsd')} liq={(p.get('liquidity') or {}).get('usd')} "
              f"requested_is_base={b == mint} requested_is_quote={q == mint}")

    adapter = MarketDataAdapter(
        network=settings.network,
        dexscreener_base=settings.paper_sniper_dexscreener_base,
        max_stale_seconds=settings.paper_sniper_max_stale_seconds,
    )
    try:
        snap = await adapter.snapshot(mint)
        print("adapter snapshot:", json.dumps({
            "quality": snap.quality, "source": snap.source, "price_usd": snap.price_usd,
            "liquidity_usd": snap.liquidity_usd, "symbol": snap.symbol,
            "pool_address": snap.pool_address, "reasons": snap.reasons,
        }, default=str))
    finally:
        await adapter.close()


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: python scripts/live_market_probe.py <MINT>")
        return 2
    asyncio.run(_probe(sys.argv[1]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
