"""
scripts/live_funnel_probe.py
============================
Read-only, bounded probe that runs the REAL ``NewTokenDiscovery.poll_once`` path
(so every denominator counter is populated) and prints the discovery funnel.
Used to explain "N fetched, 0 candidates" with actual live numbers.

Read-only. No signing, no broadcast. Usage::

    python scripts/live_funnel_probe.py [ticks]
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import PUMP_FUN_PROGRAM, RAYDIUM_V4_PROGRAM, settings  # noqa: E402
from discovery import NewTokenDiscovery  # noqa: E402


async def _run(ticks: int) -> None:
    d = NewTokenDiscovery(
        rpc_url=settings.paper_sniper_rpc_url,
        programs=(PUMP_FUN_PROGRAM, RAYDIUM_V4_PROGRAM),
        batch=50,
        lookback_seconds=None,
    )
    total_candidates = 0
    try:
        for i in range(max(1, ticks)):
            cands = await d.poll_once()
            total_candidates += len(cands)
            print(f"tick {i + 1}: +{len(cands)} candidates")
    finally:
        await d.close()
    h = d.health()
    print("discovery funnel (live, real poll_once path):")
    print(json.dumps({
        k: h[k] for k in (
            "signature_polls", "tx_fetched", "tx_parsed_ok", "tx_malformed",
            "tx_null", "tx_onchain_errors", "tx_not_candidate", "tx_classified",
            "tx_new_mint_events", "onchain_error_rate", "parse_ok_rate",
            "classification_rate", "rpc_errors",
        )
    }, indent=2))


def main() -> int:
    ticks = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    asyncio.run(_run(ticks))
    return 0


if __name__ == "__main__":
    sys.exit(main())
