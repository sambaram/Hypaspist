"""
scripts/live_audit_snapshot.py
==============================
Bounded, read-only audit snapshot: runs the real ``NewTokenDiscovery.poll_once``
path for a small number of ticks and prints the full denominator funnel plus the
rate-limit breaker counters. No signing, no broadcast, no bursts.

Usage::

    python scripts/live_audit_snapshot.py [ticks] [batch]
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import PUMP_FUN_PROGRAM, RAYDIUM_V4_PROGRAM, settings  # noqa: E402
from discovery import NewTokenDiscovery  # noqa: E402


async def _run(ticks: int, batch: int) -> None:
    d = NewTokenDiscovery(
        rpc_url=settings.paper_sniper_rpc_url,
        programs=(PUMP_FUN_PROGRAM, RAYDIUM_V4_PROGRAM),
        batch=batch,
        lookback_seconds=None,
    )
    try:
        for i in range(max(1, ticks)):
            cands = await d.poll_once()
            print(f"tick {i + 1}: +{len(cands)} candidates")
    finally:
        await d.close()
    h = d.health()
    keys = [
        "signature_polls", "tx_fetched", "tx_parsed_ok", "tx_malformed", "tx_null",
        "tx_onchain_errors", "tx_not_candidate", "tx_classified", "tx_new_mint_events",
        "tx_parse_errors", "tx_inspect_errors", "tx_duplicate_events", "onchain_error_rate",
        "parse_ok_rate", "classification_rate", "rpc_errors", "rpc_error_reasons",
        "rate_limit_pauses", "inspected_by_source", "launches_by_source",
        "duplicates_by_source", "unsupported_by_source", "events_by_source",
    ]
    print("discovery funnel (live):")
    print(json.dumps({k: h.get(k) for k in keys}, indent=2))


def main() -> int:
    ticks = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    batch = int(sys.argv[2]) if len(sys.argv) > 2 else 40
    asyncio.run(_run(ticks, batch))
    return 0


if __name__ == "__main__":
    sys.exit(main())
