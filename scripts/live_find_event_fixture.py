"""
scripts/live_find_event_fixture.py
==================================
Read-only, bounded helper that finds ONE real mainnet transaction emitting a
given verified Anchor event (by discriminator) and prints the associated program
context, so a fixture can be captured from a confirmed transaction.

Read-only. No signing, no broadcast. Pace-bounded (sequential + small delay).

Usage::

    python scripts/live_find_event_fixture.py <EVENT_NAME> [limit]
"""

from __future__ import annotations

import asyncio
import base64
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import (  # noqa: E402
    PUMPFUN_EVENT_DISCRIMINATORS,
    PUMP_AMM_PROGRAM,
    PUMP_FUN_PROGRAM,
    settings,
)
from discovery import NewTokenDiscovery  # noqa: E402

_WANT = {tuple(v): name for name, v in PUMPFUN_EVENT_DISCRIMINATORS.items()}


async def _scan(prog: str, event_name: str, limit: int) -> str | None:
    d = NewTokenDiscovery(rpc_url=settings.paper_sniper_rpc_url, lookback_seconds=None)
    try:
        sigs = await d._rpc(  # noqa: SLF001
            "getSignaturesForAddress", [prog, {"limit": limit, "commitment": "finalized"}]
        )
        if not isinstance(sigs, list):
            return None
        for entry in sigs:
            tx = await d._rpc(  # noqa: SLF001
                "getTransaction",
                [entry["signature"], {"encoding": "jsonParsed",
                                      "maxSupportedTransactionVersion": 1,
                                      "commitment": "finalized"}],
            )
            await asyncio.sleep(0.12)  # be gentle: avoid 429
            if not isinstance(tx, dict):
                continue
            logs = (tx.get("meta") or {}).get("logMessages") or []
            for i, line in enumerate(logs):
                if not isinstance(line, str) or not line.startswith("Program data:"):
                    continue
                try:
                    b = base64.b64decode(line.split("Program data: ", 1)[1])
                except Exception:  # noqa: BLE001
                    continue
                if _WANT.get(tuple(b[:8])) != event_name:
                    continue
                # Print the emitting-program context (the preceding Program line).
                ctx = logs[max(0, i - 3):i + 1]
                print(f"FOUND {event_name} sig={entry['signature']}")
                for c in ctx:
                    print("   ", c[:120])
                return entry["signature"]
    finally:
        await d.close()
    return None


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: python scripts/live_find_event_fixture.py <EVENT_NAME> [limit]")
        return 2
    event = sys.argv[1]
    limit = int(sys.argv[2]) if len(sys.argv) > 2 else 60
    prog = PUMP_AMM_PROGRAM if event == "CreatePoolEvent" else PUMP_FUN_PROGRAM
    t0 = time.monotonic()
    sig = asyncio.run(_scan(prog, event, limit))
    if sig is None:
        print(f"not found in the last {limit} signatures (elapsed {time.monotonic()-t0:.1f}s)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
