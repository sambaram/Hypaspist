"""
scripts/live_find_sig.py
========================
Read-only helper: find a recent Pump.fun or Raydium v4 signature that actually
INVOKES the program (not merely references it) at finalized commitment, and
print it. Used to feed ``live_probe_tx.py``. Read-only.

Usage:: python scripts/live_find_sig.py [pumpfun|raydium] [batch]
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import PUMP_FUN_PROGRAM, RAYDIUM_V4_PROGRAM, settings  # noqa: E402
from discovery import NewTokenDiscovery  # noqa: E402


async def _find(label: str, batch: int) -> None:
    program = PUMP_FUN_PROGRAM if label == "pumpfun" else RAYDIUM_V4_PROGRAM
    disc = NewTokenDiscovery(rpc_url=settings.paper_sniper_rpc_url, lookback_seconds=None)
    try:
        sigs = await disc._rpc(  # noqa: SLF001
            "getSignaturesForAddress", [program, {"limit": batch, "commitment": "finalized"}]
        )
        for item in sigs if isinstance(sigs, list) else []:
            tx = await disc._rpc(  # noqa: SLF001
                "getTransaction",
                [item["signature"], {"encoding": "jsonParsed",
                                     "maxSupportedTransactionVersion": 1,
                                     "commitment": "finalized"}],
            )
            if isinstance(tx, dict) and program in NewTokenDiscovery._invoked_programs(tx):  # noqa: SLF001
                print(item["signature"])
                return
        print("none found")
    finally:
        await disc.close()


def main() -> int:
    label = sys.argv[1] if len(sys.argv) > 1 else "pumpfun"
    batch = int(sys.argv[2]) if len(sys.argv) > 2 else 100
    asyncio.run(_find(label, batch))
    return 0


if __name__ == "__main__":
    sys.exit(main())
