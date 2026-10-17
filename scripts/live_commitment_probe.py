"""
scripts/live_commitment_probe.py
================================
Read-only probe: does ``getTransaction`` return a payload for a signature that
``getSignaturesForAddress`` just reported, and does an explicit ``commitment``
change the answer? Used during the audit to explain a null-transaction gap.

Read-only. No signing, no broadcast. Usage::

    python scripts/live_commitment_probe.py <PROGRAM_ID> [limit]
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from discovery import NewTokenDiscovery  # noqa: E402
from config import settings  # noqa: E402


async def _probe(program: str, limit: int) -> None:
    disc = NewTokenDiscovery(rpc_url=settings.paper_sniper_rpc_url, lookback_seconds=None)
    try:
        for sig_commit in ("confirmed", "finalized"):
            sigs = await disc._rpc(  # noqa: SLF001
                "getSignaturesForAddress", [program, {"limit": limit, "commitment": sig_commit}]
            )
            if not isinstance(sigs, list) or not sigs:
                print(f"[sig commitment={sig_commit}] none")
                continue
            first = sigs[0]["signature"]
            slot = sigs[0].get("slot")
            results = {}
            for tx_commit in ("confirmed", "finalized"):
                tx = await disc._rpc(  # noqa: SLF001
                    "getTransaction",
                    [first, {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 1,
                             "commitment": tx_commit}],
                )
                results[tx_commit] = "OK" if isinstance(tx, dict) else "null"
            print(f"[sig commitment={sig_commit}] slot={slot} sig={first[:16]}... "
                  f"getTransaction(processed/confirmed/finalized)={results}")
    finally:
        await disc.close()


def main() -> int:
    program = sys.argv[1] if len(sys.argv) > 1 else "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P"
    limit = int(sys.argv[2]) if len(sys.argv) > 2 else 5
    asyncio.run(_probe(program, limit))
    return 0


if __name__ == "__main__":
    sys.exit(main())
