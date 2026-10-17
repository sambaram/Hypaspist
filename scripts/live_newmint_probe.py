"""
scripts/live_newmint_probe.py
=============================
Read-only bounded scan that counts how many real Pump.fun/Raydium signatures
introduce a **new mint** (present in postTokenBalances, absent from
preTokenBalances) at finalized commitment, and prints the first few such mints.
This measures empirical new-token/new-pool coverage of the current discovery
approach. Read-only. Usage::

    python scripts/live_newmint_probe.py [batch]
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import PUMP_FUN_PROGRAM, RAYDIUM_V4_PROGRAM, settings  # noqa: E402
from discovery import NewTokenDiscovery  # noqa: E402


async def _scan(batch: int) -> None:
    disc = NewTokenDiscovery(rpc_url=settings.paper_sniper_rpc_url, lookback_seconds=None)
    try:
        for label, program in (("pumpfun", PUMP_FUN_PROGRAM), ("raydium", RAYDIUM_V4_PROGRAM)):
            sigs = await disc._rpc(  # noqa: SLF001
                "getSignaturesForAddress", [program, {"limit": batch, "commitment": "finalized"}]
            )
            if not isinstance(sigs, list):
                print(f"[{label}] signature error")
                continue
            new_mint = onchain_err = invoked = 0
            examples: list[str] = []
            for item in sigs:
                tx = await disc._rpc(  # noqa: SLF001
                    "getTransaction",
                    [item["signature"], {"encoding": "jsonParsed",
                                         "maxSupportedTransactionVersion": 1,
                                         "commitment": "finalized"}],
                )
                if not isinstance(tx, dict):
                    continue
                meta = tx.get("meta") or {}
                if meta.get("err") is not None:
                    onchain_err += 1
                    continue
                invoked_set = NewTokenDiscovery._invoked_programs(tx)  # noqa: SLF001
                if program in invoked_set:
                    invoked += 1
                pre = {b.get("mint") for b in (meta.get("preTokenBalances") or [])}
                post = {b.get("mint") for b in (meta.get("postTokenBalances") or [])}
                nm = [m for m in post if m and m not in pre and m != "So11111111111111111111111111111111111111112"]
                if nm:
                    new_mint += 1
                    if len(examples) < 5:
                        examples.append(nm[0])
            print(f"[{label}] n={len(sigs)} onchain_err={onchain_err} invokes_program={invoked} "
                  f"new_mint_events={new_mint} examples={examples}")
    finally:
        await disc.close()


def main() -> int:
    batch = int(sys.argv[1]) if len(sys.argv) > 1 else 100
    asyncio.run(_scan(batch))
    return 0


if __name__ == "__main__":
    sys.exit(main())
