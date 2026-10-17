"""
scripts/live_probe_tx.py
========================
Read-only one-transaction probe used during the audit to inspect WHY the
discovery parser classified (or skipped) a real mainnet transaction. It issues a
single ``getTransaction`` (jsonParsed) and prints the programs actually invoked
(static + inner), token-balance mints, and ALT/loaded-address metadata.

Read-only. No signing, no broadcast, no transaction construction.

Usage::

    python scripts/live_probe_tx.py <SIGNATURE>
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from discovery import NewTokenDiscovery  # noqa: E402
from config import PUMP_FUN_PROGRAM, RAYDIUM_V4_PROGRAM, settings  # noqa: E402


async def _probe(signature: str) -> None:
    disc = NewTokenDiscovery(
        rpc_url=settings.paper_sniper_rpc_url, lookback_seconds=None
    )
    try:
        raw = await disc._rpc(  # noqa: SLF001
            "getTransaction",
            [signature, {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 1}],
        )
    finally:
        await disc.close()
    if not isinstance(raw, dict):
        print("no tx object (null or malformed)")
        return
    msg = (raw.get("transaction") or {}).get("message") or {}
    top = [ix.get("programId") for ix in (msg.get("instructions") or []) if isinstance(ix, dict)]
    inner = []
    for grp in (raw.get("meta") or {}).get("innerInstructions") or []:
        for ix in (grp.get("instructions") or []):
            if isinstance(ix, dict):
                inner.append(ix.get("programId"))
    meta = raw.get("meta") or {}
    print("signature:", signature)
    print("programs invoked (parser view):", sorted(NewTokenDiscovery._invoked_programs(raw)))  # noqa: SLF001
    print("top-level programIds        :", top)
    print("inner programIds            :", inner)
    print("invokes PUMP                :", PUMP_FUN_PROGRAM in (top + inner))
    print("invokes RAYDIUM             :", RAYDIUM_V4_PROGRAM in (top + inner))
    print("meta.err                    :", meta.get("err"))
    print("loadedAddresses             :", json.dumps(raw.get("meta", {}).get("loadedAddresses")))
    print("num static accountKeys      :", len(msg.get("accountKeys") or []))
    accts = [a.get("pubkey") if isinstance(a, dict) else a for a in (msg.get("accountKeys") or [])]
    print("RAYDIUM_V4 in accountKeys   :", RAYDIUM_V4_PROGRAM in accts)
    print("PUMP_FUN in accountKeys     :", PUMP_FUN_PROGRAM in accts)
    print("RAYDIUM_V4 in invoked       :", RAYDIUM_V4_PROGRAM in (top + inner))
    print("PUMP_FUN in invoked         :", PUMP_FUN_PROGRAM in (top + inner))
    # Instruction-level summary for the parser view (names when jsonParsed gives them).
    print("top-level ix (program:name) :")
    for ix in (msg.get("instructions") or []):
        if isinstance(ix, dict):
            parsed = ix.get("parsed")
            nm = parsed.get("type") if isinstance(parsed, dict) else None
            print(f"    {ix.get('programId')} : {nm}")
    print("inner ix (program:name)     :")
    for grp in (raw.get("meta") or {}).get("innerInstructions") or []:
        for ix in (grp.get("instructions") or []):
            if isinstance(ix, dict):
                parsed = ix.get("parsed")
                nm = parsed.get("type") if isinstance(parsed, dict) else None
                print(f"    {ix.get('programId')} : {nm}")
    pre = [b.get("mint") for b in (meta.get("preTokenBalances") or [])]
    post = [b.get("mint") for b in (meta.get("postTokenBalances") or [])]
    print("pre mints                   :", pre)
    print("post mints                  :", post)


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: python scripts/live_probe_tx.py <SIGNATURE>")
        return 2
    asyncio.run(_probe(sys.argv[1]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
