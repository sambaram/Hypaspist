"""
scripts/live_find_cpmm_initialize.py
====================================
Read-only, bounded search for a real Raydium CPMM ``initialize`` instruction
(pool creation), to confirm/deny whether an ``initialize`` decoder can be
validated against a real example.

Read-only. No signing, no broadcast. Usage::

    python scripts/live_find_cpmm_initialize.py [limit]
"""

from __future__ import annotations

import asyncio
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import RAYDIUM_CPMM_PROGRAM, settings  # noqa: E402
from discovery import NewTokenDiscovery  # noqa: E402

_INIT = tuple(hashlib.sha256(b"global:initialize").digest()[:8])


def _b58_decode(s: str) -> bytes:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    num = 0
    for ch in s:
        num = num * 58 + alphabet.index(ch)
    pad = len(s) - len(s.lstrip("1"))
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    return b"\x00" * pad + body


async def _scan(limit: int) -> None:
    d = NewTokenDiscovery(rpc_url=settings.paper_sniper_rpc_url, lookback_seconds=None)
    tried = 0
    try:
        # Walk backwards through pages of signatures looking for initialize.
        before = None
        for _page in range(4):
            params: dict = {"limit": limit, "commitment": "finalized"}
            if before:
                params["before"] = before
            sigs = await d._rpc("getSignaturesForAddress", [RAYDIUM_CPMM_PROGRAM, params])  # noqa: SLF001
            if not isinstance(sigs, list) or not sigs:
                break
            for entry in sigs:
                before = entry["signature"]
                try:
                    tx = await d._rpc(  # noqa: SLF001
                        "getTransaction",
                        [entry["signature"], {"encoding": "jsonParsed",
                                              "maxSupportedTransactionVersion": 1,
                                              "commitment": "finalized"}],
                    )
                except Exception as exc:  # noqa: BLE001 - bounded diagnostic
                    print(f"stopped after {tried} txs (RPC: {type(exc).__name__})")
                    return
                tried += 1
                if not isinstance(tx, dict):
                    continue
                msg = (tx.get("transaction") or {}).get("message") or {}
                for ix in msg.get("instructions") or []:
                    if not isinstance(ix, dict) or str(ix.get("programId")) != RAYDIUM_CPMM_PROGRAM:
                        continue
                    data = ix.get("data")
                    if not isinstance(data, str):
                        continue
                    try:
                        raw = _b58_decode(data)
                    except ValueError:
                        continue
                    disc = tuple(raw[:8])
                    if disc == _INIT:
                        print(f"FOUND initialize sig={entry['signature']} "
                              f"n_accounts={len(ix.get('accounts') or [])}")
                        return
            if tried > 400:
                break
    finally:
        await d.close()
    print(f"no initialize found after inspecting {tried} CPMM transactions")


def main() -> int:
    limit = int(sys.argv[1]) if len(sys.argv) > 1 else 100
    asyncio.run(_scan(limit))
    return 0


if __name__ == "__main__":
    sys.exit(main())
