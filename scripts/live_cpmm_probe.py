"""
scripts/live_cpmm_probe.py
==========================
Read-only probe: decode recent Raydium CPMM instruction discriminators from
jsonParsed ``data`` (base58) and correlate them with the known CPMM instruction
discriminators, to establish whether an ``initialize`` (pool-creation) decoder is
feasible and correct.

Read-only. No signing, no broadcast. Usage::

    python scripts/live_cpmm_probe.py [limit]
"""

from __future__ import annotations

import asyncio
import hashlib
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import RAYDIUM_CPMM_PROGRAM, settings  # noqa: E402
from discovery import NewTokenDiscovery  # noqa: E402

#: Anchor instruction discriminators are sha256("global:<name>")[:8].
_CPMM_IX = (
    "initialize", "initialize_with_permission", "deposit", "withdraw",
    "swap_base_input", "swap_base_output", "create_amm_config",
    "create_support_mint_associated", "close_support_mint_associated",
    "collect_excess_lamports", "update_amm_config", "disable",
    "collect_protocol_fee", "collect_fund_fee", "collect_creator_fee",
    "update_pool_status",
)
_DISC_TO_NAME = {
    tuple(hashlib.sha256(f"global:{n}".encode()).digest()[:8]): n for n in _CPMM_IX
}


def _b58_decode(s: str) -> bytes:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    num = 0
    for ch in s:
        num = num * 58 + alphabet.index(ch)
    pad = len(s) - len(s.lstrip("1"))
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    return b"\x00" * pad + body


async def _probe(limit: int) -> None:
    d = NewTokenDiscovery(rpc_url=settings.paper_sniper_rpc_url, lookback_seconds=None)
    seen: Counter[str] = Counter()
    try:
        sigs = await d._rpc(  # noqa: SLF001
            "getSignaturesForAddress",
            [RAYDIUM_CPMM_PROGRAM, {"limit": limit, "commitment": "finalized"}],
        )
        if not isinstance(sigs, list):
            print("no signatures")
            return
        for entry in sigs:
            tx = await d._rpc(  # noqa: SLF001
                "getTransaction",
                [entry["signature"], {"encoding": "jsonParsed",
                                      "maxSupportedTransactionVersion": 1,
                                      "commitment": "finalized"}],
            )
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
                name = _DISC_TO_NAME.get(tuple(raw[:8]), f"UNKNOWN:{list(raw[:8])}")
                seen[name] += 1
    finally:
        await d.close()
    print("CPMM instruction discriminators observed (live):")
    for name, n in seen.most_common():
        print(f"  {name}: {n}")


def main() -> int:
    limit = int(sys.argv[1]) if len(sys.argv) > 1 else 10
    asyncio.run(_probe(limit))
    return 0


if __name__ == "__main__":
    sys.exit(main())
