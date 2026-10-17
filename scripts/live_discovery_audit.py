"""
scripts/live_discovery_audit.py
===============================
**Read-only, bounded** live audit of the Hypaspist discovery + market-data
pipeline against a real Solana mainnet RPC.

What it does (all read-only JSON-RPC / HTTP GET; NO signing, NO broadcast)
--------------------------------------------------------------------------
1. ``getGenesisHash`` -- verifies which cluster the configured RPC actually is,
   and reports the data cluster separately from the configured ``NETWORK`` label.
2. ``getSignaturesForAddress`` for a small, bounded sample of *real* recent
   signatures for the Pump.fun and Raydium v4 program ids.
3. ``getTransaction`` (jsonParsed) for a bounded number of those signatures and
   runs the **real** :meth:`discovery.NewTokenDiscovery._classify` parser on each,
   reporting per-signature: fetched / null / parsed / mint-or-pool identified,
   the exact evidence, and the skip reason.
4. Uses the **real** :class:`market_data.MarketDataAdapter` to price each
   identified mint from live providers, and reports whether the returned
   price/liquidity are usable and belong to the candidate mint.

Safety
------
* Reads only. Imports no signing/broadcast API and constructs no transaction.
* Never prints the RPC URL secret (host is redacted via ``rpc_health``).
* Bounded: ``--sample`` caps the signature sample; ``--max-tx`` caps fetches.

Usage (PowerShell, from the repo root)::

    python scripts/live_discovery_audit.py --sample 5 --max-tx 5
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

# Allow ``python scripts/live_discovery_audit.py`` from the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import PUMP_FUN_PROGRAM, RAYDIUM_V4_PROGRAM, settings  # noqa: E402
from discovery import NewTokenDiscovery  # noqa: E402
from market_data import MarketDataAdapter  # noqa: E402
from rpc_health import check_rpc_cluster, redact_rpc_url  # noqa: E402


def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Read-only bounded live audit of the discovery + market-data pipeline."
    )
    p.add_argument("--sample", type=int, default=5,
                   help="signatures to request per program (bounded; default 5)")
    p.add_argument("--max-tx", type=int, default=5,
                   help="max transactions to fetch/parse per program (default 5)")
    p.add_argument("--network", default=None,
                   help="override the network label used for the genesis check "
                        "(default: settings.network)")
    p.add_argument("--json", action="store_true", help="emit the full report as JSON")
    return p.parse_args()


async def _audit(args: argparse.Namespace) -> dict[str, Any]:
    network = args.network or settings.network
    rpc_url = settings.paper_sniper_rpc_url  # read-only; resolves to SOLANA_RPC_URL
    report: dict[str, Any] = {
        "rpc_host": redact_rpc_url(rpc_url),
        "configured_network": settings.network,
        "configured_data_network": settings.paper_sniper_data_network,
        "execution_mode": "PAPER_ONLY",
        "network_used_for_check": network,
        "programs": {"pumpfun": PUMP_FUN_PROGRAM, "raydium": RAYDIUM_V4_PROGRAM},
        "cluster": None,
        "per_program": {},
        "market_data": {},
    }

    # --- 1. Cluster verification (authoritative) ------------------------- #
    health = await check_rpc_cluster(rpc_url, network=network)
    report["cluster"] = health.to_dict()

    # --- 2/3. Discovery sample ------------------------------------------ #
    discovery = NewTokenDiscovery(
        rpc_url=rpc_url,
        programs=(PUMP_FUN_PROGRAM, RAYDIUM_V4_PROGRAM),
        batch=max(1, args.sample),
        lookback_seconds=None,  # sample is bounded explicitly, not by wall-clock
    )
    try:
        for label in ("pumpfun", "raydium"):
            program = PUMP_FUN_PROGRAM if label == "pumpfun" else RAYDIUM_V4_PROGRAM
            entry: dict[str, Any] = {
                "program": program,
                "signatures": [],
                "fetched": 0, "null": 0, "parsed": 0, "classified": 0,
                "onchain_errors": 0, "skipped": 0,
            }
            try:
                request = discovery.build_signatures_request(  # noqa: SLF001
                    program, batch=max(1, args.sample), rpc_id=discovery._rpc_id + 1  # noqa: SLF001
                )
                sigs = await discovery._rpc(  # noqa: SLF001 - read-only probe of real path
                    str(request["method"]), list(request["params"])
                )
            except Exception as exc:  # noqa: BLE001 - report, never crash the audit
                entry["rpc_error"] = f"{type(exc).__name__}: {exc}"
                report["per_program"][label] = entry
                continue
            if not isinstance(sigs, list):
                entry["rpc_error"] = "non-list signature response"
                report["per_program"][label] = entry
                continue

            for item in sigs[: args.max_tx]:
                await _classify_one(discovery, item, entry)
            report["per_program"][label] = entry
        report["discovery_health"] = discovery.health()
    finally:
        await discovery.close()

    # --- 4. Market data for any identified mints ------------------------ #
    await _market_data(report, network, args)
    return report


async def _classify_one(
    discovery: NewTokenDiscovery, item: Any, entry: dict[str, Any]
) -> None:
    """Fetch one signature's tx via the real path; record evidence + skip reason."""
    rec: dict[str, Any] = {}
    if not isinstance(item, dict) or not item.get("signature"):
        rec["signature"] = None
        rec["skip"] = "malformed signature entry"
        entry["signatures"].append(rec)
        entry["skipped"] += 1
        return
    sig = str(item["signature"])
    rec["signature"] = sig
    rec["slot"] = item.get("slot")
    rec["block_time"] = item.get("blockTime")
    rec["sig_err"] = item.get("err") is not None
    try:
        tx = await discovery._get_transaction(sig)  # noqa: SLF001
    except Exception as exc:  # noqa: BLE001
        rec["skip"] = f"getTransaction error: {type(exc).__name__}"
        entry["signatures"].append(rec)
        entry["skipped"] += 1
        return
    if tx is None:
        rec["fetched"] = False
        rec["skip"] = "getTransaction returned null (pruned/not found)"
        entry["null"] += 1
        entry["signatures"].append(rec)
        return
    rec["fetched"] = True
    entry["fetched"] += 1
    if not isinstance(tx, dict):
        rec["parsed"] = False
        rec["skip"] = "non-object transaction result"
        entry["signatures"].append(rec)
        return
    rec["parsed"] = True
    entry["parsed"] += 1
    meta = tx.get("meta") or {}
    rec["meta_err"] = meta.get("err") is not None
    invoked = sorted(NewTokenDiscovery._invoked_programs(tx))  # noqa: SLF001
    rec["invokes_pump"] = PUMP_FUN_PROGRAM in invoked
    rec["invokes_raydium"] = RAYDIUM_V4_PROGRAM in invoked
    pre = sorted({b.get("mint") for b in (meta.get("preTokenBalances") or []) if b.get("mint")})
    post = sorted({b.get("mint") for b in (meta.get("postTokenBalances") or []) if b.get("mint")})
    rec["pre_mints"] = pre
    rec["post_mints"] = post
    rec["new_mints"] = [m for m in post if m not in pre]
    cand = discovery._classify(tx, sig, now=0.0)  # noqa: SLF001
    if cand is not None:
        entry["classified"] += 1
        rec["classified"] = True
        rec["mint"] = cand.mint
        rec["source"] = cand.source
        rec["reason"] = cand.reason
        rec["evidence"] = (
            f"mint {cand.mint} present in postTokenBalances and absent from "
            f"preTokenBalances; programs invoked include "
            f"{'pumpfun' if cand.source == 'pumpfun' else 'raydium'}"
        )
    else:
        rec["classified"] = False
        if meta.get("err") is not None:
            rec["skip"] = "on-chain error (meta.err set)"
            entry["onchain_errors"] += 1
        elif not (rec["invokes_pump"] or rec["invokes_raydium"]):
            rec["skip"] = "did not invoke Pump.fun or Raydium v4"
            entry["skipped"] += 1
        elif not [m for m in post if m not in pre]:
            rec["skip"] = "no new mint in post-token-balances"
            entry["skipped"] += 1
        else:
            rec["skip"] = "not classified"
            entry["skipped"] += 1
    entry["signatures"].append(rec)


async def _market_data(
    report: dict[str, Any], network: str, args: argparse.Namespace
) -> None:
    """Price every classified mint with the real market-data adapter."""
    mints: list[tuple[str, str]] = []
    for label, entry in report["per_program"].items():
        for rec in entry.get("signatures", []):
            if rec.get("mint"):
                mints.append((label, rec["mint"]))
    adapter = MarketDataAdapter(
        network=network,
        dexscreener_base=settings.paper_sniper_dexscreener_base,
        max_stale_seconds=settings.paper_sniper_max_stale_seconds,
    )
    try:
        for label, mint in mints[: args.max_tx]:
            snap = await adapter.snapshot(mint)
            report["market_data"][mint] = {
                "source_program": label,
                "quality": snap.quality,
                "price_usd": snap.price_usd,
                "liquidity_usd": snap.liquidity_usd,
                "symbol": snap.symbol,
                "pool_address": snap.pool_address,
                "reasons": snap.reasons,
                "conflicts": snap.conflicts,
            }
        report["market_data_health"] = adapter.health()
    finally:
        await adapter.close()


def _print_human(report: dict[str, Any]) -> None:
    print("=" * 70)
    print("  HYPASPIST READ-ONLY LIVE DISCOVERY AUDIT")
    print("  execution mode : PAPER_ONLY (no signing, no broadcast)")
    print("=" * 70)
    print(f"  rpc host (redacted)   : {report['rpc_host']}")
    print(f"  configured NETWORK    : {report['configured_network']}")
    print(f"  configured DATA net   : {report['configured_data_network']}")
    cl = report["cluster"]
    print(f"  cluster status        : {cl['status']} ({cl['detail']})")
    print(f"  observed genesis      : {cl['observed_genesis']}")
    print(f"  expected genesis      : {cl['expected_genesis']}")
    print("-" * 70)
    for label, entry in report["per_program"].items():
        print(f"  [{label}] program {entry['program']}")
        if "rpc_error" in entry:
            print(f"    RPC ERROR: {entry['rpc_error']}")
            continue
        print(f"    fetched={entry['fetched']} null={entry['null']} parsed={entry['parsed']} "
              f"classified={entry['classified']} onchain_err={entry['onchain_errors']} "
              f"skipped={entry['skipped']}")
        for rec in entry["signatures"]:
            line = f"    - sig={str(rec.get('signature'))[:20]}... slot={rec.get('slot')}"
            if rec.get("mint"):
                line += f" => MINT {rec['mint']} ({rec['source']}/{rec['reason']})"
            else:
                line += f" => {rec.get('skip', 'no candidate')}"
            print(line)
    print("-" * 70)
    dh = report.get("discovery_health", {}) or {}
    print("  DISCOVERY FUNNEL (denominators):")
    print(f"    tx_fetched={dh.get('tx_fetched')} tx_parsed_ok={dh.get('tx_parsed_ok')} "
          f"tx_malformed={dh.get('tx_malformed')} tx_null={dh.get('tx_null')}")
    print(f"    tx_onchain_errors={dh.get('tx_onchain_errors')} "
          f"tx_not_candidate={dh.get('tx_not_candidate')} tx_classified={dh.get('tx_classified')} "
          f"tx_new_mint_events={dh.get('tx_new_mint_events')}")
    print(f"    rates: parse_ok={dh.get('parse_ok_rate')} "
          f"onchain_err={dh.get('onchain_error_rate')} classified={dh.get('classification_rate')}")
    pd = (dh.get("tx_new_mint_events") is not None
          and dh.get("tx_new_mint_events") != dh.get("tx_classified"))
    print(f"    parser_defect={pd}")
    print("-" * 70)
    md = report.get("market_data", {})
    if not md:
        print("  market data: no classified mints to price")
    for mint, snap in md.items():
        print(f"  [md] {mint} ({snap['source_program']}) quality={snap['quality']} "
              f"price={snap['price_usd']} liq={snap['liquidity_usd']} reasons={snap['reasons']}")
    print("=" * 70)


def main() -> int:
    args = _parse_args()
    report = asyncio.run(_audit(args))
    if args.json:
        print(json.dumps(report, indent=2, default=str))
    else:
        _print_human(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
