"""
paper_sniper_cli.py
===================
Operator entry point for the **local live-data paper sniper**.

Exact commands (run from the repository root)
---------------------------------------------
* Start the engine (continuous loop, Ctrl+C to stop)::

      python -m paper_sniper_cli --mode paper

* Print a one-shot status / report and exit::

      python -m paper_sniper_cli --mode paper --status

* Pause/resume controls are exposed via a small local control file
  ``<ledger>.control`` (see :func:`main`); writing ``pause`` / ``resume`` there
  is honoured on the next status tick. No network control surface is opened.

SAFETY
------
* ``--mode`` accepts only ``paper``. Any other value is rejected with a clear
  message — there is **no** live mode and no flag that could activate real
  execution.
* The engine prints a ``PAPER_ONLY`` banner at startup and asserts the boundary
  before every simulated entry.
* If the RPC genesis hash contradicts ``PAPER_SNIPER_DATA_NETWORK``, startup is
  refused (exit code 2) with the exact fix. It never reads one cluster's data
  under another cluster's label.

Bounded 24-hour observational run (manual, operator-supervised)
--------------------------------------------------------------
Prepare (mainnet data, paper execution; no signing/broadcast anywhere)::

    # 1. Tests + a short bounded smoke first (NOT the long run):
    python test_core.py
    python -m paper_sniper_cli --mode paper --status          # one-shot, exits
    python -m paper_sniper_cli --mode paper --duration 120   # 2-minute smoke

    # 2. The bounded 24-hour run (86400 s), writing a durable report:
    python -m paper_sniper_cli --mode paper --duration 86400

Safe shutdown procedure
-----------------------
* The run is bounded by ``--duration`` and also stops on ``Ctrl+C`` (SIGINT) or
  ``SIGTERM``. On stop it closes all HTTP sessions, writes the final
  ``paper_sniper_report.json``, and leaves the ledger intact on disk.
* To stop early, press ``Ctrl+C`` once and wait for
  "Paper sniper stopped." — do not kill -9 (that can skip the final report).
* Artifacts (next to the ledger): ``paper_sniper_report.json``,
  ``paper_sniper_observations.jsonl``, ``paper_sniper_rejections.jsonl``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
from typing import Any

from logging_setup import configure_logging, mute_noisy_loggers


def _build_discovery(cfg: Any) -> Any:
    """Construct the read-only discovery loop from config (or ``None``)."""
    from discovery import NewTokenDiscovery

    return NewTokenDiscovery(
        rpc_url=cfg.rpc_url,
        lookback_seconds=cfg.lookback_seconds,
    )


def _build_engine(cfg: Any) -> Any:
    """Wire the market-data adapter, risk engine, ledger, and discovery.

    The risk engine is given a read-only :class:`wallet.ChainClient` so its
    on-chain authority checks work. ``ChainClient`` performs public RPC reads
    only and holds no key material (it cannot sign or broadcast).
    """
    from analytics import RiskEngine
    from market_data import build_market_data_adapter
    from paper_sniper import PaperSniper
    from wallet import ChainClient

    market = build_market_data_adapter(
        # Label market snapshots with the cluster the data actually comes from
        # (``data_network``), NOT the execution label (``NETWORK``).
        network=cfg.data_network or cfg.network,
        dexscreener_base=cfg.dexscreener_base,
        max_stale_seconds=cfg.max_stale_seconds,
    )
    chain = ChainClient(cfg.rpc_url) if cfg.rpc_url else None
    risk = RiskEngine(chain, jupiter=None)
    discovery = _build_discovery(cfg)
    # Pass the read-only chain client to the engine so its lifecycle is owned and
    # closed deterministically on shutdown (prevents leaked HTTP pools).
    return PaperSniper(
        cfg, market_data=market, risk=risk, chain=chain, discovery=discovery
    )


def _startup_config_check(cfg: Any) -> list[str]:
    """Return advisory warnings for a suspicious config (never prints secrets).

    Checks the configured RPC host against the cluster the bot intends to READ
    data from (``data_network``), NOT the execution label (``NETWORK``). This
    keeps execution mode and data cluster separate: a mainnet RPC with
    ``PAPER_SNIPER_DATA_NETWORK=mainnet`` is correct even when ``NETWORK=devnet``
    (the execution label is irrelevant to which data we read). It never modifies
    the user's network or endpoint — it only *reports*.
    """
    from rpc_health import detect_network_mismatch

    warnings: list[str] = []
    # Compare the endpoint against the DATA cluster, not the execution label.
    data_network = getattr(cfg, "data_network", "") or cfg.network
    mismatch = detect_network_mismatch(cfg.rpc_url, data_network)
    if mismatch:
        # Reword so the message names the DATA cluster, not the execution label.
        warnings.append(
            mismatch.replace("NETWORK=", "PAPER_SNIPER_DATA_NETWORK=")
        )
    return warnings


def _print_status(engine: Any) -> None:
    """Print a human-readable status + report to stdout (JSON objects).

    Also writes the durable observational report next to the ledger so a
    ``--status`` invocation leaves a machine-readable artifact behind.
    """
    engine.write_observational_report()
    status = engine.status()
    report = engine.report()
    print(json.dumps(status, indent=2, default=str))
    print("\n--- REPORT ---")
    print(json.dumps(report, indent=2, default=str))


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Hypaspist local live-data PAPER sniper (simulated execution only)."
    )
    parser.add_argument(
        "--mode", default="paper", choices=("paper",),
        help="execution mode; only 'paper' is supported (default: paper)",
    )
    parser.add_argument(
        "--status", action="store_true",
        help="print a one-shot status/report and exit (no discovery loop)",
    )
    parser.add_argument(
        "--duration", type=float, default=None,
        help="optional: stop automatically after N seconds (useful for smoke runs)",
    )
    return parser.parse_args(argv)


async def _run(args: argparse.Namespace) -> int:
    from paper_sniper import EXECUTION_MODE, config_from_settings

    cfg = config_from_settings()
    engine = _build_engine(cfg)

    # Startup configuration check: report (never silently change) a suspicious
    # RPC-vs-network pairing, without printing tokens or the full RPC URL.
    log = logging.getLogger("paper_sniper_cli")
    for warning in _startup_config_check(cfg):
        log.warning("CONFIG CHECK: %s", warning)

    if args.status:
        await engine.start()
        _print_status(engine)
        await engine._shutdown()  # noqa: SLF001 - explicit one-shot cleanup
        return 0

    # Continuous mode: optional auto-stop for smoke runs.
    if args.duration is not None:
        async def _auto_stop() -> None:
            await asyncio.sleep(max(0.0, args.duration))
            engine.request_stop()

        asyncio.create_task(_auto_stop())

    log.info("Starting in %s mode. Press Ctrl+C to stop.", EXECUTION_MODE)
    await engine.run()
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns a process exit code."""
    args = _parse_args(argv)
    # Bind the PAPER_SNIPER ledger path into the config loader's env so
    # ``config_from_settings`` sees it consistently.
    os.environ.setdefault("PAPER_SNIPER_MODE", "paper")

    configure_logging(level=logging.INFO)
    mute_noisy_loggers()

    try:
        return asyncio.run(_run(args))
    except KeyboardInterrupt:
        print("\nInterrupted by operator. Ledger state is safe on disk.", file=sys.stderr)
        return 0
    except Exception as exc:  # noqa: BLE001 - friendly top-level failure
        # A configuration contradiction (e.g. genesis vs PAPER_SNIPER_DATA_NETWORK)
        # is surfaced plainly with the exact fix; it is a hard stop, not a warning.
        from paper_sniper import PaperSniperConfigError

        if isinstance(exc, PaperSniperConfigError):
            print(f"REFUSING TO START — configuration contradiction:\n{exc}", file=sys.stderr)
            return 2
        print(f"Paper sniper failed to start: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
