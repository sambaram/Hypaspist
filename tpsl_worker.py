"""
tpsl_worker.py
==============
Realtime automatic take-profit / stop-loss worker (the MVP's execution core).

What it does
------------
A single supervised background loop wakes every ``TP_SL_POLL_SECONDS`` (default
500 ms), reads every active :class:`database.AutoOrder`, fetches one validated
:class:`market_data.MarketSnapshot` per distinct mint, and — when a trigger has
crossed — sells **immediately** using the user's burner wallet:

1. **Claim** the order atomically (``active`` -> ``firing``) so a restart or a
   second worker instance can never double-sell the same position.
2. Sign a 100% (or the order's ``sell_percent``) sell with the burner keypair
   and broadcast it through the Jito/RPC path (``trading.execute_signed``).
3. Settle the order (``filled``/``error``) and **notify the user** with the
   signature, the exit price, and the realised PnL.

Fail-closed rules (deliberate)
------------------------------
* **Stale price** — a snapshot older than ``MAX_PRICE_STALENESS_SECONDS``, or one
  without a usable price, is never acted on. A missed exit is recoverable; an
  exit at a fabricated price is not.
* **Liquidity collapse** — a snapshot reporting < $500 of liquidity is treated as
  a rug and skipped (the order stays active so the user can act manually).
* **Insufficient balance / missing wallet** — the order is marked ``error`` with
  a precise reason and the user is told; we never partially spend.
* **Per-order concurrency guard** — an in-process ``_inflight`` set plus the DB
  claim means one order is executed at most once even under a burst.

The loop is registered on the existing :class:`supervisor.Supervisor`, so an
unexpected exception is logged, counted, and retried with backoff instead of
taking the bot down.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from typing import Any, Callable

from config import LAMPORTS_PER_SOL, runtime, settings
from database import AutoOrder, Database

log = logging.getLogger(__name__)

#: Notifier signature: ``(telegram_id, text)`` pushed to the user's chat.
NotifyFn = Callable[[int, str], Any]

#: Liquidity (USD) below which a token is considered rugged and is not traded.
MIN_LIQUIDITY_USD: float = 500.0

#: Trigger kinds this worker owns (the rest are handled elsewhere / manually).
_SELL_KINDS = frozenset({"tp", "sl", "limit_sell"})
_BUY_KINDS = frozenset({"limit_buy", "quick_buy"})


@dataclass(slots=True)
class TriggerDecision:
    """Whether an order should fire, and the reading that justified it."""

    should_fire: bool
    metric_value: float | None
    reason: str = ""


def evaluate_trigger(
    order: AutoOrder,
    *,
    price_usd: float | None,
    market_cap_usd: float | None,
    liquidity_usd: float | None,
) -> TriggerDecision:
    """Pure trigger evaluation (no I/O) — easy to unit-test exhaustively.

    Returns a :class:`TriggerDecision`; ``should_fire`` is only ``True`` when the
    order's metric has genuinely crossed AND the market data is sane. Any missing
    datum yields ``should_fire=False`` with a reason, never a guess.
    """
    metric_value = price_usd if order.trigger_metric == "usd" else market_cap_usd
    if metric_value is None:
        return TriggerDecision(False, None, f"no {order.trigger_metric} data")
    if liquidity_usd is not None and liquidity_usd < MIN_LIQUIDITY_USD:
        return TriggerDecision(
            False, metric_value, f"liquidity too low ({liquidity_usd:.0f} USD)"
        )
    if order.direction == "above":
        crossed = metric_value >= order.trigger_value
    elif order.direction == "below":
        crossed = metric_value <= order.trigger_value
    else:
        return TriggerDecision(False, metric_value, f"unknown direction {order.direction!r}")
    if not crossed:
        return TriggerDecision(False, metric_value, "trigger not crossed")
    return TriggerDecision(True, metric_value, f"{order.direction} {order.trigger_value:g}")


def realized_pnl_lamports(
    order: AutoOrder, *, exit_price_usd: float | None
) -> int | None:
    """Estimate realised PnL (lamports) from the entry/exit price snapshots.

    Only meaningful for a closing (sell) order with a recorded entry price and a
    cost basis. Returns ``None`` rather than a fabricated number when any input is
    missing — the UI then shows "unknown" instead of a wrong figure.
    """
    entry = order.entry_price_usd
    if entry is None or exit_price_usd is None or entry <= 0:
        return None
    if order.sell_percent <= 0:
        return None
    basis_lamports = int(round(order.amount_sol * LAMPORTS_PER_SOL))
    if basis_lamports <= 0:
        return None
    fraction = order.sell_percent / 100.0
    gross = basis_lamports * fraction * (exit_price_usd / entry)
    return int(round(gross - basis_lamports * fraction))


class TpSlWorker:
    """Owns the auto-TP/SL loop and the exit dispatch.

    Dependencies are injected so the module has no import cycle with ``bot.py``.
    Every network/DB call is awaited, so the Telegram event loop is never blocked:
    the loop runs as a supervised background task.
    """

    def __init__(
        self,
        db: Database,
        engine: Any,
        market: Any,
        burner: Any,
        router: Any,
        notify: NotifyFn,
        *,
        poll_seconds: float | None = None,
    ) -> None:
        self._db = db
        self._engine = engine
        self._market = market
        self._burner = burner
        self._router = router
        self._notify = notify
        self._poll_seconds = float(
            poll_seconds if poll_seconds is not None else settings.tp_sl_poll_seconds
        )
        # Orders being executed in THIS process (belt-and-braces on top of the DB
        # claim, which is the authoritative single-execution guard).
        self._inflight: set[int] = set()
        self._stopped = False
        # ---- Observability (surfaced via /admin + /health) ---- #
        self.cycles = 0
        self.evaluated = 0
        self.fired = 0
        self.skipped_stale = 0
        self.errors = 0

    # ------------------------------------------------------------------ #
    # Loop
    # ------------------------------------------------------------------ #
    async def run_forever(self) -> None:
        """The supervised loop body: poll -> evaluate -> execute -> sleep.

        Runs until cancelled. ``settings.auto_tp_sl_enabled=False`` makes the body
        return **cleanly** (the supervisor treats a clean return as "done" and
        does not restart it), which is the intended disabled behaviour.
        """
        if not settings.auto_tp_sl_enabled:
            log.info("TP/SL worker disabled by configuration (AUTO_TP_SL_ENABLED=false).")
            return
        log.info("TP/SL worker started (poll every %.2fs).", self._poll_seconds)
        while not self._stopped:
            started = time.monotonic()
            try:
                await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 - one bad cycle must not stop the worker
                self.errors += 1
                log.exception("TP/SL cycle failed; continuing.")
            elapsed = time.monotonic() - started
            # Clamp the sleep so a slow cycle cannot accumulate drift.
            await asyncio.sleep(max(0.0, self._poll_seconds - elapsed))

    def stop(self) -> None:
        """Ask the loop to exit at the next iteration boundary."""
        self._stopped = True

    async def tick(self) -> None:
        """One poll cycle: fetch prices, evaluate triggers, dispatch exits."""
        self.cycles += 1
        orders = await self._db.active_auto_orders()
        if not orders:
            return

        mints = sorted({o.token_mint for o in orders})
        # One snapshot per mint (not per order) so N orders on a mint = 1 fetch.
        snapshots: dict[str, Any] = {}
        for mint in mints:
            try:
                snapshots[mint] = await self._market.snapshot(mint, use_cache=False)
            except Exception as exc:  # noqa: BLE001 - provider failure is per-mint
                log.warning("Price fetch failed for %s: %s", mint, type(exc).__name__)

        for order in orders:
            if order.id in self._inflight:
                continue
            if runtime.paused:
                # Global emergency brake: never open/close risk while paused.
                continue
            await self._evaluate_order(order, snapshots.get(order.token_mint))

    async def _evaluate_order(self, order: AutoOrder, snapshot: Any) -> None:
        """Evaluate one order against a snapshot and dispatch if it triggered."""
        self.evaluated += 1
        if snapshot is None:
            return

        # Fail-closed staleness check: an old reading is never acted on.
        age = snapshot.age_seconds()
        if age > settings.max_price_staleness_seconds:
            self.skipped_stale += 1
            log.debug(
                "Order %s skipped: price %.1fs stale (> %ds).",
                order.id, age, settings.max_price_staleness_seconds,
            )
            return
        if not snapshot.has_price():
            return

        decision = evaluate_trigger(
            order,
            price_usd=snapshot.price_usd,
            market_cap_usd=snapshot.market_cap_usd,
            liquidity_usd=snapshot.liquidity_usd,
        )
        if not decision.should_fire:
            return

        log.info(
            "Order %s TRIGGERED (%s %s %.6g; metric=%.6g).",
            order.id, order.kind, order.direction, order.trigger_value,
            decision.metric_value or 0.0,
        )
        await self._dispatch(order, exit_price_usd=snapshot.price_usd)

    # ------------------------------------------------------------------ #
    # Dispatch
    # ------------------------------------------------------------------ #
    async def _dispatch(self, order: AutoOrder, *, exit_price_usd: float | None) -> None:
        """Claim the order and execute the exit, then settle + notify.

        The DB claim is the authoritative single-execution guard; the in-process
        set only avoids re-fetching a price for an order already being handled.
        """
        self._inflight.add(order.id)
        try:
            claimed = await self._db.claim_auto_order(order.id)
            if not claimed:
                # Another worker/instance (or a manual action) got it first.
                log.info("Order %s was already claimed; skipping.", order.id)
                return

            try:
                await self._execute(order, exit_price_usd=exit_price_usd)
                self.fired += 1
            except Exception as exc:  # noqa: BLE001 - never leave an order 'firing'
                self.errors += 1
                reason = str(exc)[:200] or type(exc).__name__
                log.error("Order %s execution failed: %s", order.id, reason)
                # Fail closed: park it as 'error' so it is visible and the user
                # can retry manually rather than the worker hammering the RPC.
                await self._db.settle_auto_order(order.id, status="error", error=reason)
                await self._notify(
                    order.telegram_id,
                    f"Auto-exit #{order.id} failed: {reason}\n"
                    "Your position is unchanged. Sell manually with /sell if needed.",
                )
        finally:
            self._inflight.discard(order.id)

    async def _execute(self, order: AutoOrder, *, exit_price_usd: float | None) -> None:
        """Sign + broadcast the order's sell, then settle and notify."""
        if order.is_buy:
            raise RuntimeError("Automatic buys are not enabled; use a manual buy.")

        percent = order.sell_percent or 100
        keypair = await self._burner.signing_keypair(order.telegram_id)
        address = await self._burner.get_address(order.telegram_id)
        if address is None:
            raise RuntimeError("No burner wallet for this account.")

        result = await self._engine.sell_direct(
            keypair=keypair,
            user_public_key=address,
            token_mint=order.token_mint,
            percent=percent,
            slippage_bps=order.slippage_bps,
            router=self._router,
        )

        pnl = realized_pnl_lamports(order, exit_price_usd=exit_price_usd)
        await self._db.settle_auto_order(
            order.id,
            status="filled",
            signature=result.signature,
            exit_price_usd=exit_price_usd,
            realized_pnl_lamports=pnl,
        )
        label = "Take-profit" if order.kind == "tp" else "Stop-loss"
        pnl_line = (
            f"Realised PnL: {pnl / LAMPORTS_PER_SOL:+.6f} SOL"
            if pnl is not None
            else "Realised PnL: unknown (no entry price recorded)"
        )
        price_line = (
            f"Exit price: ${exit_price_usd:.8f}" if exit_price_usd else "Exit price: n/a"
        )
        await self._notify(
            order.telegram_id,
            f"{label} executed — {percent}% sold\n"
            f"Token: {order.token_mint}\n"
            f"{price_line}\n"
            f"{pnl_line}\n"
            f"Signature: {result.signature}",
        )
        log.info(
            "Order %s FILLED (%s %d%%; sig=%s; pnl_lamports=%s).",
            order.id, order.kind, percent, result.signature, pnl,
        )


def build_tpsl_worker(
    db: Database,
    engine: Any,
    market: Any,
    burner: Any,
    router: Any,
    notify: NotifyFn,
) -> TpSlWorker:
    """Construct the shared :class:`TpSlWorker` from settings."""
    return TpSlWorker(db, engine, market, burner, router, notify)


__all__ = [
    "MIN_LIQUIDITY_USD",
    "TriggerDecision",
    "TpSlWorker",
    "build_tpsl_worker",
    "evaluate_trigger",
    "realized_pnl_lamports",
]
