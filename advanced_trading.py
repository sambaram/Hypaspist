"""
advanced_trading.py
===================
PHASE 1 — Limit Orders, Take-Profit / Stop-Loss, and DCA engine.

Architecture
------------
A single background **poller** coroutine wakes every
``settings.limit_order_poll_seconds`` (default 2s), fetches the current price
and market cap for every token that has at least one active order, then checks
each order's trigger.

When an order fires, the *execution* (quote -> build -> **notify**) is
**enqueued onto the worker pool at HIGH priority** — identical to a manual buy
or sell — so it inherits the entire existing pipeline: the 1% fee routing, the
referral split, and the balance guards. **Nothing is signed or broadcast**: the
poller builds an unsigned transaction and notifies the user to sign it in their
own wallet.

Trigger semantics
-----------------
Each order has ``trigger_metric`` (``usd`` price or ``mcap``) and ``direction``
(``above`` / ``below``). Examples:

* Buy 0.5 SOL of TOKEN when its price drops **below** $0.0005.
* Sell 100% of TOKEN when its market cap rises **above** $2,000,000  (TP).
* Sell 100% of TOKEN when its price drops **below** $0.0002            (SL).

DCA semantics
-------------
A DCA order is a normal order with ``dca_interval_seconds`` and
``dca_remaining``. Its trigger is "now": on each poll, if enough time has
elapsed since ``updated_at`` and ``dca_remaining > 0``, it fires, decrements the
counter, and re-arms. When ``dca_remaining`` hits 0 it is marked ``filled``.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from typing import Any, Callable

from config import runtime, settings
from database import Database, LimitOrder
from trading import JupiterClient, SwapEngine, UnsignedSwap, TradeError
from wallet_link import phantom_deep_link
from worker import JobPriority, WorkerPool

log = logging.getLogger(__name__)

#: Notifier signature: ``(telegram_id, text)`` pushed to the user's chat.
NotifyFn = Callable[[int, str], Any]


@dataclass(slots=True, frozen=True)
class MarketSnapshot:
    """The price/valuation data a trigger decision is made against."""

    mint: str
    price_usd: float | None
    market_cap_usd: float | None
    liquidity_usd: float | None


class AdvancedTradingEngine:
    """Owns the limit/TP-SL/DCA poller and trigger dispatch.

    Dependencies are injected so this module has no import cycle with ``bot.py``:
    it needs the DB, the shared swap engine, the worker pool, the Jupiter client
    (for prices), and an async notifier.
    """

    def __init__(
        self,
        db: Database,
        engine: SwapEngine,
        pool: WorkerPool,
        jupiter: JupiterClient,
        notify: NotifyFn,
    ) -> None:
        self._db = db
        self._engine = engine
        self._pool = pool
        self._jupiter = jupiter
        self._notify = notify
        self._task: asyncio.Task[None] | None = None
        self._running = False
        # Per-mint price cache for the current poll cycle (avoids a fetch per order).
        self._price_cache: dict[str, MarketSnapshot] = {}
        # Orders already dispatched, to avoid double-firing between dispatch and
        # the DB status write.
        self._inflight: set[int] = set()

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #
    async def start(self) -> None:
        """Start the poller loop (idempotent)."""
        if self._running:
            return
        self._running = True
        self._task = asyncio.create_task(self._poll_loop(), name="hypaspist-limit-poller")
        log.info(
            "Advanced trading engine started (poll every %.1fs).",
            settings.limit_order_poll_seconds,
        )

    async def stop(self) -> None:
        """Stop the poller loop."""
        self._running = False
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None
        log.info("Advanced trading engine stopped.")

    # ------------------------------------------------------------------ #
    # Poll loop
    # ------------------------------------------------------------------ #
    async def _poll_loop(self) -> None:
        """Continuously evaluate every active trigger."""
        while self._running:
            started = time.monotonic()
            try:
                await self._tick()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 - the loop must survive anything
                log.exception("Advanced trading poll tick failed.")
            # Sleep the remainder of the interval (never negative).
            elapsed = time.monotonic() - started
            await asyncio.sleep(max(0.0, settings.limit_order_poll_seconds - elapsed))

    async def _tick(self) -> None:
        """One full evaluation pass over all active orders."""
        orders = await self._db.active_limit_orders()
        if not orders:
            return

        # Refresh prices for only the mints that appear in this cycle.
        self._price_cache = {}
        mints = {o.token_mint for o in orders}
        snapshots = await asyncio.gather(
            *(self._fetch_snapshot(m) for m in mints), return_exceptions=True
        )
        for mint, snap in zip(mints, snapshots):
            if isinstance(snap, MarketSnapshot):
                self._price_cache[mint] = snap

        for order in orders:
            if order.id in self._inflight:
                continue
            try:
                await self._evaluate(order)
            except Exception:  # noqa: BLE001 - one bad order must not stall the rest
                log.exception("Evaluating order %s failed.", order.id)
                try:
                    await self._db.update_limit_order_status(
                        order.id, "error", error="evaluation failed"
                    )
                except Exception:  # noqa: BLE001
                    pass

    async def _fetch_snapshot(self, mint: str) -> MarketSnapshot:
        """Fetch price/market-cap/liquidity for a mint (best-effort)."""
        try:
            info = await self._jupiter.resolve_contract_metadata(mint)
        except Exception:  # noqa: BLE001
            info = None
        if info is None:
            return MarketSnapshot(mint, None, None, None)
        return MarketSnapshot(mint, info.usd_price, info.market_cap_usd, info.liquidity_usd)

    # ------------------------------------------------------------------ #
    # Trigger evaluation
    # ------------------------------------------------------------------ #
    async def _evaluate(self, order: LimitOrder) -> None:
        """Decide whether a single order should fire, and dispatch it if so."""
        # DCA orders fire on a timer, not on a price trigger.
        if order.kind == "dca":
            await self._evaluate_dca(order)
            return

        snapshot = self._price_cache.get(order.token_mint)
        if snapshot is None:
            return  # no price data this cycle
        metric_value = (
            snapshot.price_usd if order.trigger_metric == "usd" else snapshot.market_cap_usd
        )
        if metric_value is None:
            return

        # Guard: refuse to act on a token whose liquidity vanished (rug pull).
        if snapshot.liquidity_usd is not None and snapshot.liquidity_usd < 500:
            log.warning(
                "Order %s: liquidity too low (%.0f USD); skipping.",
                order.id, snapshot.liquidity_usd,
            )
            return

        crossed = (
            metric_value >= order.trigger_value
            if order.direction == "above"
            else metric_value <= order.trigger_value
        )
        if not crossed:
            return

        log.info(
            "Order %s TRIGGERED (%s %s %.6g, metric=%.6g)",
            order.id, order.kind, order.direction, order.trigger_value, metric_value,
        )
        await self._dispatch(order, metric_value)

    async def _evaluate_dca(self, order: LimitOrder) -> None:
        """Fire a DCA order when its interval has elapsed and slices remain."""
        if order.dca_remaining <= 0:
            await self._db.update_limit_order_status(order.id, "filled")
            return
        elapsed = int(time.time()) - int(order.updated_at)
        if elapsed < order.dca_interval_seconds:
            return
        log.info("DCA order %s firing (remaining=%d).", order.id, order.dca_remaining)
        await self._dispatch(order, None, is_dca=True)


    # ------------------------------------------------------------------ #
    # Dispatch -> worker pool
    # ------------------------------------------------------------------ #
    async def _dispatch(self, order: LimitOrder, metric_value: float | None, *, is_dca: bool = False) -> None:
        """Enqueue the order's execution as a HIGH-priority worker job.

        We mark the order in-flight immediately so the next poll cannot fire it
        again before the DB status write lands. One-shot orders are marked
        ``filled`` optimistically; DCA orders keep their schedule.
        """
        self._inflight.add(order.id)

        if not is_dca:
            await self._db.update_limit_order_status(order.id, "filled")

        async def _job() -> None:
            try:
                await self._execute(order, metric_value, is_dca=is_dca)
            finally:
                self._inflight.discard(order.id)

        try:
            await self._pool.submit(_job, priority=JobPriority.HIGH, label=f"order:{order.id}")
        except Exception as exc:  # noqa: BLE001 - QueueFull or pool down
            self._inflight.discard(order.id)
            log.error("Could not enqueue order %s: %s", order.id, exc)
            await self._notify(order.telegram_id, f"Order #{order.id} could not be queued: {exc}")

    async def _execute(self, order: LimitOrder, metric_value: float | None, *, is_dca: bool) -> None:
        """Run the buy/sell that an order represents, then report + re-arm."""
        if runtime.paused:
            log.warning("Order %s suppressed: system paused.", order.id)
            return

        user = await self._db.get_user(order.telegram_id)
        if user is None or not user.public_key:
            return

        # Resolve the referral chain so the fee split rides along (Phase 5).
        referral_chain = await self._referral_wallets(order.telegram_id)

        try:
            if order.kind in ("limit_buy", "dca") and order.amount_sol > 0:
                unsigned: UnsignedSwap = await self._engine.buy(
                    user_public_key=user.public_key,
                    token_mint=order.token_mint,
                    sol_amount=order.amount_sol,
                    slippage_bps=order.slippage_bps,
                    referral_chain=referral_chain,
                )
            else:
                # limit_sell / tp / sl -> sell a percentage of the holding.
                sell_pct = order.sell_percent if order.sell_percent > 0 else 100
                unsigned = await self._engine.sell(
                    user_public_key=user.public_key,
                    token_mint=order.token_mint,
                    percent=sell_pct,
                    slippage_bps=order.slippage_bps,
                    referral_chain=referral_chain,
                )
        except TradeError as exc:
            log.warning("Order %s execution failed: %s", order.id, exc)
            await self._db.update_limit_order_status(order.id, "error", error=str(exc))
            await self._notify(order.telegram_id, f"Order #{order.id} failed\n{exc}")
            return
        except Exception as exc:  # noqa: BLE001
            log.exception("Order %s unexpected failure", order.id)
            await self._db.update_limit_order_status(order.id, "error", error=str(exc))
            await self._notify(order.telegram_id, f"Order #{order.id} hit an unexpected error.")
            return

        # MANDATORY pre-signing gate (validate + fail-closed simulation). A
        # delayed order is re-validated at execution time — market state may have
        # changed since the order was armed, so no stale/unaudited transaction is
        # ever presented.
        try:
            await self._engine.gate(unsigned)
        except Exception as exc:  # noqa: BLE001 - TxGateError (fail-closed)
            log.warning("Order %s gate rejected: %s", order.id, exc)
            await self._db.update_limit_order_status(order.id, "error", error=str(exc))
            await self._notify(
                order.telegram_id,
                f"Order #{order.id} blocked: it failed a pre-signing safety check. "
                "No funds moved.",
            )
            return

        await self._on_ready(order, unsigned, metric_value, is_dca=is_dca)

    async def _on_ready(
        self,
        order: LimitOrder,
        unsigned: UnsignedSwap,
        metric_value: float | None,
        *,
        is_dca: bool,
    ) -> None:
        """Re-arm DCA orders and push a non-custodial sign request.

        Non-custodial: the order cannot execute itself. We deliver the unsigned
        transaction (with a Phantom deep link) for the user to sign.
        """
        if is_dca:
            remaining = order.dca_remaining - 1
            if remaining > 0:
                # Re-arm: reset the interval clock (updated_at = now).
                await self._db.reschedule_dca(order.id, remaining, order.trigger_value)
            else:
                await self._db.update_limit_order_status(order.id, "filled")

        label = {
            "limit_buy": "Limit Buy",
            "limit_sell": "Limit Sell",
            "tp": "Take Profit",
            "sl": "Stop Loss",
            "dca": "DCA Buy",
        }.get(order.kind, "Order")

        metric_line = ""
        if metric_value is not None:
            unit = "USD" if order.trigger_metric == "usd" else "MC"
            metric_line = f"Trigger: `{unit} {metric_value:,.6g}`\n"

        dca_line = ""
        if is_dca:
            dca_line = f"Remaining slices: `{max(0, order.dca_remaining - 1)}`\n"

        link = phantom_deep_link(unsigned.payload_b64)
        await self._notify(
            order.telegram_id,
            f"{label} ready to sign (#{order.id})\n"
            f"Token: `{order.token_mint[:8]}`\n"
            f"{metric_line}{dca_line}"
            f"Fee ({runtime.fee_percentage * 100:g}%): `{unsigned.fee_sol:g}` SOL\n\n"
            f"Sign & broadcast: {link}\n\n"
            "Hypaspist never holds your keys.",
        )

    async def _referral_wallets(self, telegram_id: int) -> list[str]:
        """Resolve the trader's referral wallets (Phase 5 integration).

        Kept local (rather than importing the referral engine) to avoid a hard
        dependency; the DB already knows the tree.
        """
        try:
            chain_ids = await self._db.get_referral_chain(telegram_id, max_tiers=3)
            wallets: list[str] = []
            for rid in chain_ids:
                primary = await self._db.primary_wallet(rid)
                if primary is not None:
                    wallets.append(primary.public_key)
                    continue
                user = await self._db.get_user(rid)
                if user is not None:
                    wallets.append(user.public_key)
            return wallets
        except Exception:  # noqa: BLE001 - referral lookup is optional
            log.debug("Referral chain lookup failed for %s", telegram_id, exc_info=True)
            return []


# --------------------------------------------------------------------------- #
# Factory
# --------------------------------------------------------------------------- #
def build_advanced_engine(
    db: Database,
    engine: SwapEngine,
    pool: WorkerPool,
    jupiter: JupiterClient,
    notify: NotifyFn,
) -> AdvancedTradingEngine:
    """Construct the shared :class:`AdvancedTradingEngine` from settings."""
    return AdvancedTradingEngine(db, engine, pool, jupiter, notify)

