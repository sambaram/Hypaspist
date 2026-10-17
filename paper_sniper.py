"""
paper_sniper.py
===============
PHASE 8 — **LOCAL LIVE-DATA PAPER SNIPER** (simulated execution only).

What this is
------------
A local, continuously-running engine that:

1. discovers candidate tokens/pools from real Solana RPC activity
   (:mod:`discovery`),
2. prices them from real public market data (:mod:`market_data`),
3. runs the **existing** risk engine (:class:`analytics.RiskEngine`),
4. simulates buys/sells in the **existing** paper ledger
   (:class:`paper_trading.PaperTradingEngine`), and
5. reports candidates, rejections, positions, PnL, fees, slippage, and drawdown.

THE EXECUTION-MODE BOUNDARY
---------------------------
This module is ``PAPER_ONLY`` — unconditionally. It:

* imports **no** signing / broadcast API and never constructs a transaction,
* never contacts a wallet for signing,
* never asks for a private key or seed phrase,
* never activates real execution and cannot silently fall back to it.

The boundary is enforced by :func:`assert_paper_only`, which is called from
:meth:`PaperSniper.start` (pre-flight) and re-checked before every simulated
entry. It fails closed: it raises rather than degrading into any live path.

Accounting (defined here, implemented in ``paper_trading``)
-----------------------------------------------------------
* **Entry fill price** = the first *usable* market price observed **at or after**
  ``signal_time + latency`` (never the pre-signal price, never a future price).
  The configured ``slippage_bps`` + ``fee_bps`` are then applied against the
  taker by the ledger.
* **Exit fill price** = a *later* observation (never the entry price); the same
  penalties apply. A missing/stale price leaves the position **open** and is
  recorded — a position is never assumed sellable at spot.
* **PnL** = ``realized_pnl_sol`` (ledger, average-cost basis, fees+slippage
  inclusive) plus ``unrealized_pnl_sol`` (marked against the latest observation
  only when that observation is fresh and usable).
* Fees are charged **once** per side by the ledger; this module never adds its
  own fee on top.

Not claimed
-----------
* No look-ahead-free *backtest* is provided unless a provider supplies reliable
  history; instead, every observation is appended to a timestamped JSONL file
  for **future** evaluation. Synthetic test fixtures are never mixed into a
  headline performance number.
* A provider price is not proof of sellability; exits record
  ``sellability=UNKNOWN`` unless independently verified.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import os
import signal as _signal
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Final

from analytics import DECISION_PASS, RiskEngine
from config import CLUSTER_GENESIS_HASHES, settings
from discovery import (
    DiscoveredToken,
    NewTokenDiscovery,
    STATE_ELIGIBLE,
    STATE_ENRICHED,
    STATE_PAPER_SIMULATED,
    STATE_REJECTED,
    STATE_RISK_CHECKED,
)
from market_data import (
    MarketDataAdapter,
    MarketSnapshot,
    QUALITY_UNKNOWN,
)
from paper_trading import PaperTradingEngine
from rpc_health import check_rpc_cluster, detect_network_mismatch

log = logging.getLogger(__name__)

#: The one and only execution mode this module supports.
EXECUTION_MODE: Final[str] = "PAPER_ONLY"

#: Stable rejection reason codes emitted by the strategy/risk gates.
REJ_NO_PRICE: Final[str] = "NO_USABLE_PRICE"
REJ_STALE: Final[str] = "STALE_MARKET_DATA"
REJ_LOW_LIQUIDITY: Final[str] = "LIQUIDITY_BELOW_MINIMUM"
REJ_LOW_ACTIVITY: Final[str] = "ACTIVITY_BELOW_MINIMUM"
REJ_TOO_OLD: Final[str] = "TOKEN_TOO_OLD"
REJ_CONFLICT: Final[str] = "CONFLICTING_MARKET_DATA"
REJ_RISK_UNKNOWN: Final[str] = "RISK_UNKNOWN"
REJ_RISK_BLOCK: Final[str] = "RISK_BLOCKED"
REJ_MAX_POSITIONS: Final[str] = "MAX_CONCURRENT_POSITIONS"
REJ_MAX_EXPOSURE: Final[str] = "MAX_TOTAL_EXPOSURE"
REJ_DAILY_LOSS: Final[str] = "MAX_DAILY_LOSS"
REJ_COOLDOWN: Final[str] = "COOLDOWN"
REJ_IMPACT: Final[str] = "PRICE_IMPACT_TOO_HIGH"
REJ_INSUFFICIENT_BALANCE: Final[str] = "INSUFFICIENT_PAPER_BALANCE"
REJ_DUPLICATE_MINT: Final[str] = "DUPLICATE_MINT"
REJ_INVALID: Final[str] = "INVALID_CANDIDATE"

#: Sources this module must never import (signing / broadcast / custody).
_FORBIDDEN_SIGNING_SYMBOLS: Final[tuple[str, ...]] = (
    "send_transaction",
    "send_raw_transaction",
    "sendTransaction",
    "sendBundle",
    "sign_message",
    "sign_transaction",
    "Keypair",
)


class PaperSniperConfigError(RuntimeError):
    """Raised when the runtime environment contradicts the configured run.

    The only current trigger is a genesis hash that proves the RPC endpoint is a
    **different cluster** than the configured ``data_network``. Such a run would
    read one cluster's data while labelled another, so it fails loudly instead of
    proceeding with a misleading label. This never weakens any risk gate — it
    refuses to *start*, it does not loosen anything.
    """


def _finite_positive(value: Any) -> float | None:
    """Return a finite positive float or ``None`` (rejects NaN/inf/non-positive)."""
    if value is None or isinstance(value, bool):
        return None
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(f) or math.isinf(f) or f <= 0:
        return None
    return f


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
@dataclass(slots=True, frozen=True)
class PaperSniperConfig:
    """Immutable, validated configuration for one paper-sniper run.

    Built from :data:`config.settings` by :func:`config_from_settings` so the
    engine is trivially constructible with explicit values in tests.
    """

    network: str
    rpc_url: str
    ledger_path: str
    starting_balance_sol: float
    position_sol: float
    max_concurrent: int
    max_total_exposure_sol: float
    max_daily_loss_sol: float
    max_token_age_seconds: int
    min_liquidity_usd: float
    min_activity_usd: float
    max_price_impact_pct: float
    max_stale_seconds: int
    max_hold_seconds: int
    take_profit_pct: float
    stop_loss_pct: float
    cooldown_seconds: int
    discovery_poll_seconds: float
    lookback_seconds: int
    exit_poll_seconds: float
    require_safe: bool
    fee_bps: int
    slippage_bps: int
    latency_ms: int
    dexscreener_base: str
    #: Cluster the sniper READS data from (``devnet``/``mainnet``). Distinct from
    #: execution, which is always simulated. Defaults to ``network`` for
    #: backward compatibility.
    data_network: str = ""
    #: Execution mode — always ``PAPER_ONLY``; there is no live value.
    execution_mode: str = "PAPER_ONLY"
    #: Optional directory for observation/rejection JSONL logs (default: ledger dir).
    log_dir: str = ""
    #: Runtime-populated provider health verdict (``healthy``/``misconfigured``/
    #: ``unavailable``/``unknown``). Not part of equality or construction.
    provider_health: str = ""
    #: Runtime-populated advisory warning when the RPC host suggests a cluster
    #: mismatch (e.g. mainnet URL with NETWORK=devnet). Never changes the config.
    network_warning: str = ""
    #: When True (default), :meth:`PaperSniper.start` FAILS if the genesis hash
    #: observed from the RPC contradicts the configured ``data_network``. This
    #: prevents a run from silently reading one cluster's data while labelled
    #: another. Set False only in tests that deliberately exercise the mismatch.
    require_data_network_match: bool = True


def config_from_settings() -> PaperSniperConfig:
    """Build a :class:`PaperSniperConfig` from the validated global settings."""
    s = settings
    return PaperSniperConfig(
        network=s.network,
        rpc_url=s.paper_sniper_rpc_url,
        ledger_path=s.paper_sniper_ledger_path,
        starting_balance_sol=s.paper_sniper_starting_balance_sol,
        position_sol=s.paper_sniper_position_sol,
        max_concurrent=s.paper_sniper_max_concurrent,
        max_total_exposure_sol=s.paper_sniper_max_total_exposure_sol,
        max_daily_loss_sol=s.paper_sniper_max_daily_loss_sol,
        max_token_age_seconds=s.paper_sniper_max_token_age_seconds,
        min_liquidity_usd=s.paper_sniper_min_liquidity_usd,
        min_activity_usd=s.paper_sniper_min_activity_usd,
        max_price_impact_pct=s.paper_sniper_max_price_impact_pct,
        max_stale_seconds=s.paper_sniper_max_stale_seconds,
        max_hold_seconds=s.paper_sniper_max_hold_seconds,
        take_profit_pct=s.paper_sniper_take_profit_pct,
        stop_loss_pct=s.paper_sniper_stop_loss_pct,
        cooldown_seconds=s.paper_sniper_cooldown_seconds,
        discovery_poll_seconds=s.paper_sniper_discovery_poll_seconds,
        lookback_seconds=s.paper_sniper_lookback_seconds,
        exit_poll_seconds=s.paper_sniper_exit_poll_seconds,
        require_safe=s.paper_sniper_require_safe,
        fee_bps=s.paper_sniper_fee_bps,
        slippage_bps=s.paper_sniper_slippage_bps,
        latency_ms=s.paper_sniper_latency_ms,
        dexscreener_base=s.paper_sniper_dexscreener_base,
        data_network=s.paper_sniper_data_network,
        execution_mode="PAPER_ONLY",
    )


def _scan_module_source_for_signing(path: str) -> list[str]:
    """Return forbidden signing/broadcast symbols found in ``path``'s source.

    A source scan is a **belt-and-braces** check, not a proof: it complements the
    runtime assertion and the import boundary. Both must hold.
    """
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return []
    return [
        f"{sym}(" for sym in _FORBIDDEN_SIGNING_SYMBOLS
        if f"{sym}(" in text
    ]


def assert_paper_only(*, check_source: bool = True) -> None:
    """Assert the PAPER_ONLY boundary; raise :class:`AssertionError` if violated.

    Two independent checks:
    1. **Runtime** — this module and the ledger module import no signing or
       broadcast callable that could be invoked.
    2. **Source** — no forbidden signing/broadcast *call site* exists in this
       module's source or in ``paper_trading``'s source.

    Fails closed: any violation raises. There is no override.
    """
    # 1) Runtime import boundary: refuse to proceed if a signing symbol exists in
    #    our namespace. We never import these, so this should never fire.
    for sym in _FORBIDDEN_SIGNING_SYMBOLS:
        assert sym not in globals(), f"PAPER_ONLY violation: {sym!r} is in scope"
    # The paper ledger must remain reachable only via its safe public API.
    assert hasattr(PaperTradingEngine, "buy") and hasattr(PaperTradingEngine, "sell")
    assert not hasattr(PaperTradingEngine, "send_transaction")

    # 2) Source scan (defence in depth; explicitly NOT a proof of safety).
    if check_source:
        module_path = __file__
        ledger_path = PaperTradingEngine.__module__
        import sys

        ledger_file = getattr(sys.modules.get(ledger_path), "__file__", None)
        for path in filter(None, (module_path, ledger_file)):
            found = _scan_module_source_for_signing(str(path))
            assert not found, f"PAPER_ONLY violation: signing calls in {path}: {found}"


# --------------------------------------------------------------------------- #
# Decisions / records
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class CandidateRecord:
    """Full lifecycle record for one candidate (for logs / reports)."""

    mint: str
    source: str
    signature: str
    discovered_at: float
    chain_time: float | None = None
    state: str = STATE_ENRICHED
    reason: str = ""
    price_usd: float | None = None
    liquidity_usd: float | None = None
    market_quality: str = QUALITY_UNKNOWN
    risk_decision: str = "UNKNOWN"
    risk_reasons: list[str] = field(default_factory=list)
    trade_id: str = ""
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)



# --------------------------------------------------------------------------- #
# Engine
# --------------------------------------------------------------------------- #
class PaperSniper:
    """Local live-data paper sniper (SIMULATED execution only).

    Dependencies are injected so the engine is deterministic and testable:

    * ``config``          : a :class:`PaperSniperConfig`
    * ``market_data``     : a :class:`market_data.MarketDataAdapter`
    * ``risk``            : a :class:`analytics.RiskEngine` (reused, not replaced)
    * ``ledger``          : the shared :class:`paper_trading.PaperTradingEngine`
    * ``discovery``       : optional :class:`discovery.NewTokenDiscovery`

    The engine never signs, never broadcasts, and never contacts a wallet.
    """

    def __init__(
        self,
        config: PaperSniperConfig,
        *,
        market_data: MarketDataAdapter,
        risk: RiskEngine | None = None,
        chain: Any = None,
        ledger: PaperTradingEngine | None = None,
        discovery: NewTokenDiscovery | None = None,
        now_fn: Any = time.time,
    ) -> None:
        self._cfg = config
        self._md = market_data
        self._risk = risk
        #: Optional read-only :class:`wallet.ChainClient` (owned for cleanup only;
        #: the sniper never uses it to sign or broadcast). Closed in shutdown so a
        #: solana-py HTTP pool cannot leak.
        self._chain = chain
        self._ledger = ledger or PaperTradingEngine(
            config.ledger_path,
            starting_balance_sol=config.starting_balance_sol,
            fee_bps=config.fee_bps,
            slippage_bps=config.slippage_bps,
            latency_ms=config.latency_ms,
        )
        self._discovery = discovery
        self._now = now_fn

        self._paused = False
        self._stop = asyncio.Event()
        self._cooldowns: dict[str, float] = {}
        #: Rolling day bucket for the daily-loss brake.
        self._day_start = self._now()
        self._day_realized_at_start = self._ledger.realized_pnl_sol

        # Structured logs (append-only JSONL, written atomically per line).
        log_dir = config.log_dir or os.path.dirname(os.path.abspath(config.ledger_path))
        self._obs_path = os.path.join(log_dir, "paper_sniper_observations.jsonl")
        self._rej_path = os.path.join(log_dir, "paper_sniper_rejections.jsonl")
        #: Durable observational report (overwritten each tick + at shutdown).
        self._report_path = os.path.join(log_dir, "paper_sniper_report.json")
        #: Discovery-to-price latency samples (seconds), bounded.
        self._latency_samples: list[float] = []
        #: True launch-to-detection latency samples (chain_time -> detected_at),
        #: bounded; only populated when the RPC exposed ``blockTime``.
        self._launch_latency_samples: list[float] = []
        #: Wall-clock time the engine started (for report uptime).
        self._started_at = self._now()

        # Counters for the status summary. Each measures exactly one thing.
        self.stats: dict[str, int] = {
            "candidates": 0,
            "rejected": 0,
            "eligible": 0,
            "entries": 0,
            "exits": 0,
            "unfilled": 0,
            "skipped": 0,
            #: Candidate-level market-data failures (missing/stale/unknown price).
            "market_data_errors": 0,
            #: Number of times a risk audit could not be completed.
            "risk_errors": 0,
            #: Total provider errors (RPC + market-data), computed at status time.
            "provider_errors": 0,
        }
        #: Rejection tallies by stable reason code (for the observational report).
        self.rejections_by_reason: dict[str, int] = {}
        #: Candidate states tallied at finalization (for the observational report).
        self.candidates_by_source: dict[str, int] = {}

    # ------------------------------------------------------------------ #
    # Introspection
    # ------------------------------------------------------------------ #
    @property
    def paused(self) -> bool:
        return self._paused

    @property
    def ledger(self) -> PaperTradingEngine:
        """The shared paper ledger (exposed for inspection/reporting)."""
        return self._ledger

    # ------------------------------------------------------------------ #
    # Operator controls
    # ------------------------------------------------------------------ #
    def pause(self) -> None:
        """Stop opening **new** paper entries (existing positions keep managing)."""
        self._paused = True
        log.info("Paper sniper PAUSED (no new entries; exits continue).")

    def resume(self) -> None:
        """Allow new paper entries again."""
        self._paused = False
        log.info("Paper sniper RESUMED (new entries enabled).")

    def request_stop(self) -> None:
        """Signal the run loop to shut down gracefully."""
        self._stop.set()

    # ------------------------------------------------------------------ #
    # Candidate pipeline
    # ------------------------------------------------------------------ #
    async def process_candidates(
        self, candidates: list[DiscoveredToken], *, now: float | None = None
    ) -> list[CandidateRecord]:
        """Run the full lifecycle for a batch of discovered candidates.

        ``DISCOVERED -> ENRICHED -> RISK_CHECKED -> ELIGIBLE/REJECTED ->
        PAPER_SIMULATED``. Each candidate is handled independently: one failure
        never aborts the batch.
        """
        now = now if now is not None else self._now()
        records: list[CandidateRecord] = []
        for cand in candidates:
            self.stats["candidates"] += 1
            self.candidates_by_source[cand.source] = self.candidates_by_source.get(cand.source, 0) + 1
            try:
                record = await self._process_one(cand, now=now)
            except Exception as exc:  # noqa: BLE001 - isolate one candidate's failure
                log.exception("Candidate %s failed processing: %s", cand.mint[:8], exc)
                record = CandidateRecord(
                    mint=cand.mint, source=cand.source, signature=cand.signature,
                    discovered_at=cand.detected_at, chain_time=cand.chain_time,
                    state=STATE_REJECTED, reason=REJ_INVALID, note=str(exc)[:200],
                )
                self.stats["rejected"] += 1
                self._tally_reason(REJ_INVALID)
            records.append(record)
        return records


    async def _process_one(self, cand: DiscoveredToken, *, now: float) -> CandidateRecord:
        """Enrich, risk-check, gate, and (if eligible) paper-simulate one candidate."""
        record = CandidateRecord(
            mint=cand.mint, source=cand.source, signature=cand.signature,
            discovered_at=cand.detected_at, chain_time=cand.chain_time,
            state=STATE_ENRICHED,
        )

        # --- ENRICH: pull a real market snapshot -------------------------- #
        snap = await self._md.snapshot(cand.mint, now=now)
        record.price_usd = snap.price_usd
        record.liquidity_usd = snap.liquidity_usd
        record.market_quality = snap.quality
        self._log_observation(cand, snap)
        if snap.quality == QUALITY_UNKNOWN or not snap.has_price():
            # Missing provider data (not a zero price). Count as a data error and
            # reject — never fabricated, never assumed risk-free.
            self.stats["market_data_errors"] += 1
            return self._reject(record, REJ_NO_PRICE, note=",".join(snap.reasons))

        # --- RISK: reuse the existing fail-closed risk engine ------------- #
        if self._risk is not None:
            try:
                report = await self._risk.audit(cand.mint)
                record.state = STATE_RISK_CHECKED
                record.risk_decision = report.decision
                record.risk_reasons = list(report.reasons)
            except Exception as exc:  # noqa: BLE001 - audit failure is fail-closed
                record.state = STATE_RISK_CHECKED
                record.risk_decision = "UNKNOWN"
                record.risk_reasons = [f"audit_error:{type(exc).__name__}"]
                self.stats["risk_errors"] += 1
        else:
            record.risk_decision = "PASS"  # risk engine not wired (tests)

        # --- Gate: strategy rules ---------------------------------------- #
        reason = self._strategy_gate(cand, snap, record, now=now)
        if reason is not None:
            return self._reject(record, reason)

        if self._cfg.require_safe and record.risk_decision != DECISION_PASS:
            code = REJ_RISK_BLOCK if record.risk_decision == "BLOCK" else REJ_RISK_UNKNOWN
            return self._reject(record, code, note=",".join(record.risk_reasons))

        # --- ELIGIBLE: simulate the paper entry --------------------------- #
        record.state = STATE_ELIGIBLE
        self.stats["eligible"] += 1
        await self._simulate_entry(cand, snap, record, now=now)
        return record


    def _strategy_gate(
        self, cand: DiscoveredToken, snap: MarketSnapshot, record: CandidateRecord, *, now: float
    ) -> str | None:
        """Return a rejection code, or ``None`` when the candidate passes."""
        cfg = self._cfg

        # Freshness: never trade a stale observation.
        if snap.is_stale(cfg.max_stale_seconds, now=now):
            return REJ_STALE

        # Token age (from the chain time when the provider exposed it, else from
        # our own detection time — the conservative choice).
        reference = cand.chain_time if cand.chain_time is not None else cand.detected_at
        age = now - reference
        if age > cfg.max_token_age_seconds:
            return REJ_TOO_OLD

        # Liquidity / activity floors (unknown liquidity is not a pass).
        liq = _finite_positive(snap.liquidity_usd)
        if liq is None or liq < cfg.min_liquidity_usd:
            return REJ_LOW_LIQUIDITY
        activity = snap.volume_24h_usd if snap.volume_24h_usd is not None else snap.volume_1h_usd
        if cfg.min_activity_usd > 0:
            activity_f = _finite_positive(activity)
            if activity_f is None or activity_f < cfg.min_activity_usd:
                return REJ_LOW_ACTIVITY

        # A material price conflict between providers is recorded, not averaged.
        if snap.conflicts:
            return REJ_CONFLICT

        # Portfolio / risk brakes.
        if len(self._ledger.positions) >= cfg.max_concurrent:
            return REJ_MAX_POSITIONS
        if self._current_exposure_sol() + cfg.position_sol > cfg.max_total_exposure_sol:
            return REJ_MAX_EXPOSURE
        if self._daily_realized_pnl() <= -cfg.max_daily_loss_sol:
            return REJ_DAILY_LOSS
        if self._in_cooldown(cand.mint, now=now):
            return REJ_COOLDOWN

        # Estimated price impact of the configured paper size vs observed depth.
        impact = self._estimate_impact_pct(cfg.position_sol, liq, snap)
        if impact is not None and impact > cfg.max_price_impact_pct:
            record.note = f"impact≈{impact:.1f}%"
            return REJ_IMPACT

        # Balance / pause.
        if self._paused:
            return REJ_MAX_POSITIONS  # paused behaves as "no new entries"
        if self._ledger.balance_sol < cfg.position_sol:
            return REJ_INSUFFICIENT_BALANCE
        return None

    @staticmethod
    def _estimate_impact_pct(
        position_sol: float, liquidity_usd: float, snap: MarketSnapshot
    ) -> float | None:
        """Rough constant-product price-impact estimate (percent), or ``None``.

        This is an **explicit estimate, not a quote**. We only have a USD
        liquidity figure and a SOL-denominated position size, and no independent
        SOL/USD price in the snapshot, so we cannot convert exactly. We therefore
        take a deliberately coarse lower bound: treat the position's SOL size as
        if it were that many USD (1 SOL ≈ 1 USD), which *understates* the true
        trade size and therefore *understates* impact — i.e. it only ever rejects
        in extreme cases (a position comparable to pool depth). Liquidity and
        activity floors still gate every trade independently, so this is a safety
        net rather than the primary guard.
        """
        price = _finite_positive(snap.price_usd)
        if price is None or liquidity_usd <= 0:
            return None
        # Constant-product AMM: price impact ≈ trade_size / depth (small trades).
        ratio = float(position_sol) / float(liquidity_usd)
        return min(100.0, max(0.0, ratio * 100.0))

    def _in_cooldown(self, mint: str, *, now: float) -> bool:
        last = self._cooldowns.get(mint)
        if last is None:
            return False
        return (now - last) < self._cfg.cooldown_seconds

    def _current_exposure_sol(self) -> float:
        """Cost basis currently tied up in open positions (SOL)."""
        return sum(p.cost_sol for p in self._ledger.positions.values())

    def _daily_realized_pnl(self) -> float:
        """Realized PnL since the current day bucket began."""
        return self._ledger.realized_pnl_sol - self._day_realized_at_start

    def _maybe_roll_day(self, *, now: float) -> None:
        """Reset the daily-loss bucket every rolling 24h."""
        if (now - self._day_start) >= 86_400:
            self._day_start = now
            self._day_realized_at_start = self._ledger.realized_pnl_sol


    async def _simulate_entry(
        self, cand: DiscoveredToken, snap: MarketSnapshot, record: CandidateRecord, *, now: float
    ) -> None:
        """Simulate a paper buy at a *later* quote (never the pre-signal price).

        Re-observing after the configured latency approximates execution delay:
        the ledger is fed the price available at/after ``signal + latency``. If no
        usable quote can be obtained then, the order is recorded ``UNFILLED``.
        """
        assert_paper_only(check_source=False)  # re-assert before every simulated entry

        signal_time = cand.detected_at
        exec_time = signal_time + self._cfg.latency_ms / 1000.0
        # If our clock has not reached exec_time yet (live run), the observation
        # we just took is our best available quote. In replay/tests, this lets a
        # caller pre-stage the execution observation.
        exec_snap = await self._md.snapshot(cand.mint, use_cache=False, now=max(now, exec_time))
        if exec_snap.quality == QUALITY_UNKNOWN or not exec_snap.has_price():
            record.state = STATE_REJECTED
            record.reason = REJ_NO_PRICE
            record.note = "unfilled: no executable quote after latency"
            self.stats["unfilled"] += 1
            self._tally_reason(REJ_NO_PRICE)
            self._log_rejection(record)
            return

        # Persistent, restart-safe MINT-level dedupe: a mint is entered at most
        # once ever, so a migration after a launch cannot re-enter the same token
        # (the signature-scoped idempotency key below cannot catch that).
        if self._ledger.has_seen_mint(cand.mint):
            record.state = STATE_REJECTED
            record.reason = REJ_DUPLICATE_MINT
            record.note = "already entered this mint (restart-safe dedupe)"
            self._tally_reason(REJ_DUPLICATE_MINT)
            self._log_rejection(record)
            return

        # The dedupe key is derived from STABLE identifiers (source + mint +
        # discovering signature), never a process-local counter, so a restart
        # cannot re-open the same signal. The sequence only disambiguates logs.
        trade_id = f"snipe:{cand.source}:{cand.mint}:{cand.signature}"
        record.trade_id = trade_id

        exec_price = _finite_positive(exec_snap.price_usd)
        if exec_price is None:
            record.state = STATE_REJECTED
            record.reason = REJ_NO_PRICE
            record.note = "unfilled: no finite execution price"
            self.stats["unfilled"] += 1
            self._tally_reason(REJ_NO_PRICE)
            self._log_rejection(record)
            return

        fill = self._ledger.buy(
            cand.mint,
            spend_sol=self._cfg.position_sol,
            price=exec_price,
            note=f"paper_sniper:{cand.source}",
            dedupe_key=trade_id,
        )
        if fill.ok:
            record.state = STATE_PAPER_SIMULATED
            record.reason = "FILLED"
            record.price_usd = exec_snap.price_usd
            self._cooldowns[cand.mint] = now
            # Persist the mint so a later signature (e.g. a migration) for the
            # same token cannot re-enter, even across a process restart.
            self._ledger.mark_mint_seen(cand.mint, ts=now)
            self.stats["entries"] += 1
            log.info(
                "PAPER ENTRY mint=%s src=%s size=%.4f SOL price=%.8g trade_id=%s",
                cand.mint, cand.source, self._cfg.position_sol,
                exec_snap.price_usd, trade_id,
            )
        else:
            record.state = STATE_REJECTED
            record.reason = fill.note or REJ_NO_PRICE
            self.stats["unfilled"] += 1
            self._tally_reason(record.reason)
            self._log_rejection(record)

    async def manage_positions(self, *, now: float | None = None) -> list[str]:
        """Apply exit rules to open positions using *later* observations.

        Returns the list of mints closed this tick. A position with no usable
        (fresh, priced) observation is left open and **not** assumed sellable.
        """
        now = now if now is not None else self._now()
        self._maybe_roll_day(now=now)
        closed: list[str] = []
        for mint in list(self._ledger.positions.keys()):
            pos = self._ledger.positions.get(mint)
            if pos is None or pos.amount_raw <= 0:
                continue
            reason = await self._exit_reason(mint, pos.opened_at, now=now)
            if reason is None:
                continue
            snap = await self._md.snapshot(mint, use_cache=False, now=now)
            price = _finite_positive(snap.price_usd)
            fill = self._ledger.sell(
                mint, price=price, note=f"paper_sniper_exit:{reason}",
                dedupe_key=f"exit:{mint}:{reason}:{int(now)}",
            )
            if fill.ok:
                closed.append(mint)
                self.stats["exits"] += 1
                log.info(
                    "PAPER EXIT mint=%s reason=%s price=%s sellability=UNKNOWN",
                    mint, reason, price,
                )
            else:
                # Failed exit (e.g. price unavailable): position stays open.
                log.warning("Paper exit for %s did not fill: %s", mint, fill.note)
        return closed

    async def _exit_reason(
        self, mint: str, opened_at: float, *, now: float
    ) -> str | None:
        """Return an exit reason code, or ``None`` to keep the position open."""
        cfg = self._cfg
        pos = self._ledger.positions.get(mint)
        if pos is None:
            return None
        # Time-based exit.
        if opened_at and (now - opened_at) >= cfg.max_hold_seconds:
            return "MAX_HOLD"
        # Price-based exits need a fresh, usable observation.
        snap = await self._md.snapshot(mint, now=now)
        if snap.quality == QUALITY_UNKNOWN or not snap.has_price():
            return None
        if snap.is_stale(cfg.max_stale_seconds, now=now):
            return None
        avg = pos.avg_price
        if avg is None or avg <= 0:
            return None
        current = _finite_positive(snap.price_usd)
        if current is None:
            return None
        change_pct = (current / avg - 1.0) * 100.0
        if change_pct >= cfg.take_profit_pct:
            return "TAKE_PROFIT"
        if change_pct <= -cfg.stop_loss_pct:
            return "STOP_LOSS"
        return None


    # ------------------------------------------------------------------ #
    # Rejection / structured logging
    # ------------------------------------------------------------------ #
    def _tally_reason(self, reason: str) -> None:
        """Increment the stable per-reason rejection counter (report input)."""
        if reason:
            self.rejections_by_reason[reason] = self.rejections_by_reason.get(reason, 0) + 1

    def _reject(self, record: CandidateRecord, reason: str, *, note: str = "") -> CandidateRecord:
        """Mark a candidate rejected with a reason code and log it."""
        record.state = STATE_REJECTED
        record.reason = reason
        if note:
            record.note = note
        self.stats["rejected"] += 1
        self._tally_reason(reason)
        log.info(
            "Candidate REJECTED mint=%s src=%s reason=%s note=%s",
            record.mint, record.source, reason, record.note or "-",
        )
        self._log_rejection(record)
        return record

    def _append_jsonl(self, path: str, payload: dict[str, Any]) -> None:
        """Append one JSON object to a JSONL file (best-effort, never raises).

        Uses an append + flush so a crash cannot corrupt earlier lines; a single
        long-running writer owns each file (single-process model — documented in
        ``docs/LOCAL_PAPER_SNIPER.md``).
        """
        try:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(payload, default=str) + "\n")
                fh.flush()
        except OSError as exc:  # pragma: no cover - disk error must not crash the loop
            log.debug("Could not append %s: %s", path, exc)

    def _log_observation(self, cand: DiscoveredToken, snap: MarketSnapshot) -> None:
        """Record a timestamped market observation for future evaluation.

        Also records the **discovery-to-price latency**: the wall-clock gap
        between when we discovered the candidate (``cand.detected_at``) and when
        the market snapshot was assembled (``snap.fetched_at``). This is a
        measured value, not an assumption.
        """
        latency = max(0.0, float(snap.fetched_at) - float(cand.detected_at))
        self._latency_samples.append(latency)
        if len(self._latency_samples) > 5_000:
            self._latency_samples = self._latency_samples[-2_000:]
        # True launch-to-detection gap: the provider RPC ``blockTime`` of the
        # creating transaction to the moment WE first observed it. This is only
        # defined when the RPC exposed ``blockTime`` (chain_time); otherwise it is
        # None and is NEVER fabricated from our own clock.
        launch_to_detection: float | None = None
        if cand.chain_time is not None:
            launch_to_detection = max(0.0, float(cand.detected_at) - float(cand.chain_time))
            self._launch_latency_samples.append(launch_to_detection)
            if len(self._launch_latency_samples) > 5_000:
                self._launch_latency_samples = self._launch_latency_samples[-2_000:]
        self._append_jsonl(self._obs_path, {
            "ts": self._now(),
            "mint": cand.mint,
            "source": cand.source,
            "discovered_at": cand.detected_at,
            "chain_time": cand.chain_time,
            "launch_to_detection_s": launch_to_detection,
            "discovery_to_price_latency_s": latency,
            "snapshot": snap.to_dict(),
        })

    def _log_rejection(self, record: CandidateRecord) -> None:
        """Record why a candidate was rejected (reason code + context)."""
        self._append_jsonl(self._rej_path, {
            "ts": self._now(),
            "mint": record.mint,
            "source": record.source,
            "reason": record.reason,
            "note": record.note,
            "risk_decision": record.risk_decision,
            "risk_reasons": record.risk_reasons,
            "market_quality": record.market_quality,
        })

    # ------------------------------------------------------------------ #
    # Status / report
    # ------------------------------------------------------------------ #
    def status(self, *, prices: dict[str, float] | None = None) -> dict[str, Any]:
        """Return a machine-readable status summary (provider health, counts, PnL).

        ``data_network`` is the cluster the data actually came from; it is
        verified against the RPC genesis hash and **never** silently relabelled as
        the configured ``NETWORK``. Execution is always ``PAPER_ONLY``.
        """
        report = self._ledger.report(prices)
        data_network = self._cfg.data_network or self._cfg.network
        # Aggregate provider errors from the real sub-counters so status can never
        # report zero errors after RPC / market-data failures occurred.
        market_health = self._md.health() if hasattr(self._md, "health") else {}
        discovery_health = self._discovery.health() if self._discovery is not None else {}
        rpc_errors = int(discovery_health.get("rpc_errors", 0))
        market_errors = int(
            market_health.get("errors", 0)
            + market_health.get("timeouts", 0)
            + market_health.get("rate_limited", 0)
            + market_health.get("malformed", 0)
        )
        self.stats["provider_errors"] = rpc_errors + market_errors

        provider_health: dict[str, Any] = {
            "rpc": _safe_host(self._cfg.rpc_url),
            "dexscreener": _safe_host(self._cfg.dexscreener_base),
            # ``health`` is the DATA-cluster verdict (getGenesisHash vs data_network).
            "health": self._cfg.provider_health or "unknown",
            # The execution label (NETWORK) is deliberately NOT a network we verify
            # against; keep it named unambiguously.
            "execution_network": self._cfg.network,
            "configured_data_network": self._cfg.data_network or self._cfg.network,
            "data_network": data_network,
            "rpc_errors": rpc_errors,
            "market_data_errors": market_errors,
        }
        if self._cfg.network_warning:
            provider_health["warning"] = self._cfg.network_warning
        if self._discovery is not None:
            provider_health["discovery"] = discovery_health
        if market_health:
            provider_health["market_data"] = market_health
        return {
            "mode": EXECUTION_MODE,
            "execution_mode": self._cfg.execution_mode or EXECUTION_MODE,
            # Execution label and data cluster are distinct, named fields.
            "execution_network": self._cfg.network,
            "network": self._cfg.network,
            "data_network": data_network,
            "data_network_verified": self._cfg.provider_health == "healthy",
            "paused": self._paused,
            "provider": provider_health,
            "stats": dict(self.stats),
            "balance_sol": report["balance_sol"],
            "realized_pnl_sol": report["realized_pnl_sol"],
            "unrealized_pnl_sol": report["unrealized_pnl_sol"],
            "open_positions": report["open_positions"],
            "unvalued_positions": report["unvalued_positions"],
            "current_exposure_sol": self._current_exposure_sol(),
            "daily_realized_pnl_sol": self._daily_realized_pnl(),
            "ledger_recovered_from": self._ledger.recovered_from,
        }

    def report(self, *, prices: dict[str, float] | None = None) -> dict[str, Any]:
        """Return the full performance report (see module docstring for formulas).

        All PnL here is **live-data paper-trading** results (never synthetic
        fixtures and never a backtest). ``average_hold_seconds`` is derived from
        the ledger's per-exit records only when a driver supplies entry/exit
        timestamps; otherwise it is ``None`` and reported as unavailable.
        """
        prices = prices or {}
        base = self.status(prices=prices)
        ledger_report = self._ledger.report(prices)
        base.update({
            "closed_trades": ledger_report["closed_trades"],
            "wins": ledger_report["wins"],
            "losses": ledger_report["losses"],
            "win_rate": ledger_report["win_rate"],
            "average_win_sol": ledger_report["average_win_sol"],
            "average_loss_sol": ledger_report["average_loss_sol"],
            "total_fees_sol": ledger_report["total_fees_sol"],
            "drawdown_sol": ledger_report["drawdown_sol"],
            "peak_balance_sol": ledger_report["peak_balance_sol"],
            "average_hold_seconds": self._average_hold_seconds(),
            "fees_estimate_note": "fees are charged once per side inside paper_trading",
            "observations_log": self._obs_path,
            "rejections_log": self._rej_path,
            "headline": "LIVE-DATA PAPER-TRADING (simulated execution only)",
        })
        return base

    # ------------------------------------------------------------------ #
    # Durable observational report
    # ------------------------------------------------------------------ #
    def observational_report(self, *, prices: dict[str, float] | None = None) -> dict[str, Any]:
        """Build a durable, secret-free observational report.

        Contains: candidate counts, rejection reasons, provider/RPC/parse errors,
        data freshness and discovery-to-price latency, paper entries/exits/
        unfilled orders, realized/unrealized PnL, and drawdown -- plus timestamps
        and the effective (non-secret) configuration. The RPC host is redacted;
        no token, key, or full URL is ever included.
        """
        prices = prices or {}
        perf = self.report(prices=prices)
        market_health = self._md.health() if hasattr(self._md, "health") else {}
        discovery_health = self._discovery.health() if self._discovery is not None else {}
        latency = self._latency_samples
        return {
            "generated_at": self._now(),
            "started_at": self._started_at,
            "uptime_s": max(0.0, self._now() - self._started_at),
            "mode": EXECUTION_MODE,
            "execution_mode": self._cfg.execution_mode or EXECUTION_MODE,
            "cluster": {
                # Execution label (NETWORK) and data cluster are DISTINCT.
                "execution_network": self._cfg.network,
                "configured_data_network": self._cfg.data_network or self._cfg.network,
                "data_network": self._cfg.data_network or self._cfg.network,
                "data_network_verified": self._cfg.provider_health == "healthy",
                "provider_health": self._cfg.provider_health or "unknown",
                "rpc_host_redacted": _safe_host(self._cfg.rpc_url),
                "network_warning": self._cfg.network_warning or None,
            },
            "candidate_counts": {
                "candidates": self.stats["candidates"],
                "eligible": self.stats["eligible"],
                "rejected": self.stats["rejected"],
                "by_source": dict(self.candidates_by_source),
            },
            # Denominator-based discovery funnel: shows, separately, how many
            # transactions were fetched, successfully parsed, classified, and how
            # many failed on-chain. Rates make "0 candidates" interpretable.
            "discovery_funnel": {
                "signature_polls": int(discovery_health.get("signature_polls", 0)),
                "tx_fetched": int(discovery_health.get("tx_fetched", 0)),
                "tx_parsed_ok": int(discovery_health.get("tx_parsed_ok", 0)),
                "tx_malformed": int(discovery_health.get("tx_malformed", 0)),
                "tx_null": int(discovery_health.get("tx_null", 0)),
                "tx_onchain_errors": int(discovery_health.get("tx_onchain_errors", 0)),
                "tx_not_candidate": int(discovery_health.get("tx_not_candidate", 0)),
                "tx_classified": int(discovery_health.get("tx_classified", 0)),
                "tx_new_mint_events": int(discovery_health.get("tx_new_mint_events", 0)),
                "tx_inspect_errors": int(discovery_health.get("tx_inspect_errors", 0)),
                "tx_duplicate_events": int(discovery_health.get("tx_duplicate_events", 0)),
                "inspected_by_source": discovery_health.get("inspected_by_source") or {},
                "launches_by_source": discovery_health.get("launches_by_source") or {},
                "duplicates_by_source": discovery_health.get("duplicates_by_source") or {},
                "unsupported_by_source": discovery_health.get("unsupported_by_source") or {},
                "events_by_source": discovery_health.get("events_by_source") or {},
                "onchain_error_rate": discovery_health.get("onchain_error_rate"),
                "parse_ok_rate": discovery_health.get("parse_ok_rate"),
                "classification_rate": discovery_health.get("classification_rate"),
                "parser_defect": (
                    discovery_health.get("tx_new_mint_events") is not None
                    and discovery_health.get("tx_new_mint_events")
                    != discovery_health.get("tx_classified")
                ),
                "rate_limit_pauses": int(discovery_health.get("rate_limit_pauses", 0)),
                "rate_limited_now": bool(discovery_health.get("rate_limited_now", False)),
            },
            "rejection_reasons": dict(sorted(self.rejections_by_reason.items())),
            "errors": {
                "rpc_errors": int(discovery_health.get("rpc_errors", 0)),
                "rpc_permanent_errors": int(discovery_health.get("rpc_permanent_errors", 0)),
                "tx_null": int(discovery_health.get("tx_null", 0)),
                "tx_parse_errors": int(discovery_health.get("tx_parse_errors", 0)),
                "tx_inspect_errors": int(discovery_health.get("tx_inspect_errors", 0)),
                "tx_onchain_errors": int(discovery_health.get("tx_onchain_errors", 0)),
                "market_data_errors": self.stats["market_data_errors"],
                "risk_errors": self.stats["risk_errors"],
                "provider_errors_total": self.stats["provider_errors"],
            },
            "provider_health": {
                "discovery": discovery_health,
                "market_data": market_health,
            },
            "latency": {
                "launch_to_detection_s": {
                    "samples": len(self._launch_latency_samples),
                    "min_s": min(self._launch_latency_samples) if self._launch_latency_samples else None,
                    "max_s": max(self._launch_latency_samples) if self._launch_latency_samples else None,
                    "mean_s": (
                        sum(self._launch_latency_samples) / len(self._launch_latency_samples)
                        if self._launch_latency_samples else None
                    ),
                    "definition": "RPC blockTime of the creating tx -> our first observation",
                },
                "discovery_to_price_s": {
                    "samples": len(latency),
                    "min_s": min(latency) if latency else None,
                    "max_s": max(latency) if latency else None,
                    "mean_s": (sum(latency) / len(latency)) if latency else None,
                    "definition": "our first observation -> market snapshot assembled",
                },
                "modeled_execution_latency_ms": self._cfg.latency_ms,
                "max_stale_seconds": self._cfg.max_stale_seconds,
            },
            "paper_trading": {
                "balance_sol": perf["balance_sol"],
                "entries": self.stats["entries"],
                "exits": self.stats["exits"],
                "unfilled": self.stats["unfilled"],
                "open_positions": perf["open_positions"],
                "unvalued_positions": perf["unvalued_positions"],
                "realized_pnl_sol": perf["realized_pnl_sol"],
                "unrealized_pnl_sol": perf["unrealized_pnl_sol"],
                "total_fees_sol": perf["total_fees_sol"],
                "drawdown_sol": perf["drawdown_sol"],
                "peak_balance_sol": perf["peak_balance_sol"],
                "closed_trades": perf["closed_trades"],
                "win_rate": perf["win_rate"],
                "average_hold_seconds": perf["average_hold_seconds"],
            },
            "config": {
                "position_sol": self._cfg.position_sol,
                "starting_balance_sol": self._cfg.starting_balance_sol,
                "max_concurrent": self._cfg.max_concurrent,
                "max_total_exposure_sol": self._cfg.max_total_exposure_sol,
                "max_daily_loss_sol": self._cfg.max_daily_loss_sol,
                "max_token_age_seconds": self._cfg.max_token_age_seconds,
                "min_liquidity_usd": self._cfg.min_liquidity_usd,
                "min_activity_usd": self._cfg.min_activity_usd,
                "max_price_impact_pct": self._cfg.max_price_impact_pct,
                "take_profit_pct": self._cfg.take_profit_pct,
                "stop_loss_pct": self._cfg.stop_loss_pct,
                "cooldown_seconds": self._cfg.cooldown_seconds,
                "fee_bps": self._cfg.fee_bps,
                "slippage_bps": self._cfg.slippage_bps,
                "require_safe": self._cfg.require_safe,
                "discovery_poll_seconds": self._cfg.discovery_poll_seconds,
                "lookback_seconds": self._cfg.lookback_seconds,
                "exit_poll_seconds": self._cfg.exit_poll_seconds,
                "dexscreener_host": _safe_host(self._cfg.dexscreener_base),
            },
            "ledger_recovered_from": self._ledger.recovered_from,
            "note": (
                "LIVE-DATA PAPER-TRADING observation only. Not a profitability "
                "claim and not a prediction of real execution."
            ),
        }

    def write_observational_report(self, *, prices: dict[str, float] | None = None) -> str:
        """Atomically write :meth:`observational_report` to the report file.

        Best-effort: a disk error never crashes the run loop. Returns the path
        (whether or not the write succeeded).
        """
        payload = self.observational_report(prices=prices)
        try:
            tmp = f"{self._report_path}.tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, default=str)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self._report_path)
        except OSError as exc:  # pragma: no cover - disk error must not crash the loop
            log.debug("Could not write observational report %s: %s", self._report_path, exc)
        return self._report_path
    def _average_hold_seconds(self) -> float | None:
        """Mean seconds between a fill and its matching exit, when derivable."""
        holds: list[float] = []
        open_at: dict[str, float] = {}
        for fill in self._ledger.fills:
            if not fill.ok:
                continue
            if fill.side == "buy":
                open_at.setdefault(fill.mint, fill.ts)
            elif fill.side == "sell" and fill.mint in open_at:
                opened = open_at.pop(fill.mint)
                holds.append(max(0.0, fill.ts - opened))
        if not holds:
            return None
        return sum(holds) / len(holds)


    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #
    async def start(self) -> None:
        """Pre-flight the PAPER_ONLY boundary, verify the cluster, print banner."""
        assert_paper_only()
        # Advisory hostname heuristic. IMPORTANT: compare the endpoint against the
        # cluster we READ DATA from (``data_network``), never the execution label
        # (``NETWORK``). Execution mode (PAPER_ONLY) is orthogonal to data cluster,
        # so ``NETWORK=devnet`` + a mainnet endpoint + data_network=mainnet is a
        # *correct* configuration and must not warn.
        data_network = (self._cfg.data_network or self._cfg.network).lower()
        warning = detect_network_mismatch(self._cfg.rpc_url, data_network)
        if warning:
            # Reword so the message names the DATA cluster, not the execution label.
            object.__setattr__(
                self._cfg, "network_warning",
                warning.replace("NETWORK=", "PAPER_SNIPER_DATA_NETWORK="),
            )
            log.warning("RPC/data-cluster mismatch: %s", self._cfg.network_warning)
        # Authoritative, read-only cluster check (getGenesisHash).
        health = await self.check_provider_health()
        # The cluster the data ACTUALLY comes from is derived from the observed
        # genesis hash, never from the configured label alone. If it differs from
        # the expected cluster we say so plainly (the data is labelled by its
        # real cluster), and we never describe mainnet data as devnet data.
        observed_network = _network_for_genesis(health.observed_genesis) or (
            self._cfg.data_network or self._cfg.network
        )
        configured_data_network = (self._cfg.data_network or self._cfg.network).lower()
        # --- Fail closed on a genuine cluster contradiction ------------------- #
        # If the genesis hash proves the endpoint is a *different* cluster than
        # the one configured for DATA, refuse to start: proceeding would read one
        # cluster's data under a false label. This is a hard stop, never a warning
        # that could be missed, and it cannot loosen a risk gate (it only refuses).
        genesis_known = _network_for_genesis(health.observed_genesis) is not None
        if (
            self._cfg.require_data_network_match
            and genesis_known
            and observed_network.lower() != configured_data_network
        ):
            raise PaperSniperConfigError(
                "Observed genesis hash contradicts the configured data network: "
                f"endpoint genesis={health.observed_genesis} => cluster "
                f"'{observed_network}', but PAPER_SNIPER_DATA_NETWORK="
                f"'{configured_data_network}'. Refusing to run (it would read "
                f"{observed_network} data under a '{configured_data_network}' "
                "label). Fix SOLANA_RPC_URL or set PAPER_SNIPER_DATA_NETWORK to "
                "the endpoint's real cluster. Execution remains PAPER_ONLY."
            )
        # Only AFTER the contradiction check may we trust the observed label.
        object.__setattr__(self._cfg, "data_network", observed_network)
        # ``health.status`` now reflects the DATA cluster (checked in
        # ``check_provider_health`` against ``data_network``), so ``healthy``
        # means the data cluster matches what we configured to read.
        if health.status == "healthy":
            data_label = f"{observed_network} (verified via getGenesisHash)"
        elif health.status == "misconfigured":
            data_label = (
                f"{observed_network} — WARNING: differs from configured "
                f"PAPER_SNIPER_DATA_NETWORK={configured_data_network}"
            )
        else:
            data_label = f"unverified (configured {configured_data_network})"
        banner = (
            "\n"
            "======================================================\n"
            "  HYPASPIST LOCAL LIVE-DATA PAPER SNIPER\n"
            "  EXECUTION MODE : PAPER_ONLY  (no signing, no broadcast)\n"
            "  Simulated funds only. Real transactions are impossible.\n"
            "======================================================\n"
            f"  execution NETWORK  : {self._cfg.network} (execution label; irrelevant to data)\n"
            f"  configured DATA    : {configured_data_network}\n"
            f"  DATA cluster       : {data_label}\n"
            f"  rpc host (redacted): {_safe_host(self._cfg.rpc_url)}\n"
            f"  rpc cluster health : {health.status} ({health.detail})\n"
            f"  ledger             : {self._cfg.ledger_path}\n"
            f"  starting balance   : {self._cfg.starting_balance_sol:g} SOL (virtual)\n"
            f"  position size      : {self._cfg.position_sol:g} SOL (virtual)\n"
            f"  max positions      : {self._cfg.max_concurrent}\n"
            f"  max exposure       : {self._cfg.max_total_exposure_sol:g} SOL\n"
            f"  max daily loss     : {self._cfg.max_daily_loss_sol:g} SOL\n"
            f"  fee / slippage     : {self._cfg.fee_bps} bps / {self._cfg.slippage_bps} bps\n"
            f"  latency model      : {self._cfg.latency_ms} ms\n"
            "======================================================\n"
        )
        log.info("%s", banner.rstrip())
        if health.status == "misconfigured":
            # The endpoint is a DIFFERENT cluster than the data cluster we asked
            # to read. (A genuine contradiction would already have raised above;
            # this branch is defensive.) Execution stays PAPER_ONLY regardless.
            log.error(
                "RPC endpoint is a DIFFERENT cluster than the configured DATA "
                "cluster (PAPER_SNIPER_DATA_NETWORK=%s): observed genesis=%s => "
                "%s, expected=%s. Fix SOLANA_RPC_URL or PAPER_SNIPER_DATA_NETWORK. "
                "Config unchanged; execution remains PAPER_ONLY.",
                configured_data_network, health.observed_genesis, observed_network,
                health.expected_genesis,
            )
        elif health.status == "unavailable":
            log.warning(
                "RPC cluster health could not be verified (%s). Discovery may "
                "fail; check the endpoint and network connectivity.", health.detail,
            )
        if self._ledger.recovered_from:
            log.warning(
                "Ledger was recovered from a corrupt file -> %s (quarantined).",
                self._ledger.recovered_from,
            )

    async def check_provider_health(self) -> Any:
        """Read-only ``getGenesisHash`` check against the **data** cluster.

        The verdict compares the endpoint's genesis hash with the cluster we
        intend to READ DATA from (``PAPER_SNIPER_DATA_NETWORK``), NOT the
        execution label (``NETWORK``). Execution mode is PAPER_ONLY regardless of
        cluster, so ``NETWORK=devnet`` + a mainnet endpoint + data_network=mainnet
        yields ``healthy`` (the data cluster is verified), not ``misconfigured``.
        Returns the :class:`rpc_health.RpcHealth`; never raises. The verdict is
        stored on the config (``provider_health``) for :meth:`status`.
        """
        data_network = (self._cfg.data_network or self._cfg.network).lower()
        health = await check_rpc_cluster(self._cfg.rpc_url, network=data_network)
        object.__setattr__(self._cfg, "provider_health", health.status)
        return health

    async def run(self) -> None:
        """Run discovery + exit-management until :meth:`request_stop`/Ctrl+C.

        Prints a periodic status summary. Provider failures are logged and
        retried on the next tick (never a tight loop). Graceful shutdown closes
        the HTTP sessions and leaves the ledger intact on disk.
        """
        await self.start()
        stop = self._stop
        tasks: list[asyncio.Task[Any]] = []
        if self._discovery is not None:
            async def _on_candidates(cands: list[DiscoveredToken]) -> None:
                await self.process_candidates(cands)

            from discovery import run_discovery_loop

            tasks.append(asyncio.create_task(
                run_discovery_loop(
                    self._discovery, _on_candidates,
                    poll_seconds=self._cfg.discovery_poll_seconds, stop=stop,
                ),
                name="discovery",
            ))
        status_task = asyncio.create_task(self._status_loop(stop), name="status")
        tasks.append(status_task)

        # Install a Ctrl+C handler that flips the stop event (idempotent).
        try:
            loop = asyncio.get_running_loop()
            for sig_name in ("SIGINT", "SIGTERM"):
                sig = getattr(_signal, sig_name, None)
                if sig is None:
                    continue
                try:
                    loop.add_signal_handler(sig, self.request_stop)
                except (NotImplementedError, RuntimeError):  # pragma: no cover - Windows
                    pass
        except RuntimeError:  # pragma: no cover - no running loop (tests)
            pass

        try:
            await stop.wait()
        except asyncio.CancelledError:
            self.request_stop()
            raise
        finally:
            # Deterministic cleanup on EVERY exit path (stop, timeout, Ctrl+C,
            # exception): cancel the workers, await them, then close all owned
            # aiohttp/solana-py resources so nothing leaks.
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await self._shutdown()
        # Final durable report on every exit path (stop, timeout, Ctrl+C).
        self.write_observational_report()
        log.info("Paper sniper stopped. Final status: %s", json.dumps(self.status()))

    async def _status_loop(self, stop: asyncio.Event) -> None:
        """Emit a periodic summary, manage open positions, write the report."""
        while not stop.is_set():
            try:
                await self.manage_positions()
                log.info("Paper sniper status: %s", json.dumps(self.status()))
                # Durable observational report (overwritten each tick).
                self.write_observational_report()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 - keep the loop alive
                log.exception("Status/exit tick failed; continuing.")
            try:
                await asyncio.wait_for(stop.wait(), timeout=max(1.0, self._cfg.exit_poll_seconds))
            except asyncio.TimeoutError:
                continue

    async def _shutdown(self) -> None:
        """Best-effort cleanup of EVERY owned resource; keep the ledger on disk.

        Closes the market-data session, the discovery session, the risk engine's
        session, and the read-only chain client (solana-py ``AsyncClient``), each
        independently so one failure cannot prevent the others from closing. This
        is what prevents aiohttp ``Unclosed client session`` /
        ``Unclosed connector`` warnings at process exit.
        """
        closers: list[Any] = [
            getattr(self._md, "close", None),
            getattr(self._discovery, "close", None),
            getattr(self._risk, "close", None),
            getattr(self._chain, "close", None),
        ]
        for closer in closers:
            if closer is None:
                continue
            try:
                await closer()
            except Exception:  # noqa: BLE001 - shutdown must not raise
                log.debug("Shutdown closer failed", exc_info=True)


def _safe_host(url: str) -> str:
    """Return only the host portion of a URL for logs (never the query/secret)."""
    if not url:
        return ""
    without_scheme = url.split("://", 1)[-1]
    return without_scheme.split("/", 1)[0].split("?", 1)[0]


def _network_for_genesis(genesis_hash: str | None) -> str | None:
    """Map an observed genesis hash to a cluster name (``devnet``/``mainnet``)."""
    if not genesis_hash:
        return None
    for name, gh in CLUSTER_GENESIS_HASHES.items():
        if gh == genesis_hash:
            return name
    return None
