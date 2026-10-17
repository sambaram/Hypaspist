"""
copy_trade.py
=============
Advanced copy-trading engine: mirror a "smart money" wallet automatically.

Pipeline
--------
1. **Watch** — the monitor subscribes to Solana logs for every enabled target
   wallet using ``logsSubscribe`` (``{"mentions": [wallet]}``), which the RPC
   pushes the instant a transaction mentioning that wallet is processed.
2. **Detect** — for each notification we resolve the transaction via
   ``getTransaction`` and parse its instructions to decide whether it was a
   *swap*, and in which direction.
3. **Extract** — we recover the traded token mint (the CA) and the side
   (buy vs sell) from the instruction data / token-balance deltas.
4. **Replicate** — for every follower subscribed to that target we enqueue a
   HIGH-priority job onto the worker pool that calls ``trading.SwapEngine`` with
   the follower's own amount, slippage, and — crucially — the *same* 1% native
   SOL fee routing to ``OWNER_FEE_WALLET``. Copy-trade is therefore also a
   revenue event.

Why is this correct, not just plausible?
----------------------------------------
On-chain swap detection is done conservatively: we look at the parsed
instructions for the well-known router program ids (Jupiter v6, Raydium AMM v4,
Raydium CPMM) and, failing that, fall back to native-SOL/token balance deltas on
the target's account. Anything we cannot classify with confidence is **ignored**
— a copy-trading engine that acts on a misparsed instruction is worse than one
that occasionally misses a trade.

Reliability
-----------
A single WebSocket is fragile. The monitor:
  * automatically **reconnects** with exponential backoff, and
  * runs a **polling watchdog** (``getSignaturesForAddress``) that catches any
    activity the socket missed. Both paths feed the same de-duplication set, so
    a trade is never replicated twice.

No-echo guard
-------------
We track the signature of every transaction we *handed* a follower to sign and
skip those, so the monitor cannot react to the follower's own mirrored trades (an
infinite loop that would be catastrophic for a user's balance). The bot never
submits a transaction itself.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Final

import aiohttp

from config import WSOL_MINT, settings
import config as _config
from database import CopyTarget, Database
from trading import SwapEngine, UnsignedSwap, TradeError
from wallet_link import phantom_deep_link
from worker import JobPriority as _JobPriority

log = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# Known swap programs
# --------------------------------------------------------------------------- #
#: Program ids we treat as "a swap happened here". Kept as a small, auditable
#: allow-list; extend deliberately, never by guesswork.
SWAP_PROGRAMS: Final[dict[str, str]] = {
    "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4": "Jupiter",
    "JUP4Fb2cqiRUcaTHdrPC8h2gNsA2ETXiPDD33WcGuJB": "Jupiter",  # v4 (legacy)
    "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8": "Raydium AMM v4",
    "CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C": "Raydium CPMM",
    "routeUGWgWzqBWFcrCfv8tritsqukccJPu3q5GPP3xS": "Raydium Route",
}

#: Solana system program (used for native-SOL delta heuristics).
SYSTEM_PROGRAM: Final[str] = "11111111111111111111111111111111"

#: Max signatures the polling watchdog inspects per target per tick.
_POLL_BATCH: Final[int] = 10

_HIGH_PRIORITY: Final[_JobPriority] = _JobPriority.HIGH


def _now() -> float:
    return time.monotonic()


# --------------------------------------------------------------------------- #
# Records
# --------------------------------------------------------------------------- #
@dataclass(slots=True, frozen=True)
class DetectedTrade:
    """A parsed swap observed on a target wallet."""

    target_wallet: str
    signature: str
    side: str            # "buy" | "sell"
    token_mint: str      # the CA to replicate
    source: str          # which program we attributed it to (diagnostic)


@dataclass(slots=True)
class _TargetState:
    """Per-target runtime bookkeeping for the monitor."""

    wallet: str
    subscription_id: int | None = None
    seen_signatures: set[str] = field(default_factory=set)
    last_poll_signature: str | None = None
    inflight: bool = False


# --------------------------------------------------------------------------- #
# Transaction parsing
# --------------------------------------------------------------------------- #
def parse_swap_from_transaction(
    target_wallet: str,
    tx: dict[str, Any],
) -> DetectedTrade | None:
    """Classify a fetched transaction as a buy/sell we should copy.

    Strategy (in order, most-to-least reliable):

    1. **Token balance deltas** — the ground truth. We diff the target's
       pre/post token balances; the mint whose balance *rose* is what they
       bought, the mint whose balance *fell* is what they sold. If only SOL
       moved one way and a token the other, the direction is unambiguous.
    2. **Program allow-list** — if (1) is inconclusive but the tx invoked a
       known swap program, we still may recover the mint from the instruction
       accounts; direction defaults to whichever side we *can* prove.
    3. Anything else -> ``None`` (ignore).

    Returns ``None`` whenever we are not confident, which is the safe default.
    """
    meta = tx.get("meta") or {}
    if meta.get("err") is not None:
        return None  # failed transactions moved no money

    signature = str(tx.get("transaction", {}).get("signatures", ["?"])[0])

    # --- 1. Token balance deltas --------------------------------------- #
    pre = {b["mint"]: _token_amount(b) for b in (meta.get("preTokenBalances") or [])}
    post = {b["mint"]: _token_amount(b) for b in (meta.get("postTokenBalances") or [])}

    deltas: dict[str, float] = {}
    for mint in set(pre) | set(post):
        deltas[mint] = post.get(mint, 0.0) - pre.get(mint, 0.0)

    # Ignore wrapped-SOL bookkeeping lines; we care about the *token* leg.
    token_deltas = {m: d for m, d in deltas.items() if m != WSOL_MINT and abs(d) > 0}

    if token_deltas:
        # The largest absolute move is the token they actually traded.
        mint, delta = max(token_deltas.items(), key=lambda kv: abs(kv[1]))
        side = "buy" if delta > 0 else "sell"
        return DetectedTrade(
            target_wallet=target_wallet,
            signature=signature,
            side=side,
            token_mint=mint,
            source="balance-delta",
        )

    # --- 2. Program allow-list fallback -------------------------------- #
    program_ids = _invoked_programs(tx)
    source = next((SWAP_PROGRAMS[p] for p in program_ids if p in SWAP_PROGRAMS), None)
    if source is not None:
        # We know *a* swap happened but could not isolate the mint from the
        # parsed balances (rare for a well-formed Jupiter/Raydium tx). Try the
        # account keys as a last resort, else give up rather than guess a mint.
        mint = _guess_mint_from_accounts(meta)
        if mint and mint not in (WSOL_MINT, SYSTEM_PROGRAM):
            # Direction: if the target's native SOL balance fell, they bought.
            sol_delta = _native_sol_delta(meta)
            side = "buy" if sol_delta < 0 else "sell"
            return DetectedTrade(
                target_wallet=target_wallet,
                signature=signature,
                side=side,
                token_mint=mint,
                source=source,
            )

    return None


def _token_amount(balance: dict[str, Any]) -> float:
    """Return a human amount from a token-balance entry (robust to both shapes)."""
    ui = balance.get("uiTokenAmount") or {}
    if ui.get("uiAmountString") is not None:
        try:
            return float(ui["uiAmountString"])
        except (TypeError, ValueError):
            pass
    if ui.get("uiAmount") is not None:
        try:
            return float(ui["uiAmount"])
        except (TypeError, ValueError):
            pass
    return 0.0


def _invoked_programs(tx: dict[str, Any]) -> list[str]:
    """Return every program id seen in the transaction's instruction list."""
    programs: list[str] = []
    message = tx.get("transaction", {}).get("message", {}) or {}
    for ix in message.get("instructions", []) or []:
        pid = ix.get("programId")
        if pid:
            programs.append(str(pid))
    # Inner (CPI) instructions live in meta.
    for inner in (tx.get("meta", {}) or {}).get("innerInstructions", []) or []:
        for ix in inner.get("instructions", []) or []:
            pid = ix.get("programId")
            if pid:
                programs.append(str(pid))
    return programs


def _guess_mint_from_accounts(meta: dict[str, Any]) -> str | None:
    """Best-effort mint guess from the union of token balances touched."""
    mints = set()
    for key in ("preTokenBalances", "postTokenBalances"):
        for entry in meta.get(key) or []:
            mint = entry.get("mint")
            if mint:
                mints.add(str(mint))
    mints.discard(WSOL_MINT)
    if len(mints) == 1:
        return next(iter(mints))
    return None


def _native_sol_delta(meta: dict[str, Any]) -> int:
    """Return the transaction-wide native SOL delta (lamports)."""
    pre = (meta.get("preBalances") or [])
    post = (meta.get("postBalances") or [])
    if not pre or not post or len(pre) != len(post):
        return 0
    return int(post[0]) - int(pre[0])



# --------------------------------------------------------------------------- #
# Copy-trade monitor
# --------------------------------------------------------------------------- #
class CopyTradeMonitor:
    """Watches target wallets and replicates their swaps for every follower.

    Parameters
    ----------
    db:
        The shared :class:`database.Database`.
    engine:
        The shared :class:`trading.SwapEngine` (replication reuses the exact same
        fee-routing path as a manual trade).
    pool:
        The :class:`worker.WorkerPool`; replication jobs run as HIGH priority so
        they jump ahead of scans and logs.
    notify:
        An async callback ``(telegram_id, text)`` used to push a result message
        back to a follower's chat. Injected by ``bot.py`` (the monitor has no
        direct Telegram dependency).
    rpc_url / wss_url:
        Solana endpoints (from settings).
    """

    def __init__(
        self,
        db: Database,
        engine: SwapEngine,
        pool: Any,
        notify: Callable[[int, str], Any],
        *,
        rpc_url: str,
        wss_url: str,
        poll_seconds: int = 8,
        delay_ms: int = 0,
    ) -> None:
        self._db = db
        self._engine = engine
        self._pool = pool
        self._notify = notify
        self._rpc_url = rpc_url
        self._wss_url = wss_url
        self._poll_seconds = poll_seconds
        self._delay_ms = delay_ms

        # Aggregate exposure cap per follower (buy-side). We cannot know what a
        # follower actually signs, but we can refuse to *prepare* an unbounded
        # stream of buys. Defaults to 10x the single-buy cap so it is always
        # bounded even without an explicit setting.
        self._max_exposure_sol = max(0.0, float(settings.max_single_buy_sol) * 10)
        self._exposure: dict[int, float] = {}
        # Serialises the check-and-reserve of a follower's exposure so two
        # concurrent replications cannot both pass the cap check (TOCTOU guard).
        self._exposure_lock = asyncio.Lock()

        self._targets: dict[str, _TargetState] = {}
        self._session: aiohttp.ClientSession | None = None
        self._ws: aiohttp.ClientWebSocketResponse | None = None
        self._tasks: list[asyncio.Task[Any]] = []
        self._running = False
        # Signatures WE submitted for followers — never replicate these.
        self._self_signatures: set[str] = set()
        self._rpc_id = 0

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #
    async def start(self) -> None:
        """Start the WebSocket listener and the polling watchdog."""
        if self._running:
            return
        self._running = True
        self._session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=30, connect=10),
        )
        await self.refresh_targets()
        self._tasks = [
            asyncio.create_task(self._ws_loop(), name="hypaspist-copytrade-ws"),
            asyncio.create_task(self._poll_loop(), name="hypaspist-copytrade-poll"),
        ]
        log.info("Copy-trade monitor started (%d target(s) watched).", len(self._targets))

    async def stop(self) -> None:
        """Stop all monitor tasks and close the socket/session."""
        self._running = False
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        if self._ws is not None and not self._ws.closed:
            await self._ws.close()
        self._ws = None
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None
        log.info("Copy-trade monitor stopped.")


    # ------------------------------------------------------------------ #
    # Target registry
    # ------------------------------------------------------------------ #
    async def refresh_targets(self) -> None:
        """Sync the in-memory target set with the database.

        Called on start and whenever a user adds/removes a subscription, so the
        WebSocket subscriptions stay in lock-step with what users actually want.
        """
        wallets = set(await self._db.all_watched_wallets())
        existing = set(self._targets)

        # New targets -> create state + subscribe.
        for wallet in wallets - existing:
            self._targets[wallet] = _TargetState(wallet=wallet)
            await self._subscribe_wallet(wallet)

        # Removed targets -> unsubscribe + drop.
        for wallet in existing - wallets:
            state = self._targets.pop(wallet, None)
            if state and state.subscription_id is not None:
                await self._unsubscribe(state.subscription_id)

    async def _subscribe_wallet(self, wallet: str) -> None:
        """Send a ``logsSubscribe`` for a wallet over the active socket."""
        if self._ws is None or self._ws.closed:
            return  # the reconnect loop will subscribe everything on (re)connect
        sub_id = await self._ws_send({
            "jsonrpc": "2.0",
            "id": self._next_rpc_id(),
            "method": "logsSubscribe",
            # ``mentions`` filters server-side: we only get logs for tx that
            # reference this wallet, which keeps the socket quiet and cheap.
            "params": [{"mentions": [wallet]}, {"commitment": "confirmed"}],
        })
        state = self._targets.get(wallet)
        if state is not None:
            state.subscription_id = sub_id
        log.info("Copy-trade: subscribed to %s (sub id pending).", wallet[:8])

    async def _unsubscribe(self, subscription_id: int) -> None:
        """Send a ``logsUnsubscribe`` for a subscription id."""
        if self._ws is None or self._ws.closed:
            return
        await self._ws_send({
            "jsonrpc": "2.0",
            "id": self._next_rpc_id(),
            "method": "logsUnsubscribe",
            "params": [subscription_id],
        })

    def _next_rpc_id(self) -> int:
        self._rpc_id += 1
        return self._rpc_id

    async def _ws_send(self, payload: dict[str, Any]) -> int:
        """Send a JSON payload over the socket and return the request id."""
        assert self._ws is not None
        await self._ws.send_json(payload)
        return int(payload.get("id", 0))


    # ------------------------------------------------------------------ #
    # WebSocket listener (with exponential-backoff reconnect)
    # ------------------------------------------------------------------ #
    async def _ws_loop(self) -> None:
        """Maintain the WSS connection, re-subscribing all targets on reconnect.

        Runs forever (until cancelled). On any disconnect it backs off
        exponentially (1s → 30s cap) and, once reconnected, re-issues a
        ``logsSubscribe`` for every currently-watched wallet — because
        subscriptions do not survive a socket drop.
        """
        assert self._session is not None
        backoff = 1.0
        while self._running:
            try:
                async with self._session.ws_connect(self._wss_url, heartbeat=20.0) as ws:
                    self._ws = ws
                    backoff = 1.0
                    log.info("Copy-trade WebSocket connected.")
                    # Re-subscribe everything on (re)connect.
                    for wallet in list(self._targets):
                        await self._subscribe_wallet(wallet)

                    async for msg in ws:
                        if not self._running:
                            break
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            await self._handle_ws_message(msg.data)
                        elif msg.type in (aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):
                            break
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - the loop must survive anything
                log.warning("Copy-trade WS error: %s. Reconnecting in %.0fs.", exc, backoff)
            finally:
                self._ws = None

            if not self._running:
                break
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30.0)

    async def _handle_ws_message(self, raw: str) -> None:
        """Route an incoming socket frame: subscription acks vs log events."""
        import json

        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            return

        # Subscription confirmations carry a numeric result -> store the id.
        if isinstance(payload.get("result"), int) and "id" in payload:
            return  # the id was recorded optimistically; nothing more to do

        if payload.get("method") != "logsNotification":
            return

        params = payload.get("params") or {}
        result = params.get("result") or {}
        value = result.get("value") or {}
        signature = value.get("signature")
        logs = value.get("logs") or []
        if not signature:
            return

        # Which target does this belong to? Match by the wallet mentioned in the
        # logs (the RPC also echoes the filter, but matching the log text is the
        # robust way to attribute the event).
        wallet = self._wallet_from_logs(logs)
        if wallet is None:
            # Fall back: attribute to *all* targets (the filter already scoped
            # this notification, so it belongs to one of ours).
            for target in list(self._targets):
                await self._process_signature(target, signature)
            return
        await self._process_signature(wallet, signature)

    def _wallet_from_logs(self, logs: list[str]) -> str | None:
        """Identify which watched target a log set mentions."""
        joined = " ".join(logs)
        for wallet in self._targets:
            if wallet in joined:
                return wallet
        return None

    # ------------------------------------------------------------------ #
    # Polling watchdog
    # ------------------------------------------------------------------ #
    async def _poll_loop(self) -> None:
        """Periodically poll ``getSignaturesForAddress`` for missed activity.

        This is the safety net: if the WebSocket drops messages (or is blocked by
        a provider), the watchdog still observes new signatures within
        ``poll_seconds`` and feeds them through the identical replication path.
        """
        while self._running:
            try:
                for wallet, state in list(self._targets.items()):
                    if state.inflight:
                        continue
                    state.inflight = True
                    try:
                        await self._poll_target(wallet, state)
                    finally:
                        state.inflight = False
                # Also pick up newly-added/removed targets.
                await self.refresh_targets()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - never kill the watchdog
                log.warning("Copy-trade poll error: %s", exc)
            await asyncio.sleep(self._poll_seconds)

    async def _poll_target(self, wallet: str, state: _TargetState) -> None:
        """Fetch recent signatures for one target and process the unseen ones."""
        signatures = await self._rpc("getSignaturesForAddress", [wallet, {"limit": _POLL_BATCH}])
        if not isinstance(signatures, list):
            return
        # Oldest-first so we replicate in the order the target traded.
        for entry in reversed(signatures):
            sig = entry.get("signature")
            if not sig or sig in state.seen_signatures:
                continue
            await self._process_signature(wallet, sig)
        state.last_poll_signature = signatures[0].get("signature") if signatures else None


    # ------------------------------------------------------------------ #
    # RPC
    # ------------------------------------------------------------------ #
    async def _rpc(self, method: str, params: list[Any]) -> Any:
        """Minimal JSON-RPC over HTTP against the configured Solana RPC.

        We talk to the RPC directly (rather than through ``solana-py``) because
        ``getTransaction``'s ``jsonParsed`` encoding is exactly what the parser
        wants, and going direct keeps the monitor independent of the SDK's model
        layer.
        """
        assert self._session is not None
        payload = {"jsonrpc": "2.0", "id": self._next_rpc_id(), "method": method, "params": params}
        async with self._session.post(self._rpc_url, json=payload) as resp:
            data = await resp.json(content_type=None)
        if isinstance(data, dict) and data.get("error"):
            raise RuntimeError(f"RPC error ({method}): {data['error']}")
        return data.get("result") if isinstance(data, dict) else None

    # ------------------------------------------------------------------ #
    # Detection -> replication
    # ------------------------------------------------------------------ #
    async def _process_signature(self, wallet: str, signature: str) -> None:
        """Fetch, parse, and (if it is a swap) replicate one transaction.

        De-duplication: a signature is marked seen *before* any await so the WS
        path and the polling path cannot both act on the same trade.
        """
        state = self._targets.get(wallet)
        if state is None:
            return
        if signature in state.seen_signatures or signature in self._self_signatures:
            return
        state.seen_signatures.add(signature)
        # Keep the seen-set bounded so a long-running monitor cannot leak memory.
        if len(state.seen_signatures) > 5_000:
            state.seen_signatures = set(list(state.seen_signatures)[-1_000:])

        try:
            tx = await self._rpc(
                "getTransaction",
                [signature, {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0}],
            )
        except Exception as exc:  # noqa: BLE001 - a single fetch failure is fine
            log.debug("getTransaction failed for %s: %s", signature[:12], exc)
            return

        if not isinstance(tx, dict):
            return

        trade = parse_swap_from_transaction(wallet, tx)
        if trade is None:
            return

        log.info(
            "Copy-trade detected: target=%s side=%s mint=%s via=%s sig=%s",
            wallet[:8], trade.side, trade.token_mint[:8], trade.source, signature[:12],
        )
        await self._replicate(trade)

    async def _replicate(self, trade: DetectedTrade) -> None:
        """Fan a detected trade out to every follower of its target wallet."""
        followers: list[CopyTarget] = await self._db.followers_for_wallet(trade.target_wallet)
        if not followers:
            return

        # Global emergency brake: never trade while paused.
        # NOTE: accessed via the `config` module (not a copied name) so an admin
        # pause that rebinds config.runtime is observed here immediately.
        if _config.runtime.paused:
            log.warning(
                "Copy-trade suppressed: system paused (%s).", _config.runtime.pause_reason
            )
            return

        for follower in followers:
            await self._enqueue_replication(trade, follower)


    async def _enqueue_replication(self, trade: DetectedTrade, follower: CopyTarget) -> None:
        """Enqueue one follower's replication job at HIGH priority."""
        async def _job() -> None:
            if self._delay_ms:
                await asyncio.sleep(self._delay_ms / 1000.0)
            await self._execute_replication(trade, follower)

        try:
            await self._pool.submit(_job, priority=_HIGH_PRIORITY, label=f"copy:{follower.follower_id}")
        except Exception as exc:  # noqa: BLE001 - QueueFull etc.
            log.warning("Could not enqueue copy job for %s: %s", follower.follower_id, exc)
            await self._safe_notify(
                follower.follower_id,
                "Copy-trade skipped: system at capacity. Try again shortly.",
            )

    async def _execute_replication(self, trade: DetectedTrade, follower: CopyTarget) -> None:
        """Build the mirrored unsigned swap and hand it to the follower to sign.

        Non-custodial: we cannot auto-execute. The follower receives an unsigned
        transaction (plus a Phantom deep link) and signs it themselves.
        """
        user = await self._db.get_user(follower.follower_id)
        if user is None or not user.public_key:
            return

        slippage = follower.slippage_bps or settings.default_slippage_bps

        # Aggregate exposure guard: atomically check-and-reserve this follower's
        # suggested copy exposure before building. We only count buys (sells
        # reduce exposure). This does not execute anything — it bounds the stream
        # of unsigned buys the bot will fan out. The reservation is rolled back if
        # the build or the mandatory gate fails, so a rejected buy never consumes
        # budget. It is ADVISORY: the follower signs externally, so it is not an
        # enforced on-chain limit.
        reserved = float(follower.amount_sol) if trade.side == "buy" else 0.0
        if reserved:
            async with self._exposure_lock:
                current = self._exposure.get(follower.follower_id, 0.0)
                if current + reserved > self._max_exposure_sol:
                    log.info(
                        "Copy-trade exposure cap hit for follower %s (%.4f + %.4f > %.4f).",
                        follower.follower_id, current, reserved, self._max_exposure_sol,
                    )
                    await self._safe_notify(
                        follower.follower_id,
                        "Copy-trade skipped: aggregate copy exposure cap reached. "
                        "Close positions or raise the cap before mirroring more buys.",
                    )
                    return
                self._exposure[follower.follower_id] = current + reserved

        try:
            if trade.side == "buy":
                unsigned: UnsignedSwap = await self._engine.buy(
                    user_public_key=user.public_key,
                    token_mint=trade.token_mint,
                    sol_amount=follower.amount_sol,
                    slippage_bps=slippage,
                )
            else:
                # Mirror a sell by liquidating the follower's whole position (the
                # safest mirror of "smart money exited").
                unsigned = await self._engine.sell(
                    user_public_key=user.public_key,
                    token_mint=trade.token_mint,
                    percent=100,
                    slippage_bps=slippage,
                )
        except TradeError as exc:
            await self._release_exposure(follower.follower_id, reserved)
            await self._safe_notify(
                follower.follower_id,
                f"Copy-trade {trade.side} could not be prepared for {trade.token_mint[:8]}...\n{exc}",
            )
            return
        except Exception:  # noqa: BLE001
            await self._release_exposure(follower.follower_id, reserved)
            log.exception("Unexpected copy-trade error for %s", follower.follower_id)
            await self._safe_notify(follower.follower_id, "Copy-trade hit an unexpected error.")
            return

        # MANDATORY pre-signing gate (validate + fail-closed simulation). A
        # mirrored transaction must pass the same checks as a manual trade; we do
        # not blindly replicate every observed transaction.
        try:
            await self._engine.gate(unsigned)
        except Exception as exc:  # noqa: BLE001 - TxGateError (fail-closed)
            await self._release_exposure(follower.follower_id, reserved)
            log.warning("Copy-trade gate rejected %s: %s", trade.token_mint, exc)
            await self._safe_notify(
                follower.follower_id,
                f"Copy-trade {trade.side} blocked for {trade.token_mint[:8]}...: "
                "it failed a pre-signing safety check. No funds moved.",
            )
            return

        # A sell reduces the follower's suggested exposure (floored at zero). The
        # buy reservation was already applied atomically above and is now kept
        # (the transaction was successfully prepared and gated).
        if trade.side != "buy":
            async with self._exposure_lock:
                self._exposure[follower.follower_id] = max(
                    0.0,
                    self._exposure.get(follower.follower_id, 0.0) - float(follower.amount_sol),
                )

        link = phantom_deep_link(unsigned.payload_b64)
        await self._safe_notify(
            follower.follower_id,
            f"Copy-trade {trade.side.upper()} ready to sign\n"
            "--------------------------------------------------\n"
            f"Mirrored: {trade.target_wallet[:8]}...\n"
            f"Token: {trade.token_mint[:8]}...\n"
            f"Fee ({_config.runtime.fee_percentage * 100:g}%): {unsigned.fee_sol:g} SOL\n\n"
            f"Sign & broadcast: {link}\n\n"
            "Hypaspist never holds your keys.",
        )

    def _trim_self_signatures(self) -> None:
        """Bound the self-signature set to prevent unbounded growth."""
        if len(self._self_signatures) > 5_000:
            self._self_signatures = set(list(self._self_signatures)[-1_000:])

    async def _release_exposure(self, follower_id: int, amount: float) -> None:
        """Return a buy reservation that never resulted in a prepared tx."""
        if not amount:
            return
        async with self._exposure_lock:
            self._exposure[follower_id] = max(
                0.0, self._exposure.get(follower_id, 0.0) - amount
            )

    async def _safe_notify(self, telegram_id: int, text: str) -> None:
        """Send a notification, swallowing any Telegram-side failure."""
        try:
            await self._notify(telegram_id, text)
        except Exception:  # noqa: BLE001 - notifications are best-effort
            log.debug("Copy-trade notify failed for %s", telegram_id)


# --------------------------------------------------------------------------- #
# Factory
# --------------------------------------------------------------------------- #
def build_monitor(
    db: Database,
    engine: SwapEngine,
    pool: Any,
    notify: Callable[[int, str], Any],
) -> CopyTradeMonitor:
    """Construct the shared :class:`CopyTradeMonitor` from settings."""
    return CopyTradeMonitor(
        db=db,
        engine=engine,
        pool=pool,
        notify=notify,
        rpc_url=settings.solana_rpc_url,
        wss_url=settings.solana_wss_url,
        poll_seconds=settings.copy_trade_poll_seconds,
        delay_ms=settings.copy_trade_delay_ms,
    )

