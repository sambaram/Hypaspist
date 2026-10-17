"""
sniper.py
=========
PHASE 2 — Trenches / New-Token Sniper.

Architecture
------------
The sniper subscribes to Solana **program logs** over the WebSocket for two
programs:

* **Pump.fun bonding curve** (``config.PUMP_FUN_PROGRAM``) — brand-new memecoins.
* **Raydium AMM v4** (``config.RAYDIUM_V4_PROGRAM``) — the migration target when
  a Pump.fun token graduates, plus direct LP adds.

We use ``logsSubscribe`` with ``{"mentions": [program_id]}`` so the RPC filters
server-side. When a log set arrives we fetch the transaction
(``getTransaction``, jsonParsed), determine whether it is a **token creation**,
an **initial liquidity add**, or a **migration** (bonding-curve -> Raydium),
extract the new mint, and — for users with **Snipe Watch** enabled whose
parameters match — send them a ready-to-sign **unsigned** transaction (the
sniper is notify-only; it never buys).

Safety
------
Every candidate mint is passed through the **risk engine** (Phase 4) before any
buy; if ``require_safe`` is set on the user's config and the audit fails, the
snipe is skipped and the user is alerted. Snipe buys carry an elevated priority
fee for same-block inclusion.
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Final

import aiohttp

from config import PUMP_FUN_PROGRAM, RAYDIUM_V4_PROGRAM, runtime, settings
from wallet import is_daily_quota_error, is_throttle_error, rpc_available
from wallet_link import phantom_deep_link

log = logging.getLogger(__name__)

#: Notify signature: ``(telegram_id, text)``.
NotifyFn = Callable[[int, str], Any]

#: WSOL mint (memecoins pair against it).
WSOL_MINT: Final[str] = "So11111111111111111111111111111111111111112"

#: How many recent signatures to scan per program per polling watchdog tick.
_POLL_BATCH: Final[int] = 25

#: WebSocket reconnect backoff bounds (seconds). Starts at 1s, doubles, and is
#: capped at 60s so a persistently failing endpoint is not hammered every second.
_WS_MIN_BACKOFF: Final[float] = 1.0
_WS_MAX_BACKOFF: Final[float] = 60.0

#: A connection must stay up at least this long before its backoff resets. This
#: is what stops a "connect-then-immediately-drop" flap from looping at ~1s.
_WS_STABLE_S: Final[float] = 30.0

#: Polling-watchdog cadence (seconds) and its throttle ceiling.
_POLL_INTERVAL_S: Final[float] = 6.0
_POLL_MAX_INTERVAL_S: Final[float] = 120.0


@dataclass(slots=True, frozen=True)
class SnipeCandidate:
    """A newly detected token worth considering."""

    mint: str
    source: str                  # 'pumpfun' | 'raydium' | 'migration'
    signature: str
    liquidity_usd: float | None = None
    detected_at: float = field(default_factory=time.monotonic)


class SniperEngine:
    """Watches for new tokens and sends matching users an unsigned sign request.

    **Notify-only.** The sniper never buys: it detects a candidate, builds an
    *unsigned* transaction, and notifies the user to sign it in their own wallet.
    Injected dependencies keep this free of Telegram/DB lock-in:
      * ``db``        : the shared :class:`database.Database`
      * ``engine``    : the shared :class:`trading.SwapEngine`
      * ``pool``      : the :class:`worker.WorkerPool`
      * ``analytics`` : a risk/rug-check object exposing ``audit(mint)``
      * ``notify``    : async ``(telegram_id, text)`` callback
      * ``rpc_url`` / ``wss_url`` : Solana endpoints
    """

    def __init__(
        self,
        db: Any,
        engine: Any,
        pool: Any,
        analytics: Any,
        notify: NotifyFn,
        *,
        rpc_url: str,
        wss_url: str,
    ) -> None:
        self._db = db
        self._engine = engine
        self._pool = pool
        self._analytics = analytics
        self._notify = notify
        self._rpc_url = rpc_url
        self._wss_url = wss_url

        self._session: aiohttp.ClientSession | None = None
        self._ws: aiohttp.ClientWebSocketResponse | None = None
        self._tasks: list[asyncio.Task[Any]] = []
        self._running = False
        self._rpc_id = 0
        self._seen: set[str] = set()
        # Rate-limit: remember mints we already sniped in the last N seconds so
        # a burst of matching logs cannot fire hundreds of duplicate buys.
        self._recent_snipes: dict[str, float] = {}
        self._snipe_cooldown = 60.0

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #
    async def start(self) -> None:
        """Start the log listener + polling watchdog."""
        if self._running or not settings.sniper_enabled:
            return
        self._running = True
        self._session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=30, connect=10)
        )
        self._tasks = [
            asyncio.create_task(self._ws_loop(), name="hypaspist-sniper-ws"),
            asyncio.create_task(self._poll_loop(), name="hypaspist-sniper-poll"),
        ]
        log.info("Sniper engine started (watching Pump.fun + Raydium logs).")

    async def stop(self) -> None:
        """Stop the listener and close the session."""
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
        log.info("Sniper engine stopped.")

    # ------------------------------------------------------------------ #
    # WebSocket log listener
    # ------------------------------------------------------------------ #
    async def _ws_loop(self) -> None:
        """Maintain the WSS subscription to both target programs.

        Reconnect strategy (fixes the ~1.2s hot loop):

        * **Exponential backoff with jitter**, starting at 1s and doubling up to
          a hard cap (``_WS_MAX_BACKOFF``). We do NOT reset the backoff merely
          because the socket *opened*: a provider that accepts the TCP/WS
          handshake and then immediately errors would otherwise loop forever at
          1s intervals. The backoff resets only after the subscription has been
          established **and** the connection has stayed up for ``_WS_STABLE_S``.
        * **Cancellation-safe**: sleeps run through :func:`asyncio.sleep` and
          ``CancelledError`` always propagates, so :meth:`stop` is prompt.
        * **Sanitized logging**: only the provider host is logged, never the full
          WSS URL (which embeds the API-key path).
        """
        assert self._session is not None
        backoff = self._WS_MIN_BACKOFF
        while self._running:
            connected_at: float | None = None
            try:
                async with self._session.ws_connect(self._wss_url, heartbeat=20.0) as ws:
                    self._ws = ws
                    for program in (PUMP_FUN_PROGRAM, RAYDIUM_V4_PROGRAM):
                        await self._subscribe_program(program)
                    connected_at = time.monotonic()
                    log.info("Sniper WebSocket connected (%s).", self._endpoint_label())
                    async for msg in ws:
                        if not self._running:
                            break
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            await self._handle_ws_message(msg.data)
                        elif msg.type in (aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):
                            break
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - loop must survive anything
                log.warning(
                    "Sniper WS error (%s): %s. Reconnecting in ~%.0fs.",
                    type(exc).__name__, exc, backoff,
                )
            finally:
                self._ws = None

            if not self._running:
                break

            # Only treat the link as healthy if it stayed up long enough; a
            # flap (connect then immediate drop) keeps escalating the backoff.
            if connected_at is not None and (time.monotonic() - connected_at) >= self._WS_STABLE_S:
                backoff = self._WS_MIN_BACKOFF
            await self._sleep_backoff(backoff)
            backoff = min(backoff * 2.0, self._WS_MAX_BACKOFF)

    async def _sleep_backoff(self, base: float) -> None:
        """Sleep for ``base`` seconds plus jitter, cancellable mid-sleep."""
        delay = base + random.uniform(0.0, min(1.0, base * 0.25))
        try:
            await asyncio.sleep(delay)
        except asyncio.CancelledError:
            raise

    def _endpoint_label(self) -> str:
        """Return a sanitized ``host`` label for the WSS endpoint (no secrets)."""
        url = self._wss_url or ""
        host = url.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0]
        return host or "<unset>"

    async def _subscribe_program(self, program_id: str) -> None:
        """Send a ``logsSubscribe`` for a program id over the active socket."""
        if self._ws is None or self._ws.closed:
            return
        self._rpc_id += 1
        await self._ws.send_json({
            "jsonrpc": "2.0",
            "id": self._rpc_id,
            "method": "logsSubscribe",
            "params": [{"mentions": [program_id]}, {"commitment": "confirmed"}],
        })

    async def _handle_ws_message(self, raw: str) -> None:
        """Route an incoming socket frame to the candidate pipeline."""
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            return
        if payload.get("method") != "logsNotification":
            return
        result = ((payload.get("params") or {}).get("result") or {})
        value = result.get("value") or {}
        signature = value.get("signature")
        logs = value.get("logs") or []
        if not signature or signature in self._seen:
            return
        self._seen.add(signature)
        self._trim_seen()
        await self._process_signature(signature, logs)

    def _trim_seen(self) -> None:
        """Bound the seen-signature set."""
        if len(self._seen) > 10_000:
            self._seen = set(list(self._seen)[-2_000:])


    # ------------------------------------------------------------------ #
    # Polling watchdog (WS backstop)
    # ------------------------------------------------------------------ #
    async def _poll_loop(self) -> None:
        """Backstop for the WebSocket: scan recent program signatures.

        WebSockets drop; this guarantees we still observe new tokens within one
        polling interval even if the socket is silent.
        """
        await asyncio.sleep(5)  # let the WS establish first
        interval = _POLL_INTERVAL_S
        while self._running:
            try:
                for program in (PUMP_FUN_PROGRAM, RAYDIUM_V4_PROGRAM):
                    signatures = await self._rpc(
                        "getSignaturesForAddress", [program, {"limit": _POLL_BATCH}]
                    )
                    if not isinstance(signatures, list):
                        continue
                    for entry in signatures:
                        sig = entry.get("signature")
                        if not sig or sig in self._seen:
                            continue
                        self._seen.add(sig)
                        await self._process_signature(sig, [])
                    self._trim_seen()
                interval = _POLL_INTERVAL_S  # healthy tick -> normal cadence
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - loop must survive anything
                text = str(exc)
                if is_daily_quota_error(text) or not rpc_available():
                    # Quota exhausted / cooling down: pause long instead of
                    # hammering. The shared circuit was (or will be) opened.
                    delay = self._quota_pause()
                    log.warning(
                        "Sniper poll paused ~%.0fs (RPC quota/unavailable).", delay
                    )
                    await self._sleep_backoff(delay)
                    continue
                if is_throttle_error(text):
                    interval = min(interval * 2.0, _POLL_MAX_INTERVAL_S)
                    log.warning(
                        "Sniper poll throttled; next tick in ~%.0fs.", interval
                    )
                else:
                    log.warning("Sniper poll tick failed: %s", type(exc).__name__)
            await asyncio.sleep(interval)

    def _quota_pause(self) -> float:
        """Return the cooldown (seconds) to wait while the RPC is unavailable."""
        try:
            cooldown = float(settings.rpc_quota_cooldown_seconds)
        except Exception:  # noqa: BLE001 - defensive
            cooldown = 15 * 60.0
        # Never sleep longer than 5 min in one stretch so a manual reset or a
        # recovered endpoint is picked back up promptly.
        return max(30.0, min(cooldown, 300.0))

    async def _rpc(self, method: str, params: list[Any]) -> Any:
        """Minimal JSON-RPC over HTTP against the Solana RPC.

        Honors the shared RPC circuit: when the endpoint is cooling down (daily
        quota / sustained throttling) we fail fast instead of adding load. HTTP
        429 and quota bodies are classified and re-raised so the caller can back
        off; the message never contains the RPC URL.
        """
        assert self._session is not None
        if not rpc_available():
            raise RuntimeError("RPC temporarily unavailable (cooling down)")

        self._rpc_id += 1
        payload = {"jsonrpc": "2.0", "id": self._rpc_id, "method": method, "params": params}
        async with self._session.post(self._rpc_url, json=payload) as resp:
            if resp.status == 429:
                # Rate limited / daily quota: surface it (classified) and let
                # the caller pause rather than hammering.
                text = await resp.text()
                raise RuntimeError(
                    "RPC throttled (HTTP 429)" if not is_daily_quota_error(text)
                    else "RPC daily request limit reached"
                )
            data = await resp.json(content_type=None)
        if isinstance(data, dict) and data.get("error"):
            err = data["error"]
            message = err.get("message") if isinstance(err, dict) else str(err)
            raise RuntimeError(f"RPC error ({method}): {message}")
        return data.get("result") if isinstance(data, dict) else None

    # ------------------------------------------------------------------ #
    # Detection
    # ------------------------------------------------------------------ #
    async def _process_signature(self, signature: str, logs: list[str]) -> None:
        """Fetch a transaction and classify it as a snipe candidate."""
        try:
            tx = await self._rpc(
                "getTransaction",
                [signature, {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0}],
            )
        except Exception as exc:  # noqa: BLE001
            log.debug("sniper getTransaction failed for %s: %s", signature[:12], exc)
            return
        if not isinstance(tx, dict):
            return

        candidate = self._classify(tx, signature)
        if candidate is None:
            return
        log.info(
            "Snipe candidate: mint=%s source=%s sig=%s",
            candidate.mint[:8], candidate.source, signature[:12],
        )
        await self._dispatch_snipe(candidate)

    def _classify(self, tx: dict[str, Any], signature: str) -> SnipeCandidate | None:
        """Decide whether a transaction created/liquidity-added/migrated a token.

        Heuristics (conservative — we prefer to miss than to buy garbage):

        * **New token (pump.fun)**: the transaction invokes the pump.fun program
          and the target account's balances show a *first* token balance appear.
        * **Liquidity add / migration (raydium)**: the transaction invokes Raydium
          v4 and a token mint appears in the post-balances that was absent from
          the pre-balances.

        We only consider Solana mints that are *not* WSOL and that appear as a
        post-token-balance. The exact mint is taken from the token-balance diff.
        """
        meta = tx.get("meta") or {}
        if meta.get("err") is not None:
            return None

        program_ids = self._invoked_programs(tx)
        is_pump = PUMP_FUN_PROGRAM in program_ids
        is_ray = RAYDIUM_V4_PROGRAM in program_ids
        if not (is_pump or is_ray):
            return None

        # Find a mint that appears only in post-balances (a newly-seen token).
        pre = {b.get("mint") for b in (meta.get("preTokenBalances") or [])}
        post = {b.get("mint") for b in (meta.get("postTokenBalances") or [])}
        new_mints = [m for m in post if m and m not in pre and m != WSOL_MINT]
        if not new_mints:
            return None

        # Migration = Raydium tx whose mint was previously on pump.fun; we can at
        # least label it as a raydium-sourced candidate here.
        source = "raydium" if is_ray else "pumpfun"
        return SnipeCandidate(mint=str(new_mints[0]), source=source, signature=signature)

    @staticmethod
    def _invoked_programs(tx: dict[str, Any]) -> set[str]:
        """Return every program id invoked in a transaction (incl. inner ix)."""
        programs: set[str] = set()
        message = tx.get("transaction", {}).get("message", {}) or {}
        for ix in message.get("instructions", []) or []:
            if ix.get("programId"):
                programs.add(str(ix["programId"]))
        for inner in (tx.get("meta", {}) or {}).get("innerInstructions", []) or []:
            for ix in inner.get("instructions", []) or []:
                if ix.get("programId"):
                    programs.add(str(ix["programId"]))
        return programs


    # ------------------------------------------------------------------ #
    # Snipe-watch dispatch (notify-only)
    # ------------------------------------------------------------------ #
    async def _dispatch_snipe(self, candidate: SnipeCandidate) -> None:
        """Fan a candidate out to every user with Snipe Watch enabled."""
        if runtime.paused:
            return
        configs = await self._db.all_snipe_configs()
        if not configs:
            return

        # De-dup: at most one snipe per mint per cooldown window, global.
        now = time.monotonic()
        last = self._recent_snipes.get(candidate.mint)
        if last is not None and (now - last) < self._snipe_cooldown:
            return
        self._recent_snipes[candidate.mint] = now
        if len(self._recent_snipes) > 5_000:
            self._recent_snipes = {k: v for k, v in self._recent_snipes.items() if now - v < self._snipe_cooldown}

        # Run the risk audit ONCE for the candidate (shared across users).
        audit = None
        try:
            audit = await self._analytics.audit(candidate.mint)
        except Exception:  # noqa: BLE001 - audit failure should not crash
            log.debug("Risk audit failed for %s", candidate.mint, exc_info=True)

        for cfg in configs:
            # Per-user liquidity floor.
            if candidate.liquidity_usd is not None and candidate.liquidity_usd < cfg.min_liquidity_usd:
                continue
            # Rug-check gate: with require_safe, a BLOCK *or* UNKNOWN decision
            # both skip the snipe (missing risk data is never treated as safe).
            if cfg.require_safe and (audit is None or not audit.authorizes_trade()):
                reason = (
                    audit.summary()
                    if audit is not None
                    else "risk audit unavailable (treated as unsafe)"
                )
                await self._notify(
                    cfg.telegram_id,
                    f"Snipe skipped {candidate.mint[:8]}...\nRisk: {reason}",
                )
                continue
            await self._enqueue_snipe(cfg, candidate)

    async def _enqueue_snipe(self, cfg: Any, candidate: SnipeCandidate) -> None:
        """Enqueue one user's instant snipe buy at HIGH priority."""

        async def _job() -> None:
            user = await self._db.get_user(cfg.telegram_id)
            if user is None or not user.public_key:
                return
            referral_chain = await self._referral_wallets(cfg.telegram_id)
            try:
                unsigned = await self._engine.buy(
                    user_public_key=user.public_key,
                    token_mint=candidate.mint,
                    sol_amount=cfg.max_buy_sol,
                    slippage_bps=cfg.slippage_bps,
                    referral_chain=referral_chain,
                )
            except Exception as exc:  # noqa: BLE001
                log.warning("Snipe build failed for %s: %s", cfg.telegram_id, exc)
                await self._notify(
                    cfg.telegram_id,
                    f"Snipe could not be prepared for {candidate.mint[:8]}...: {exc}",
                )
                return
            # MANDATORY pre-signing gate: validate + fail-closed simulation. A
            # snipe detection is only a candidate signal — the built transaction
            # MUST pass the same validator/simulation as a manual buy before the
            # user is shown a signing link.
            try:
                await self._engine.gate(unsigned)
            except Exception as exc:  # noqa: BLE001 - TxGateError (fail-closed)
                log.warning("Snipe gate rejected %s: %s", candidate.mint, exc)
                await self._notify(
                    cfg.telegram_id,
                    f"Snipe blocked for {candidate.mint[:8]}...: "
                    f"it failed a pre-signing safety check. No funds moved.",
                )
                return
            await self._notify(
                cfg.telegram_id,
                "Snipe ready to sign\n"
                "--------------------------------------------------\n"
                f"Token: {candidate.mint[:8]}...\n"
                f"Source: {candidate.source}\n"
                f"Spent: {cfg.max_buy_sol:g} SOL\n"
                f"Fee: {unsigned.fee_sol:g} SOL\n\n"
                f"Sign & broadcast: {phantom_deep_link(unsigned.payload_b64)}\n\n"
                "Hypaspist never holds your keys.",
            )

        try:
            await self._pool.submit(
                _job, priority=_HIGH_PRIORITY, label=f"snipe:{candidate.mint[:6]}"
            )
        except Exception as exc:  # noqa: BLE001 - QueueFull
            log.warning("Could not enqueue snipe for %s: %s", cfg.telegram_id, exc)

    async def _referral_wallets(self, telegram_id: int) -> list[str]:
        """Resolve the trader's referral wallets (Phase 5)."""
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
        except Exception:  # noqa: BLE001
            return []


# Priority for snipe jobs (imported lazily to avoid a circular import).
from worker import JobPriority as _JobPriority  # noqa: E402

_HIGH_PRIORITY = _JobPriority.HIGH


# --------------------------------------------------------------------------- #
# Factory
# --------------------------------------------------------------------------- #
def build_sniper(
    db: Any,
    engine: Any,
    pool: Any,
    analytics: Any,
    notify: NotifyFn,
) -> SniperEngine:
    """Construct the shared :class:`SniperEngine` from settings."""
    return SniperEngine(
        db, engine, pool, analytics, notify,
        rpc_url=settings.solana_rpc_url,
        wss_url=settings.solana_wss_url,
    )

