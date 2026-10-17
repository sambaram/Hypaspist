"""
web_sync.py
===========
PHASE 4/6 — Web Terminal Sync Protocol (non-custodial).

A lightweight, **token-gated** REST/JSON API served with ``aiohttp.web`` that an
external web dashboard can talk to. It never executes anything: ``/api/buy`` and
``/api/sell`` only **build an unsigned transaction** and return it (plus a
human-readable summary) for the browser's Solana Wallet Adapter to sign.

Security model (Phase 6)
------------------------
* Tokens are issued from Telegram (``/web``), valid **15 min**, **single-session**
  (a new login revokes the old), and stored **sha256-hashed** in ``web_tokens``.
* Auth is ``Authorization: Bearer <token>`` **only** — the ``?token=`` query form
  is no longer accepted, so tokens never appear in URLs / browser history.
* ``POST /api/logout`` revokes the caller's session.
* The server refuses to bind to a non-loopback host unless ``WEB_BEHIND_TLS=yes``
  (enforced in ``config.load_settings``); ``WEB_ENABLED`` defaults to **false**.
* A per-token sliding-window rate limit caps request throughput.
* Buy/sell responses contain an unsigned payload + summary — never a key, and
  never an executed trade.

Endpoints
---------
``GET  /api/health``            — liveness (unauthenticated).
``GET  /api/wallets``           — the user's wallet matrix + balances.
``GET  /api/positions``         — tracked positions + PnL.
``GET  /api/orders``            — active limit/TP/SL/DCA orders.
``POST /api/buy``               — build an unsigned buy (body: mint, sol, slippage_bps).
``POST /api/sell``              — build an unsigned sell (body: mint, percent, slippage_bps).
``POST /api/cancel_order``      — cancel an order (body: order_id).
``POST /api/logout``            — revoke the caller's session.
``GET  /sign/{nonce}``          — nonce-gated signing page (one-time identity code).
``POST /sign/{nonce}/result``   — record the client-submitted signature (bot never signs).
"""

from __future__ import annotations

import logging
import math
import secrets
import time
from typing import Any

from aiohttp import web

from config import settings
from database import Database
from rate_limit import RateLimiter
from worker import WorkerPool

log = logging.getLogger(__name__)

#: Default lifetime of a web token (seconds) — overridable via settings.
_WEB_TOKEN_TTL = 15 * 60


class WebGateway:
    """Owns the aiohttp.web application, token auth, and the action endpoints."""

    def __init__(
        self,
        db: Database,
        engine: Any,
        pool: WorkerPool,
        analytics: Any,
        multi_wallet: Any,
        notify: Any,
    ) -> None:
        self._db = db
        self._engine = engine
        self._pool = pool
        self._analytics = analytics
        self._multi_wallet = multi_wallet
        self._notify = notify
        self._runner: web.AppRunner | None = None
        self._site: web.TCPSite | None = None
        # Per-token rate limiter (Phase 6). One window per process is fine here.
        self._limiter = RateLimiter(actions=settings.web_rate_limit_per_min, window_seconds=60)
        # Phase 3: per-IP limiter for the (unauthenticated) signing routes, plus a
        # stricter per-nonce limiter so a leaked nonce cannot be brute-forced.
        self._sign_limiter = RateLimiter(actions=30, window_seconds=60)
        self._nonce_limiter = RateLimiter(actions=10, window_seconds=60)

    # ------------------------------------------------------------------ #
    # Token issuance (called from the Telegram /web handler)
    # ------------------------------------------------------------------ #
    async def issue_token(self, telegram_id: int, ttl_seconds: int | None = None) -> str:
        """Mint a temporary, single-session bearer token and persist its hash."""
        token = secrets.token_urlsafe(32)
        ttl = ttl_seconds if ttl_seconds is not None else settings.web_token_ttl_seconds
        expires = await self._db.create_web_token(token, telegram_id, ttl)
        log.info("Issued web token for user %s (expires %s)", telegram_id, expires)
        return token

    def dashboard_url(self) -> str:
        """Return the dashboard URL **without** any token in the URL (Phase 6).

        The token is delivered out-of-band (the user pastes it into the dashboard,
        which stores it and sends it as a Bearer header). This keeps secrets out
        of URLs, browser history, and proxy logs.
        """
        host = settings.web_host if settings.web_host not in ("0.0.0.0", "") else "127.0.0.1"
        scheme = "https" if settings.web_behind_tls else "http"
        return f"{scheme}://{host}:{settings.web_port}/"

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #
    async def start(self) -> None:
        """Build and start the HTTP server (no-op when disabled)."""
        if not settings.web_enabled:
            log.info("Web gateway disabled (WEB_ENABLED=false).")
            return
        app = web.Application(middlewares=[self._auth_middleware])
        app.add_routes([
            web.get("/api/health", self._health),
            web.get("/api/wallets", self._wallets),
            web.get("/api/positions", self._positions),
            web.get("/api/orders", self._orders),
            web.post("/api/buy", self._buy),
            web.post("/api/sell", self._sell),
            web.post("/api/cancel_order", self._cancel_order),
            web.post("/api/logout", self._logout),
            # Phase 3: nonce-gated signing page + result callback. These are
            # NOT bearer-authenticated — identity is proven by the one-time code.
            web.get("/sign/{nonce}", self._sign_page),
            web.post("/sign/{nonce}/result", self._sign_result),
        ])
        self._runner = web.AppRunner(app)
        await self._runner.setup()
        self._site = web.TCPSite(self._runner, settings.web_host, settings.web_port)
        await self._site.start()
        log.info("Web gateway listening on http://%s:%s", settings.web_host, settings.web_port)

    async def stop(self) -> None:
        """Tear down the HTTP server."""
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None
            self._site = None
            log.info("Web gateway stopped.")

    # ------------------------------------------------------------------ #
    # Auth middleware
    # ------------------------------------------------------------------ #
    @web.middleware
    async def _auth_middleware(self, request: web.Request, handler):
        """Bearer-only auth + per-token rate limit; 401/429 otherwise.

        ``/api/health`` is exempt (for uptime probes). ``/sign/*`` is exempt from
        bearer auth (identity is proven by a one-time code instead) but is rate
        limited per IP. The ``?token=`` query form is deliberately **not**
        accepted (Phase 6) so tokens cannot leak via URLs.
        """
        if request.path == "/api/health":
            return await handler(request)

        if request.path.startswith("/sign/"):
            # Identity-code gated route: rate limit per client IP only.
            ip = request.remote or "unknown"
            if not self._sign_limiter.allow(hash(ip) & 0xFFFFFFFF):
                retry = self._sign_limiter.retry_after(hash(ip) & 0xFFFFFFFF)
                raise web.HTTPTooManyRequests(
                    text='{"error":"rate limit exceeded"}',
                    content_type="application/json",
                    headers={"Retry-After": str(int(retry) + 1)},
                )
            return await handler(request)

        auth = request.headers.get("Authorization", "")
        token = auth[7:].strip() if auth.startswith("Bearer ") else ""
        if not token:
            raise web.HTTPUnauthorized(
                text='{"error":"missing bearer token"}', content_type="application/json"
            )

        telegram_id = await self._db.resolve_web_token(token)
        if telegram_id is None:
            raise web.HTTPUnauthorized(
                text='{"error":"invalid or expired token"}', content_type="application/json"
            )

        # Rate limit per token (cheap, in-memory). 429 with Retry-After on excess.
        if not self._limiter.allow(hash(token) & 0xFFFFFFFF):
            retry = self._limiter.retry_after(hash(token) & 0xFFFFFFFF)
            raise web.HTTPTooManyRequests(
                text='{"error":"rate limit exceeded"}',
                content_type="application/json",
                headers={"Retry-After": str(int(retry) + 1)},
            )

        request["telegram_id"] = telegram_id
        return await handler(request)

    @staticmethod
    def _ok(data: Any) -> web.Response:
        return web.json_response({"ok": True, "data": data})

    @staticmethod
    def _err(message: str, status: int = 400) -> web.Response:
        return web.json_response({"ok": False, "error": message}, status=status)

    # ------------------------------------------------------------------ #
    # Read endpoints
    # ------------------------------------------------------------------ #
    async def _health(self, request: web.Request) -> web.Response:
        return self._ok({"status": "up", "ts": int(time.time())})

    async def _wallets(self, request: web.Request) -> web.Response:
        """Return the wallet matrix with public addresses + balances."""
        telegram_id = request["telegram_id"]
        views = await self._multi_wallet.list_wallets(telegram_id)
        return self._ok([
            {
                "public_key": v.public_key,
                "label": v.label,
                "is_primary": v.is_primary,
                "sol": v.sol,
            }
            for v in views
        ])

    async def _positions(self, request: web.Request) -> web.Response:
        """Return tracked positions with live PnL."""
        telegram_id = request["telegram_id"]
        lines = await self._analytics.compute(telegram_id)
        return self._ok([
            {
                "mint": l.mint,
                "symbol": l.symbol,
                "entry_price_usd": l.entry_price_usd,
                "current_price_usd": l.current_price_usd,
                "pnl_percent": l.pnl_percent,
                "value_usd": l.value_usd,
                "cost_sol": l.cost_sol,
                "value_sol": l.value_sol,
            }
            for l in lines
        ])

    async def _orders(self, request: web.Request) -> web.Response:
        """Return the user's active orders."""
        telegram_id = request["telegram_id"]
        orders = await self._db.list_limit_orders(telegram_id, active_only=True)
        return self._ok([
            {
                "id": o.id,
                "kind": o.kind,
                "token_mint": o.token_mint,
                "trigger_metric": o.trigger_metric,
                "trigger_value": o.trigger_value,
                "direction": o.direction,
                "amount_sol": o.amount_sol,
                "sell_percent": o.sell_percent,
                "dca_remaining": o.dca_remaining,
                "status": o.status,
            }
            for o in orders
        ])


    # ------------------------------------------------------------------ #
    # Action endpoints (enqueue onto the worker pool)
    # ------------------------------------------------------------------ #
    async def _buy(self, request: web.Request) -> web.Response:
        """Build an unsigned buy and return the Base64 payload + metadata.

        Non-custodial: the web frontend passes ``payload_b64`` to the Solana
        Wallet Adapter (Phantom extension injection) for the user to sign. The
        server never holds or signs with a private key.
        """
        telegram_id = request["telegram_id"]
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return self._err("invalid JSON body")
        mint = str(body.get("mint", "")).strip()
        try:
            sol = float(body.get("sol", 0))
            slippage = int(body.get("slippage_bps", settings.default_slippage_bps))
        except (TypeError, ValueError):
            return self._err("invalid sol/slippage_bps")
        # Reject non-finite / non-positive amounts (NaN and +inf would otherwise
        # slip past `sol <= 0`) and clamp slippage to the protocol-safe range used
        # by the Telegram flow, so the web gateway cannot request an absurd
        # slippage that bypasses the UI bound.
        if not mint or not math.isfinite(sol) or sol <= 0:
            return self._err("mint and a positive, finite sol amount are required")
        slippage = max(10, min(int(slippage), 5000))

        user = await self._db.get_user(telegram_id)
        if user is None or not user.public_key:
            return self._err("no linked wallet for user", status=404)

        # Phase 7: the global kill switch halts new transaction building too.
        from config import runtime

        if runtime.paused:
            return self._err(f"trading paused: {runtime.pause_reason or 'maintenance'}", status=503)

        referral_chain = await self._referral_wallets(telegram_id)
        try:
            unsigned = await self._engine.buy(
                user_public_key=user.public_key,
                token_mint=mint,
                sol_amount=sol,
                slippage_bps=slippage,
                referral_chain=referral_chain,
            )
        except Exception as exc:  # noqa: BLE001
            return self._err(f"could not build transaction: {exc}", status=400)

        # MANDATORY pre-signing gate (validate + fail-closed simulation) — the
        # same checks the Telegram flow runs, applied before the payload leaves
        # the server for the wallet adapter to sign.
        try:
            await self._engine.gate(unsigned)
        except Exception as exc:  # noqa: BLE001 - TxGateError (fail-closed)
            return self._err(f"transaction failed a safety check: {exc}", status=400)

        payload = {"payload_b64": unsigned.payload_b64, **unsigned.to_metadata()}
        return self._ok(payload)

    async def _sell(self, request: web.Request) -> web.Response:
        """Build an unsigned sell and return the Base64 payload + metadata."""
        telegram_id = request["telegram_id"]
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return self._err("invalid JSON body")
        mint = str(body.get("mint", "")).strip()
        try:
            percent = int(body.get("percent", 100))
            slippage = int(body.get("slippage_bps", settings.default_slippage_bps))
        except (TypeError, ValueError):
            return self._err("invalid percent/slippage_bps")
        if not mint or not (1 <= percent <= 100):
            return self._err("mint and percent (1-100) are required")
        # Clamp slippage to the protocol-safe range used by the Telegram flow.
        slippage = max(10, min(int(slippage), 5000))

        user = await self._db.get_user(telegram_id)
        if user is None or not user.public_key:
            return self._err("no linked wallet for user", status=404)

        from config import runtime

        if runtime.paused:
            return self._err(f"trading paused: {runtime.pause_reason or 'maintenance'}", status=503)

        referral_chain = await self._referral_wallets(telegram_id)
        try:
            unsigned = await self._engine.sell(
                user_public_key=user.public_key,
                token_mint=mint,
                percent=percent,
                slippage_bps=slippage,
                referral_chain=referral_chain,
            )
        except Exception as exc:  # noqa: BLE001
            return self._err(f"could not build transaction: {exc}", status=400)

        # MANDATORY pre-signing gate (validate + fail-closed simulation).
        try:
            await self._engine.gate(unsigned)
        except Exception as exc:  # noqa: BLE001 - TxGateError (fail-closed)
            return self._err(f"transaction failed a safety check: {exc}", status=400)

        payload = {"payload_b64": unsigned.payload_b64, **unsigned.to_metadata()}
        return self._ok(payload)

    async def _cancel_order(self, request: web.Request) -> web.Response:
        """Cancel one of the user's orders."""
        telegram_id = request["telegram_id"]
        try:
            body = await request.json()
            order_id = int(body.get("order_id"))
        except (TypeError, ValueError):
            return self._err("order_id is required")
        await self._db.delete_limit_order(order_id, telegram_id)
        return self._ok({"cancelled": order_id})

    async def _logout(self, request: web.Request) -> web.Response:
        """Revoke the caller's web session(s) — the token becomes unusable."""
        telegram_id = request["telegram_id"]
        revoked = await self._db.revoke_web_tokens(telegram_id)
        return self._ok({"revoked": revoked})

    # ------------------------------------------------------------------ #
    # Phase 3: nonce-gated signing page
    # ------------------------------------------------------------------ #
    def _sign_nonce_store(self):
        from sign_store import NonceStore

        return NonceStore(self._db)

    @staticmethod
    def _harden(response: web.Response) -> web.Response:
        """Attach hardening headers to a signing-route response.

        * ``Content-Security-Policy`` — default-src 'none' (no scripts, no
          framing, no third-party loads); the payload is JSON, so nothing is
          needed.
        * ``X-Frame-Options: DENY`` — never frame the signing page.
        * ``Cache-Control: no-store`` — a nonce/tx must never be cached.
        * ``X-Content-Type-Options: nosniff`` + ``Referrer-Policy: no-referrer``.
        """
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        )
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    async def _sign_page(self, request: web.Request) -> web.Response:
        """``GET /sign/{nonce}`` — return the unsigned tx + summary, if identified.

        Identity: the caller must present the **one-time code** the bot sent in
        the Telegram chat (query ``?code=`` or header ``X-Sign-Code``). Possession
        of the URL alone is NOT sufficient. The stored ``sha256(tx_bytes)`` is
        recomputed and compared before anything is returned; the response carries
        only the unsigned transaction and a human-readable summary — never a key.
        """
        from tx_validator import TxSummary

        nonce = request.match_info["nonce"]
        code = request.query.get("code") or request.headers.get("X-Sign-Code", "")
        if not self._nonce_limiter.allow(hash(nonce) & 0xFFFFFFFF):
            return self._err("rate limit exceeded for this nonce", status=429)

        store = self._sign_nonce_store()
        row = await self._db.get_nonce(nonce)
        if row is None:
            return self._err("unknown or expired nonce", status=404)
        if int(row["expires_at"]) <= int(time.time()):
            await store.prune()
            return self._err("expired nonce; rebuild the transaction", status=404)

        # Identity proof (one-time code), constant-time compared on the hash.
        if not code or not await store.verify_identity(nonce, code):
            # Never echo whether the nonce exists vs. the code is wrong.
            return self._err("invalid or missing identity code", status=401)

        # Recompute the hash of the stored bytes and compare with the record.
        import base64
        import hashlib

        try:
            tx_bytes = base64.b64decode(str(row["tx_bytes"]))
        except Exception:  # noqa: BLE001
            return self._err("stored transaction is corrupt", status=500)
        if hashlib.sha256(tx_bytes).hexdigest() != str(row["tx_hash"]):
            return self._err("stored transaction failed its hash check", status=409)

        summary = TxSummary(
            side="buy", input_mint="", output_mint="", amount_in_sol=0.0,
            expected_out=0, min_out=0, fee_sol=0.0, network_fee_sol=0.0,
            blockhash_age_seconds=0, signer="",
        )
        # The stored bytes are the authoritative tx; the summary is advisory.
        return self._harden(self._ok({
            "nonce": nonce,
            "tx_b64": str(row["tx_bytes"]),
            "tx_sha256": str(row["tx_hash"]),
            "expires_at": int(row["expires_at"]),
            "summary": summary.render(token_label="(see wallet preview)"),
        }))

    async def _sign_result(self, request: web.Request) -> web.Response:
        """``POST /sign/{nonce}/result`` — record the **client-submitted** signature.

        The bot never signs or submits: this endpoint only stores the signature
        string the user's wallet reported so the caller can verify it on-chain
        independently. Identity (one-time code) is required. The signature is
        recorded **once**, only for a nonce that has already been consumed, and
        is never treated as proof of an on-chain transaction.
        """
        import re as _re

        nonce = request.match_info["nonce"]
        if not self._nonce_limiter.allow(hash(nonce) & 0xFFFFFFFF):
            return self._err("rate limit exceeded for this nonce", status=429)
        code = request.query.get("code") or request.headers.get("X-Sign-Code", "")
        store = self._sign_nonce_store()
        if not code or not await store.verify_identity(nonce, code):
            return self._err("invalid or missing identity code", status=401)

        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return self._err("invalid JSON body")
        signature = str(body.get("signature", "")).strip()
        # A Solana signature is base58, 64 bytes -> 64-88 base58 chars.
        if not signature or len(signature) > 88 or not _re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{64,88}", signature):
            return self._err("a base58 signature is required")

        stored = await store.record_signature(nonce, signature)
        if not stored:
            # Either unknown nonce, not yet consumed, or already recorded.
            return self._err("signature not accepted (unknown, unconsumed, or already recorded)",
                             status=409)
        # The bot does not submit; the caller (or a separate verifier) reads
        # chain state to confirm. We log the nonce, never the tx bytes.
        log.info("Recorded client signature for nonce %s…", nonce[:8])
        return self._harden(self._ok({"recorded": True, "verified_on_chain": False}))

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


# --------------------------------------------------------------------------- #
# Factory
# --------------------------------------------------------------------------- #
def build_web_gateway(
    db: Database,
    engine: Any,
    pool: WorkerPool,
    analytics: Any,
    multi_wallet: Any,
    notify: Any,
) -> WebGateway:
    """Construct the shared :class:`WebGateway`."""
    return WebGateway(db, engine, pool, analytics, multi_wallet, notify)

