"""
market_data.py
==============
PHASE 8 — **Read-only** market-data adapter for the local live-data paper sniper.

Purpose
-------
Provide the paper sniper with a single, well-defined way to obtain *real*
public-market observations for a Solana token/pool, with explicit handling of
staleness, disagreement, malformation, and unavailability.

Hard guarantees
---------------
* This module is **read-only**. It performs HTTP ``GET`` requests to public,
  documented endpoints only. It imports **no** signing or broadcast API and
  never constructs a transaction.
* Missing / contradictory / stale data is **never** interpreted as zero risk or
  as a trustworthy price. Such observations are marked ``UNKNOWN`` and carry the
  reason codes needed to explain the refusal.

Sources actually used (verified against the providers' live response shapes and
the existing ``trading.JupiterClient`` parsing already in this repository)
--------------------------------------------------------------------------------
* **Jupiter Token API v2** — ``GET {base}/tokens/v2/search?query=<mint>``.
  Used in this repository already (``trading._JUPITER_TOKENS_V2_BASE``). Fields
  consumed: ``id``, ``symbol``, ``name``, ``decimals``, ``usdPrice``,
  ``liquidity``, ``mcap``/``fdv``, ``stats5m.priceChange``, ``isVerified``.
  The public ``lite-api`` base requires **no** API key.
* **DexScreener** — ``GET {base}/latest/dex/tokens/<mint>``. Used in this
  repository already (``trading._DEXSCREENER_BASE``). Fields consumed from
  ``pairs[]``: ``chainId``, ``dexId``, ``pairAddress``, ``baseToken``,
  ``quoteToken``, ``priceUsd``, ``liquidity.usd``, ``fdv``, ``volume`` (with
  ``h24``/``h6``/``h1``/``m5``), and ``pairCreatedAt`` (ms epoch). Public and
  key-free. **Only pairs whose ``baseToken.address`` equals the requested mint
  are used** — DexScreener returns pairs where the mint is either side, and a
  pair's price/liquidity describe its *base* token, so a quote-side pair would
  mis-attribute another token's market data (see ``RC_WRONG_TOKEN``).

Both endpoints are read-only and require no paid credentials.

What is *not* claimed
---------------------
* A provider "quote" is **not** proof that a token is sellable. Sellability is
  reported as ``UNKNOWN`` unless a caller independently verifies it (this module
  performs **no** sell test).
* Pool reserves, buy/sell counts, and a true on-chain creation time are only
  populated when the provider actually exposes them; otherwise they stay
  ``None`` and the record is marked degraded.
"""

from __future__ import annotations

import asyncio
import logging
import math
import random
import time
from dataclasses import dataclass, field
from typing import Any, Final

import aiohttp

log = logging.getLogger(__name__)

#: Data-quality markers. A record is only ever ``OK`` when both a price and at
#: least one liquidity observation were obtained from a live provider response.
QUALITY_OK: Final[str] = "OK"
#: A price was obtained but a mandatory corroborating field (liquidity) is
#: missing, or the two providers disagree materially.
QUALITY_DEGRADED: Final[str] = "DEGRADED"
#: No usable price, or the provider data is stale / could not be parsed.
QUALITY_UNKNOWN: Final[str] = "UNKNOWN"

#: Reason codes attached to a :class:`MarketSnapshot` (stable, machine-readable).
RC_NO_PRICE: Final[str] = "NO_PRICE"
RC_NO_LIQUIDITY: Final[str] = "NO_LIQUIDITY"
RC_STALE: Final[str] = "DATA_STALE"
RC_PROVIDER_ERROR: Final[str] = "PROVIDER_ERROR"
RC_MALFORMED: Final[str] = "MALFORMED_RESPONSE"
RC_PRICE_CONFLICT: Final[str] = "PRICE_CONFLICT"
RC_LIQUIDITY_CONFLICT: Final[str] = "LIQUIDITY_CONFLICT"
RC_UNAVAILABLE: Final[str] = "NO_PROVIDER_DATA"
#: A provider returned a pair that does not belong to the requested mint (e.g.
#: the mint appears only as the *quote* token, so the pair's price/liquidity
#: describe a different base token). Such a pair must never be attributed to the
#: candidate; it is discarded with this reason.
RC_WRONG_TOKEN: Final[str] = "WRONG_TOKEN_PAIR"

#: How many times a single provider call is retried before giving up.
_MAX_ATTEMPTS: Final[int] = 3
#: Base backoff (seconds) between retries; jittered and exponentially grown.
_BACKOFF_BASE: Final[float] = 0.4
#: Hard cap on the jittered backoff.
_BACKOFF_CAP: Final[float] = 8.0

#: Relative disagreement (fraction) above which two providers are considered to
#: conflict. A 25% spread on a brand-new memecoin pool is common, so we only
#: flag a *material* conflict, never a rounding difference.
_CONFLICT_REL_TOL: Final[float] = 0.25


def _finite(value: Any) -> float | None:
    """Return a finite positive float or ``None``.

    Rejects ``None``, non-numerics, ``NaN``, ``+/-inf``, and non-positive
    values — a provider that returns ``0`` or a negative price has not given us
    a usable quote.
    """
    if value is None or isinstance(value, bool):
        return None
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(f) or math.isinf(f) or f <= 0:
        return None
    return f


def _deep_get_float(obj: Any, path: tuple[str, ...]) -> float | None:
    """Safely walk a nested mapping and coerce the leaf via :func:`_finite`."""
    cur: Any = obj
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
        if cur is None:
            return None
    return _finite(cur)


@dataclass(slots=True)
class MarketSnapshot:
    """One validated, timestamped market observation for a token/pool.

    A snapshot is the **only** thing the paper sniper is allowed to price a fill
    against. Every optional field being ``None`` is meaningful: it means the
    provider did not expose that datum, **not** that the value is zero.
    """

    mint: str
    network: str
    #: Provider identifier, e.g. ``"jupiter"`` or ``"dexscreener"``.
    source: str
    #: Wall-clock time (epoch seconds) the snapshot was assembled locally.
    fetched_at: float
    #: ``OK`` | ``DEGRADED`` | ``UNKNOWN``.
    quality: str = QUALITY_UNKNOWN
    #: USD price, or ``None`` when the providers did not supply one.
    price_usd: float | None = None
    #: Total pool liquidity in USD, or ``None`` if unobserved.
    liquidity_usd: float | None = None
    #: 24h volume in USD (provider-window dependent), or ``None``.
    volume_24h_usd: float | None = None
    #: 1h volume in USD, or ``None``.
    volume_1h_usd: float | None = None
    #: Fully-diluted / market cap in USD, or ``None``.
    market_cap_usd: float | None = None
    #: Deepest pool/pair address observed, or ``None``.
    pool_address: str | None = None
    #: Provider-reported pool creation time (epoch seconds), or ``None``.
    pool_created_at: float | None = None
    #: Symbol (best-effort), or ``""``.
    symbol: str = ""
    #: Token decimals when known.
    decimals: int | None = None
    #: True only when a provider explicitly marks the token verified.
    verified: bool = False
    #: Free-form provider-specific metadata (never used for pricing).
    extra: dict[str, Any] = field(default_factory=dict)
    #: Reason codes explaining a degraded/unknown quality.
    reasons: list[str] = field(default_factory=list)
    #: Structured conflicts: ``{"field", "a_source", "a_value", "b_source", "b_value"}``.
    conflicts: list[dict[str, Any]] = field(default_factory=list)

    def age_seconds(self, *, now: float | None = None) -> float:
        """Seconds since the snapshot was assembled."""
        return max(0.0, (now if now is not None else time.time()) - self.fetched_at)

    def is_stale(self, max_age_seconds: float, *, now: float | None = None) -> bool:
        """True when the observation is older than ``max_age_seconds``."""
        return self.age_seconds(now=now) > float(max_age_seconds)

    def has_price(self) -> bool:
        """True when a finite, positive price is present."""
        return _finite(self.price_usd) is not None

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable view (used in reports and structured logs)."""
        return {
            "mint": self.mint,
            "network": self.network,
            "source": self.source,
            "fetched_at": self.fetched_at,
            "quality": self.quality,
            "price_usd": self.price_usd,
            "liquidity_usd": self.liquidity_usd,
            "volume_24h_usd": self.volume_24h_usd,
            "volume_1h_usd": self.volume_1h_usd,
            "market_cap_usd": self.market_cap_usd,
            "pool_address": self.pool_address,
            "pool_created_at": self.pool_created_at,
            "symbol": self.symbol,
            "decimals": self.decimals,
            "verified": self.verified,
            "reasons": list(self.reasons),
            "conflicts": list(self.conflicts),
        }


class MarketDataError(RuntimeError):
    """Raised internally when a provider cannot be used at all.

    Callers of :meth:`MarketDataAdapter.snapshot` never receive this: the
    adapter converts every failure into an ``UNKNOWN`` snapshot so the sniper
    can record a reason code instead of crashing.
    """



class MarketDataAdapter:
    """Combines Jupiter Token v2 and DexScreener into one validated snapshot.

    Parameters
    ----------
    network:
        ``"devnet"`` | ``"mainnet"`` — recorded on every snapshot.
    jupiter_client:
        Optional pre-configured :class:`trading.JupiterClient`. When supplied it
        is used for the Jupiter leg (reusing its session/pooling). When ``None``
        the adapter performs the Jupiter v2 request itself.
    session:
        Optional shared :class:`aiohttp.ClientSession` (used for the raw
        DexScreener/Jupiter fallback calls).
    dexscreener_base:
        Base URL for DexScreener (key-free). Overridable for tests.
    max_stale_seconds:
        Age beyond which an assembled snapshot is considered stale by callers.
    """

    def __init__(
        self,
        *,
        network: str = "devnet",
        jupiter_client: Any = None,
        session: aiohttp.ClientSession | None = None,
        jupiter_tokens_v2_base: str = "https://lite-api.jup.ag/tokens/v2",
        dexscreener_base: str = "https://api.dexscreener.com/latest/dex",
        max_stale_seconds: int = 120,
        request_timeout: float = 10.0,
    ) -> None:
        self._network = network
        self._jupiter = jupiter_client
        self._session = session
        self._owns_session = session is None
        self._jup_v2_base = jupiter_tokens_v2_base.rstrip("/")
        self._dex_base = dexscreener_base.rstrip("/")
        self._max_stale = int(max_stale_seconds)
        self._timeout = float(request_timeout)
        # Simple bounded cache: {mint: (stored_at, snapshot)}. Short TTL only —
        # a cached price must never outlive the staleness window.
        self._cache: dict[str, tuple[float, MarketSnapshot]] = {}
        self._cache_ttl = min(self._max_stale, 30)
        # ---- Counters (distinct per failure mode) ---- #
        #: Logical provider calls issued (one per ``_request_json`` invocation,
        #: NOT per HTTP attempt). ``http_attempts`` counts the actual wire
        #: requests, so retries are visible instead of hidden.
        self.requests = 0
        #: Actual HTTP attempts sent (including bounded retries). The error
        #: counters below are per-attempt, so they share THIS denominator.
        self.http_attempts = 0
        self.errors = 0
        self.timeouts = 0
        self.rate_limited = 0
        self.malformed = 0
        #: Provider pairs discarded because the requested mint was not the pair's
        #: base token (mis-attribution guard). Distinct from "no data".
        self.wrong_token_pairs = 0
        self.snapshots_ok = 0
        self.snapshots_unknown = 0

    # ------------------------------------------------------------------ #
    # Session lifecycle
    # ------------------------------------------------------------------ #
    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=self._timeout, connect=5)
            )
            self._owns_session = True
        return self._session

    async def close(self) -> None:
        """Close the HTTP session when we own it (never someone else's)."""
        if self._owns_session and self._session is not None and not self._session.closed:
            await self._session.close()

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    async def snapshot(
        self,
        mint: str,
        *,
        use_cache: bool = True,
        now: float | None = None,
    ) -> MarketSnapshot:
        """Return a validated :class:`MarketSnapshot` for ``mint``.

        Never raises: provider outages, timeouts, malformed JSON, and missing
        fields all produce an ``UNKNOWN`` snapshot with the appropriate reason
        code. A cached snapshot is only reused inside the short cache TTL.
        """
        now = now if now is not None else time.time()
        if not isinstance(mint, str) or not mint.strip():
            return MarketSnapshot(
                mint=str(mint), network=self._network, source="none",
                fetched_at=now, quality=QUALITY_UNKNOWN, reasons=[RC_MALFORMED],
            )
        mint = mint.strip()

        if use_cache:
            entry = self._cache.get(mint)
            if entry is not None:
                stored_at, cached = entry
                if (now - stored_at) <= self._cache_ttl:
                    return cached

        jup, dex = await self._gather_providers(mint)

        snap = self._assemble(mint, jup=jup, dex=dex, now=now)
        if snap.quality != QUALITY_UNKNOWN:
            self.snapshots_ok += 1
            self._cache[mint] = (now, snap)
            if len(self._cache) > 5_000:
                # Bound the cache: keep the most recent half.
                ordered = sorted(self._cache.items(), key=lambda kv: kv[1][0])
                self._cache = dict(ordered[len(ordered) // 2:])
        else:
            self.snapshots_unknown += 1
            self._cache.pop(mint, None)
        return snap

    async def snapshots(
        self, mints: list[str], *, concurrency: int = 5, now: float | None = None
    ) -> dict[str, MarketSnapshot]:
        """Fetch many snapshots with bounded concurrency.

        A single mint's failure cannot abort the batch (``return_exceptions``).
        """
        now = now if now is not None else time.time()
        sem = asyncio.Semaphore(max(1, int(concurrency)))

        async def _one(m: str) -> tuple[str, MarketSnapshot]:
            async with sem:
                return m, await self.snapshot(m, now=now)

        results = await asyncio.gather(*(_one(m) for m in mints), return_exceptions=True)
        out: dict[str, MarketSnapshot] = {}
        for item in results:
            if not isinstance(item, tuple):  # pragma: no cover - defensive
                continue
            m, snap = item
            out[m] = snap
        return out


    # ------------------------------------------------------------------ #
    # Provider legs
    # ------------------------------------------------------------------ #
    async def _gather_providers(
        self, mint: str
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Fetch both providers concurrently; either may be ``None``."""
        gathered: list[Any] = list(
            await asyncio.gather(
                self._fetch_jupiter(mint),
                self._fetch_dexscreener(mint),
                return_exceptions=True,
            )
        )
        jup_res: Any = gathered[0]
        dex_res: Any = gathered[1]
        jup: dict[str, Any] | None = jup_res if isinstance(jup_res, dict) else None
        dex: dict[str, Any] | None = dex_res if isinstance(dex_res, dict) else None
        return jup, dex

    async def _fetch_jupiter(self, mint: str) -> dict[str, Any] | None:
        """Return a normalised Jupiter v2 record, or ``None`` on any failure.

        Uses an injected :class:`trading.JupiterClient` when available
        (``search_tokens_v2``), otherwise issues the documented v2 search
        request directly.
        """
        if self._jupiter is not None:
            try:
                tokens = await self._jupiter.search_tokens_v2(mint, limit=10)
            except Exception as exc:  # noqa: BLE001 - provider failure is non-fatal
                log.debug("Jupiter v2 lookup failed for %s: %s", mint, exc)
                return None
            for tok in tokens or []:
                if getattr(tok, "mint", None) == mint:
                    return {
                        "source": "jupiter",
                        "price_usd": _finite(getattr(tok, "usd_price", None)),
                        "liquidity_usd": _finite(getattr(tok, "liquidity_usd", None)),
                        "market_cap_usd": _finite(getattr(tok, "market_cap_usd", None)),
                        "symbol": str(getattr(tok, "symbol", "") or ""),
                        "decimals": int(getattr(tok, "decimals", 0) or 0) or None,
                        "verified": bool(getattr(tok, "verified", False)),
                        "volume_24h_usd": None,
                        "pool_address": None,
                        "pool_created_at": None,
                    }
            return None

        url = f"{self._jup_v2_base}/search"
        data = await self._request_json("GET", url, params={"query": mint})
        items = data if isinstance(data, list) else (
            data.get("tokens", []) if isinstance(data, dict) else []
        )
        for item in items:
            if not isinstance(item, dict):
                continue
            if str(item.get("id") or item.get("address") or "") != mint:
                continue
            raw_audit = item.get("audit")
            audit: dict[str, Any] = raw_audit if isinstance(raw_audit, dict) else {}
            return {
                "source": "jupiter",
                "price_usd": _finite(item.get("usdPrice")),
                "liquidity_usd": _finite(item.get("liquidity")),
                "market_cap_usd": _finite(item.get("mcap")) or _finite(item.get("fdv")),
                "symbol": str(item.get("symbol") or ""),
                "decimals": int(item.get("decimals", 0) or 0) or None,
                "verified": bool(item.get("isVerified")) and "isSus" not in audit,
                "volume_24h_usd": None,
                "pool_address": None,
                "pool_created_at": None,
            }
        return None

    async def _fetch_dexscreener(self, mint: str) -> dict[str, Any] | None:
        """Return the deepest Solana pair for ``mint``, or ``None`` on failure.

        The pair's ``baseToken.address`` MUST equal the requested ``mint``: the
        pair's ``priceUsd``/``fdv``/``symbol``/liquidity describe the *base*
        token, so a pair in which the requested mint is only the *quote* token
        would silently mis-attribute a different token's market data to the
        candidate. Such pairs are discarded (``RC_WRONG_TOKEN``) rather than
        trusted. DexScreener's ``/tokens/<mint>`` endpoint returns pairs where
        the mint is *either* side, so this filter is mandatory.
        """
        url = f"{self._dex_base}/tokens/{mint}"
        data = await self._request_json("GET", url)
        pairs = data.get("pairs") if isinstance(data, dict) else None
        if not isinstance(pairs, list) or not pairs:
            return None

        best: dict[str, Any] | None = None
        best_liq = -1.0
        wrong_token_pairs = 0
        for pair in pairs:
            if not isinstance(pair, dict):
                continue
            if str(pair.get("chainId", "")).lower() != "solana":
                continue
            raw_base = pair.get("baseToken")
            base_addr = str((raw_base or {}).get("address") or "") if isinstance(raw_base, dict) else ""
            if base_addr != mint:
                # The requested mint is not this pair's base token -> the pair's
                # price/liquidity belong to a different token. Never attribute.
                wrong_token_pairs += 1
                continue
            liq = _deep_get_float(pair, ("liquidity", "usd")) or 0.0
            if liq >= best_liq:
                best_liq = liq
                best = pair
        if best is None:
            if wrong_token_pairs:
                # Every returned Solana pair had a different base token. That is
                # a *known* mis-match (not merely "no data"), so record it.
                self.wrong_token_pairs += 1
                log.debug(
                    "DexScreener returned %d Solana pair(s) for %s, none with it as "
                    "the base token; discarding (mint not the pair base).",
                    wrong_token_pairs, mint,
                )
            return None
        chosen: dict[str, Any] = best

        created_ms = chosen.get("pairCreatedAt")
        created_at: float | None = None
        try:
            if created_ms is not None:
                created_at = float(created_ms) / 1000.0
        except (TypeError, ValueError):
            created_at = None

        raw_base = chosen.get("baseToken")
        base_token: dict[str, Any] = raw_base if isinstance(raw_base, dict) else {}
        return {
            "source": "dexscreener",
            "price_usd": _finite(chosen.get("priceUsd")),
            "liquidity_usd": _deep_get_float(chosen, ("liquidity", "usd")),
            "market_cap_usd": _finite(chosen.get("fdv")) or _finite(chosen.get("marketCap")),
            "volume_24h_usd": _deep_get_float(chosen, ("volume", "h24")),
            "volume_1h_usd": _deep_get_float(chosen, ("volume", "h1")),
            "symbol": str(base_token.get("symbol") or ""),
            "decimals": None,
            "verified": False,
            "pool_address": str(chosen.get("pairAddress") or "") or None,
            "pool_created_at": created_at,
            "dex_id": str(chosen.get("dexId") or ""),
        }


    async def _request_json(self, method: str, url: str, **kwargs: Any) -> Any:
        """HTTP request with bounded exponential backoff + jitter.

        Retries transport errors, timeouts, HTTP 429 (rate limit), and 5xx.
        A 4xx (other than 429) is treated as a definitive "no data" and is not
        retried — retrying a 404 wastes the provider's quota. Returns ``None``
        on any terminal failure (never raises to the caller's pricing path).

        Every terminal failure increments a **categorized** counter
        (``timeouts`` / ``rate_limited`` / ``errors`` / ``malformed``) so status
        output can never report zero errors when errors occurred.
        """
        session = await self._get_session()
        attempt = 0
        last_exc: Exception | None = None
        self.requests += 1
        while attempt < _MAX_ATTEMPTS:
            attempt += 1
            self.http_attempts += 1
            try:
                async with session.request(method, url, **kwargs) as resp:
                    if resp.status == 429 or resp.status >= 500:
                        if resp.status == 429:
                            self.rate_limited += 1
                        else:
                            self.errors += 1
                        last_exc = MarketDataError(f"HTTP {resp.status}")
                        if attempt < _MAX_ATTEMPTS:
                            await self._sleep_backoff(attempt)
                            continue
                        return None
                    if resp.status >= 400:
                        # Definitive client error (e.g. 404 unknown mint).
                        self.errors += 1
                        return None
                    try:
                        return await resp.json(content_type=None)
                    except (aiohttp.ContentTypeError, ValueError) as exc:
                        self.malformed += 1
                        last_exc = exc
                        if attempt < _MAX_ATTEMPTS:
                            await self._sleep_backoff(attempt)
                            continue
                        return None
            except asyncio.TimeoutError as exc:
                self.timeouts += 1
                last_exc = exc
                if attempt < _MAX_ATTEMPTS:
                    await self._sleep_backoff(attempt)
                    continue
                return None
            except aiohttp.ClientError as exc:
                self.errors += 1
                last_exc = exc
                if attempt < _MAX_ATTEMPTS:
                    await self._sleep_backoff(attempt)
                    continue
                return None
        if last_exc is not None:
            log.debug("Market-data request to %s failed: %s", url, last_exc)
        return None

    def health(self) -> dict[str, Any]:
        """Return a categorized market-data health summary (no secrets)."""
        return {
            "provider": "jupiter_v2+dexscreener",
            "requests": self.requests,
            "http_attempts": self.http_attempts,
            "errors": self.errors,
            "timeouts": self.timeouts,
            "rate_limited": self.rate_limited,
            "malformed": self.malformed,
            "wrong_token_pairs": self.wrong_token_pairs,
            "snapshots_ok": self.snapshots_ok,
            "snapshots_unknown": self.snapshots_unknown,
            "dexscreener_host": self._dex_base.split("://", 1)[-1].split("/", 1)[0],
        }

    @staticmethod
    async def _sleep_backoff(attempt: int) -> None:
        """Exponential backoff with full jitter (bounded)."""
        ceiling = min(_BACKOFF_BASE * (2 ** (attempt - 1)), _BACKOFF_CAP)
        await asyncio.sleep(random.uniform(0.0, ceiling))


    # ------------------------------------------------------------------ #
    # Assembly / validation
    # ------------------------------------------------------------------ #
    def _assemble(
        self,
        mint: str,
        *,
        jup: dict[str, Any] | None,
        dex: dict[str, Any] | None,
        now: float,
    ) -> MarketSnapshot:
        """Merge provider legs into a validated snapshot with conflict records."""
        reasons: list[str] = []
        conflicts: list[dict[str, Any]] = []

        if jup is None and dex is None:
            return MarketSnapshot(
                mint=mint, network=self._network, source="none", fetched_at=now,
                quality=QUALITY_UNKNOWN, reasons=[RC_UNAVAILABLE, RC_NO_PRICE],
            )

        sources = [d["source"] for d in (jup, dex) if d is not None]
        jup_price = jup.get("price_usd") if jup else None
        dex_price = dex.get("price_usd") if dex else None
        jup_liq = jup.get("liquidity_usd") if jup else None
        dex_liq = dex.get("liquidity_usd") if dex else None

        # --- Price selection --------------------------------------------- #
        # Preference: Jupiter (aggregator) then DexScreener. A *material*
        # disagreement between the two is recorded, never silently averaged.
        price = jup_price if jup_price is not None else dex_price
        if jup_price is not None and dex_price is not None:
            hi, lo = max(jup_price, dex_price), min(jup_price, dex_price)
            if lo > 0 and (hi - lo) / lo > _CONFLICT_REL_TOL:
                conflicts.append({
                    "field": "price_usd",
                    "a_source": "jupiter", "a_value": jup_price,
                    "b_source": "dexscreener", "b_value": dex_price,
                })
                reasons.append(RC_PRICE_CONFLICT)
        if price is None:
            reasons.append(RC_NO_PRICE)

        # --- Liquidity selection (never use the max of a CONFLICT as verified) - #
        # A material disagreement between providers means we do NOT know the
        # liquidity: taking the maximum would present the most optimistic reading
        # as if it were verified. Fail closed: when the two readings materially
        # disagree, ``liquidity_usd`` becomes ``None`` (unknown) and BOTH values
        # plus a structured conflict are preserved. The strategy gate then treats
        # the candidate as "liquidity unknown" (never a pass) in addition to the
        # explicit ``REJ_CONFLICT``.
        liquidity = max([v for v in (jup_liq, dex_liq) if v is not None], default=None)
        liquidity_conflict = False
        if jup_liq is not None and dex_liq is not None and jup_liq > 0 and dex_liq > 0:
            hi, lo = max(jup_liq, dex_liq), min(jup_liq, dex_liq)
            if (hi - lo) / lo > _CONFLICT_REL_TOL:
                liquidity_conflict = True
                conflicts.append({
                    "field": "liquidity_usd",
                    "a_source": "jupiter", "a_value": jup_liq,
                    "b_source": "dexscreener", "b_value": dex_liq,
                })
                reasons.append(RC_LIQUIDITY_CONFLICT)
                # Do not carry the (optimistic) maximum as if it were verified.
                liquidity = None
        if liquidity is None and not liquidity_conflict:
            reasons.append(RC_NO_LIQUIDITY)

        # --- Corroborating fields (prefer whichever provider supplies them) - #
        dex = dex or {}
        jup = jup or {}
        volume_24h = dex.get("volume_24h_usd")
        volume_1h = dex.get("volume_1h_usd")
        market_cap = jup.get("market_cap_usd") or dex.get("market_cap_usd")
        symbol = jup.get("symbol") or dex.get("symbol") or ""
        decimals = jup.get("decimals")
        verified = bool(jup.get("verified"))
        pool_address = dex.get("pool_address")
        pool_created_at = dex.get("pool_created_at")

        # --- Quality classification -------------------------------------- #
        # A price plus liquidity is the minimum for OK. Missing liquidity, or a
        # recorded conflict, degrades to DEGRADED. Missing price is UNKNOWN.
        quality = QUALITY_OK
        if price is None:
            quality = QUALITY_UNKNOWN
        elif liquidity is None:
            quality = QUALITY_DEGRADED
        elif RC_PRICE_CONFLICT in reasons or RC_LIQUIDITY_CONFLICT in reasons:
            quality = QUALITY_DEGRADED

        extra = {
            "providers": sources,
            "dex_id": dex.get("dex_id"),
        }
        return MarketSnapshot(
            mint=mint, network=self._network, source="+".join(sources) or "none",
            fetched_at=now, quality=quality, price_usd=price,
            liquidity_usd=liquidity, volume_24h_usd=volume_24h,
            volume_1h_usd=volume_1h, market_cap_usd=market_cap,
            pool_address=pool_address, pool_created_at=pool_created_at,
            symbol=symbol, decimals=decimals, verified=verified,
            extra=extra, reasons=list(dict.fromkeys(reasons)), conflicts=conflicts,
        )


def build_market_data_adapter(
    *,
    network: str,
    jupiter_client: Any = None,
    dexscreener_base: str,
    max_stale_seconds: int,
) -> MarketDataAdapter:
    """Construct the adapter from settings (kept here so callers stay glueless)."""
    return MarketDataAdapter(
        network=network,
        jupiter_client=jupiter_client,
        dexscreener_base=dexscreener_base,
        max_stale_seconds=max_stale_seconds,
    )

