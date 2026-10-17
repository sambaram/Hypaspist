"""
jito_bundle.py
==============
Jito **Block Engine** bundle builder + dispatcher (MEV landing for automated
trading).

Why this module exists
----------------------
A swap sent through the ordinary public RPC ``sendTransaction`` competes in the
same mempool as every sniper bot on Solana, and on a memecoin launch it is
routinely front-run or simply dropped. Jito's block engine accepts a *bundle*:
one or more fully-signed transactions that land atomically in a slot **only if**
a SOL tip is paid to one of Jito's tip accounts. That gives:

* **priority landing** at a specific slot (no mempool starvation), and
* **atomicity** — if the swap fails, the tip transaction fails with it, so we
  never pay an MEV tax for a reverted swap.

Design
------
* :func:`build_tip_instruction` appends a ``SystemProgram.transfer`` to a
  **randomly chosen** official tip account (a fixed tip account is a public
  fingerprint).
* :meth:`JitoDispatcher.send_bundle` POSTs ``sendBundle`` (JSON-RPC 2.0) and
  fails over across the region endpoints from :attr:`Settings.jito_endpoints`.
  Those are ordered with the operator's region first (``JITO_REGION``, default
  Frankfurt for a European VPS), then the remaining regions, so the lowest-ping
  engine answers the first bundle and becomes the sticky preference.
* The trading layer (``trading.execute_signed``) tries the bundle path and, on
  **any** Jito failure, falls back to a plain RPC ``sendTransaction`` with a
  ``ComputeBudgetProgram.set_compute_unit_price`` priority fee. A user's sell
  must never be blocked because a third-party block engine is down.

Correctness notes
-----------------
* Bundles only accept **fully signed** transactions; the caller signs first.
* ``simulateBundle`` is deliberately NOT used on the hot path: it would double
  latency during a sniping window. The pre-signing gate
  (``tx_gate.validate_and_simulate``) already ran a fail-closed simulation.
* Nothing here holds or decrypts key material; signing happens in
  :mod:`trading` / :mod:`burner_wallet`.
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
from dataclasses import dataclass, field
from typing import Any, Final

import aiohttp

from config import JITO_REGIONS, JITO_TIP_ACCOUNTS, settings

log = logging.getLogger(__name__)

#: Per-endpoint HTTP timeout (seconds). A sniping window is measured in
#: milliseconds, so we would rather fail over to the next region than wait.
_HTTP_TIMEOUT_SECONDS: Final[float] = 2.5

#: How long to wait for the engine's JSON-RPC reply to ``sendBundle``.
_RPC_TIMEOUT_SECONDS: Final[float] = 2.0

#: Jito exposes its bundle API under this path on every regional host.
_BUNDLE_PATH: Final[str] = "/api/v1/bundles"


class JitoError(RuntimeError):
    """A Jito bundle could not be built or dispatched."""


@dataclass(slots=True)
class BundleResult:
    """Outcome of a bundle submission attempt."""

    ok: bool
    bundle_id: str | None = None
    endpoint: str | None = None
    error: str | None = None
    attempts: list[str] = field(default_factory=list)


def pick_tip_account(rng: random.Random | None = None) -> str:
    """Return a random official Jito tip account (never a fixed fingerprint)."""
    chooser = rng if rng is not None else random
    return chooser.choice(JITO_TIP_ACCOUNTS)


def build_tip_instruction(payer: Any, *, lamports: int, tip_account: str | None = None) -> Any:
    """Return a ``SystemProgram.transfer`` of ``lamports`` to a Jito tip account.

    ``lamports <= 0`` returns ``None``: a Jito bundle with a zero tip is rejected,
    so the caller should then skip the bundle path entirely.
    """
    if lamports <= 0:
        return None
    from solders.pubkey import Pubkey
    from solders.system_program import transfer

    destination = Pubkey.from_string(tip_account or pick_tip_account())
    return transfer(
        {"from_pubkey": payer, "to_pubkey": destination, "lamports": int(lamports)}
    )


def _endpoint_base(endpoint: str) -> str:
    """Normalise an engine base URL (strip a trailing slash)."""
    return endpoint.rstrip("/")


def _endpoint_host(url: str) -> str:
    """Return only the host of a URL (drops scheme, path, query, credentials).

    Local copy of ``config._endpoint_host`` to avoid importing a private helper
    across modules; it must stay behaviourally identical.
    """
    if not url:
        return ""
    return url.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]


def region_of(endpoint: str) -> str:
    """Return the region name for a Block Engine URL (``"unknown"`` if foreign).

    Compares on the URL **host**, not the full string: an engine URL routinely
    carries the ``/api/v1/bundles`` path (that is what ``_BUNDLE_PATH`` appends),
    while :data:`config.JITO_REGIONS` stores bare hosts. Comparing the whole
    string would report every real endpoint as ``"unknown"``.

    Used for logging and diagnostics only — never for routing decisions, so a
    private/self-hosted engine URL simply reports ``"unknown"``.
    """
    host = _endpoint_host(endpoint or "").lower()
    if not host:
        return "unknown"
    for region, url in JITO_REGIONS.items():
        if host == _endpoint_host(url).lower():
            return region
    return "unknown"


def region_endpoint(region: str) -> str | None:
    """Return the ``sendBundle`` base URL for ``region`` (``None`` if unknown)."""
    return JITO_REGIONS.get((region or "").strip().lower())


class JitoDispatcher:
    """Owns the Block Engine HTTP session and the bundle/failover logic.

    One instance lives for the bot's lifetime and shares a single
    :class:`aiohttp.ClientSession`, so TLS setup is paid once while the tip
    account / endpoint choices are made per call.
    """

    def __init__(
        self,
        *,
        endpoints: tuple[str, ...] | None = None,
        session: aiohttp.ClientSession | None = None,
        enabled: bool | None = None,
    ) -> None:
        self._endpoints = endpoints or settings.jito_endpoints
        self._session = session
        self._owns_session = session is None
        self._enabled = settings.jito_enabled if enabled is None else enabled
        # Sticky endpoint: once one answers, prefer it (fewer wasted round-trips).
        self._preferred: str | None = None
        # Circuit breaker per endpoint, keyed to a *monotonic* deadline so it is
        # correct across the process lifetime.
        self._cooling: dict[str, float] = {}

    def __repr__(self) -> str:  # never leak a credentialed endpoint URL
        return f"JitoDispatcher(endpoints={len(self._endpoints)}, enabled={self._enabled})"

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #
    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=_HTTP_TIMEOUT_SECONDS)
            )
            self._owns_session = True
        return self._session

    async def close(self) -> None:
        """Close the owned HTTP session (no-op when it was injected)."""
        if self._session is not None and self._owns_session and not self._session.closed:
            await self._session.close()
        self._session = None

    # ------------------------------------------------------------------ #
    # Endpoint selection
    # ------------------------------------------------------------------ #
    def _ordered_endpoints(self) -> list[str]:
        """Return endpoints, preferred first, skipping any that are cooling down."""
        import time

        now = time.monotonic()
        ordered: list[str] = []
        if self._preferred:
            ordered.append(self._preferred)
        ordered.extend(e for e in self._endpoints if e not in ordered)
        return [e for e in ordered if self._cooling.get(e, 0.0) <= now]

    def _cool(self, endpoint: str, seconds: float = 30.0) -> None:
        """Open a short circuit for an endpoint that just failed hard."""
        import time

        self._cooling[endpoint] = time.monotonic() + seconds

    # ------------------------------------------------------------------ #
    # JSON-RPC plumbing
    # ------------------------------------------------------------------ #
    async def _rpc(self, endpoint: str, method: str, params: list[Any]) -> Any:
        """POST a JSON-RPC 2.0 request to ``endpoint`` and return ``result``.

        Raises :class:`JitoError` on transport failure or a JSON-RPC error so the
        caller can fail over to the next region.
        """
        session = await self._get_session()
        url = f"{_endpoint_base(endpoint)}{_BUNDLE_PATH}"
        payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        try:
            async with session.post(
                url,
                data=json.dumps(payload),
                headers={"Content-Type": "application/json"},
                timeout=aiohttp.ClientTimeout(total=_RPC_TIMEOUT_SECONDS),
            ) as resp:
                if resp.status != 200:
                    body = (await resp.text())[:200]
                    raise JitoError(f"HTTP {resp.status} from block engine: {body}")
                data = await resp.json(content_type=None)
        except asyncio.TimeoutError as exc:
            raise JitoError(f"{method} timed out after {_RPC_TIMEOUT_SECONDS}s") from exc
        except aiohttp.ClientError as exc:
            raise JitoError(f"{method} transport error: {type(exc).__name__}") from exc
        except json.JSONDecodeError as exc:
            raise JitoError(f"{method} returned a non-JSON body") from exc

        if not isinstance(data, dict):
            raise JitoError(f"{method} returned an unexpected payload type")
        if data.get("error"):
            raise JitoError(f"{method} rejected the request: {data['error']}")
        return data.get("result")

    # ------------------------------------------------------------------ #
    # Bundle dispatch
    # ------------------------------------------------------------------ #
    @staticmethod
    def _encode_tx(tx: Any) -> str:
        """Base64-encode a signed transaction for the bundle payload."""
        import base64

        return base64.b64encode(bytes(tx)).decode("ascii")

    async def send_bundle(self, transactions: list[Any]) -> BundleResult:
        """Submit a bundle of **signed** transactions across the region endpoints.

        Returns a :class:`BundleResult`; ``ok=False`` carries every attempt's
        failure so the caller can log a precise reason before falling back to RPC.
        """
        if not self._enabled:
            return BundleResult(ok=False, error="Jito is disabled (JITO_ENABLED=false).")
        if not transactions:
            return BundleResult(ok=False, error="Empty bundle refused.")

        try:
            encoded = [self._encode_tx(tx) for tx in transactions]
        except Exception as exc:  # noqa: BLE001 - a non-serializable tx is fail-closed
            return BundleResult(ok=False, error=f"Could not serialize the bundle: {exc}")

        attempts: list[str] = []
        endpoints = self._ordered_endpoints()
        if not endpoints:
            return BundleResult(
                ok=False, error="All Jito endpoints are in cooldown.", attempts=attempts
            )

        for endpoint in endpoints:
            try:
                result = await self._rpc(
                    endpoint, "sendBundle", [encoded, {"encoding": "base64"}]
                )
            except JitoError as exc:
                attempts.append(f"{endpoint}: {exc}")
                self._cool(endpoint)
                continue
            self._preferred = endpoint
            bundle_id = str(result) if result is not None else None
            log.info(
                "Jito bundle accepted by %s region=%s (id=%s).",
                endpoint, region_of(endpoint), bundle_id,
            )
            return BundleResult(
                ok=True, bundle_id=bundle_id, endpoint=endpoint, attempts=attempts
            )

        return BundleResult(ok=False, error="Every Jito endpoint failed.", attempts=attempts)

    async def get_tip_accounts(self) -> list[str]:
        """Fetch the live tip-account list, falling back to the static constant.

        The static list is authoritative enough for trading; this exists so an
        operator can verify it (tip-account drift is rare but real).
        """
        for endpoint in self._ordered_endpoints():
            try:
                result = await self._rpc(endpoint, "getTipAccounts", [])
            except JitoError:
                continue
            if isinstance(result, list) and all(isinstance(a, str) for a in result):
                return [str(a) for a in result]
        return list(JITO_TIP_ACCOUNTS)


def build_dispatcher(session: aiohttp.ClientSession | None = None) -> JitoDispatcher:
    """Construct the shared :class:`JitoDispatcher` from settings."""
    return JitoDispatcher(session=session)


__all__ = [
    "BundleResult",
    "JitoDispatcher",
    "JitoError",
    "build_dispatcher",
    "build_tip_instruction",
    "pick_tip_account",
    "region_endpoint",
    "region_of",
]
