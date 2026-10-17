"""
discovery.py
============
PHASE 8 — new-token / new-pool **discovery** for the local paper sniper.

What this does
--------------
Polls a Solana JSON-RPC endpoint (read-only ``getSignaturesForAddress`` +
``getTransaction``) for recent activity on the Pump.fun bonding-curve and
Raydium v4 programs, classifies each transaction as a token creation / initial
liquidity add / migration, and yields a :class:`DiscoveredToken`.

The classification heuristic is intentionally the **same** conservative one used
by ``sniper.SniperEngine._classify`` (a mint that first appears in the
post-token-balances of a successful Pump.fun/Raydium transaction). Unlike the
notify-only sniper, this module does **no** notification, builds **no**
transaction, and touches **no** wallet — it only produces candidates for the
paper pipeline.

Limitations (stated, not faked)
------------------------------
* RPC polling sees only what is inside the requested signature window and the
  provider's retention horizon. It is **not** a claim of complete new-token
  coverage.
* ``getSignaturesForAddress(<program>)`` returns every transaction in which the
  address appears as **any** account, not only transactions that *invoke* the
  program. In live mainnet samples this is a large fraction: a Raydium v4
  address is frequently referenced (as a routed account) by Pump.fun-AMM swaps
  that never call Raydium v4. Those are fetched and then correctly rejected by
  :meth:`_classify` (they do not invoke the program), so the *effective*
  discovery yield per window is far below the signature count.
* Within a bounded recent window, most transactions on these programs are
  *trades/sells* (the mint appears in both pre- and post-token-balances), and
  Pump.fun emits a large share of on-chain-error transactions. Token *creation*
  events are comparatively rare, so a small window can legitimately contain
  zero candidates. This is a coverage characteristic, not a bug.
* ``getSignaturesForAddress`` and ``getTransaction`` commitments are **pinned
  equal** (:data:`_DEFAULT_COMMITMENT`). Without this, the listing defaults to
  ``confirmed`` while ``getTransaction`` defaults to ``finalized``, so a
  freshly-confirmed signature is listed and then resolves to JSON ``null`` — a
  live run showed an entire 25-signature window coming back all-null.
* ``detected_at`` (when *we* observed it) is tracked separately from the
  provider-RPC ``blockTime`` (when the chain recorded it); the difference is the
  discovery latency and is reported, never hidden.
* A token without a credible price from :mod:`market_data` is *not* a candidate
  that can be filled — the paper engine handles that, not discovery.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import logging
import random
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Final

import aiohttp

from config import (
    PUMPFUN_EVENT_DISCRIMINATORS,
    PUMP_AMM_PROGRAM,
    PUMP_FUN_PROGRAM,
    RAYDIUM_CPMM_PROGRAM,
    RAYDIUM_V4_PROGRAM,
    validate_solana_pubkey,
)
from rpc_health import redact_rpc_url

log = logging.getLogger(__name__)

#: WSOL mint (memecoins pair against it; never a candidate itself).
WSOL_MINT: Final[str] = "So11111111111111111111111111111111111111112"

#: How many recent signatures to request per program per poll.
DEFAULT_BATCH: Final[int] = 25

#: Bounded retry/backoff for **transient** RPC failures (never a tight loop).
_MAX_ATTEMPTS: Final[int] = 3
_BACKOFF_BASE: Final[float] = 0.5
_BACKOFF_CAP: Final[float] = 8.0

#: Candidate lifecycle states (see the module docstring / docs).
STATE_DISCOVERED: Final[str] = "DISCOVERED"
STATE_ENRICHED: Final[str] = "ENRICHED"
STATE_RISK_CHECKED: Final[str] = "RISK_CHECKED"
STATE_ELIGIBLE: Final[str] = "ELIGIBLE"
STATE_REJECTED: Final[str] = "REJECTED"
STATE_PAPER_SIMULATED: Final[str] = "PAPER_SIMULATED"

#: Discovery reason codes (stable, machine-readable).
DRC_NEW_TOKEN: Final[str] = "NEW_TOKEN"
DRC_LIQUIDITY_ADD: Final[str] = "LIQUIDITY_ADD"
DRC_TX_ERROR: Final[str] = "TX_ERROR"
DRC_NOT_CANDIDATE: Final[str] = "NOT_A_CANDIDATE"
DRC_RPC_ERROR: Final[str] = "RPC_ERROR"
DRC_MALFORMED: Final[str] = "MALFORMED_TX"
DRC_CONFIG_ERROR: Final[str] = "CONFIG_ERROR"
DRC_INVALID_PROGRAM: Final[str] = "INVALID_PROGRAM_ID"
#: A token observed migrating from a bonding curve into an AMM pool.
DRC_MIGRATION: Final[str] = "MIGRATION"

#: Source labels (stable, machine-readable). These name the *venue whose
#: transaction created or migrated the token*, decoded from the invoked program
#: plus the authoritative Anchor event discriminator — never inferred from config.
SRC_PUMPFUN_CURVE: Final[str] = "pumpfun_curve"     # bonding-curve launch
SRC_PUMPFUN_AMM: Final[str] = "pumpfun_amm"         # PumpSwap pool / migration
SRC_RAYDIUM_V4: Final[str] = "raydium_v4"           # Raydium AMM v4
SRC_RAYDIUM_CPMM: Final[str] = "raydium_cpmm"       # Raydium CPMM (unsupported)
SRC_RAYDIUM: Final[str] = "raydium"                 # v4 invoked without a species id
SRC_UNKNOWN: Final[str] = "unknown"

#: JSON-RPC error codes that are **permanent** for a given request (retrying the
#: same request cannot succeed): -32602 invalid params (incl. ``WrongSize``),
#: -32600 invalid request, -32601 method not found.
_PERMANENT_RPC_CODES: Final[frozenset[int]] = frozenset({-32600, -32601, -32602})

#: ``-32015`` = "Transaction version (N) is not supported by the requesting
#: client". This is recoverable by re-requesting with the node's suggested
#: ``maxSupportedTransactionVersion`` — NOT a permanent configuration error.
RPC_UNSUPPORTED_TX_VERSION: Final[int] = -32015

#: The maximum supported-transaction-version we request first. If the node
#: rejects a versioned tx with ``-32015`` we retry once at version 1.
_MAX_TX_VERSION: Final[int] = 1

#: Commitment used for **both** ``getSignaturesForAddress`` and
#: ``getTransaction``. They MUST match: ``getSignaturesForAddress`` defaults to
#: ``confirmed`` while ``getTransaction`` defaults to ``finalized``, so a
#: freshly-listed (confirmed-but-not-yet-finalized) signature is returned by the
#: former and then resolves to JSON ``null`` from the latter. Pinning the same
#: commitment avoids that null gap. ``processed`` is rejected by several
#: providers ("Method does not support commitment below `confirmed`"), so
#: ``confirmed`` is the safe common denominator (it is the RPC default anyway).
_DEFAULT_COMMITMENT: Final[str] = "confirmed"

#: Reverse map: 8-byte Anchor event discriminator -> event name. Built from the
#: verified ``config.PUMPFUN_EVENT_DISCRIMINATORS`` table so a log line's first
#: eight bytes can be matched exactly. Only VERIFIED events are present; an
#: unrecognised ``Program data:`` line is never guessed.
_EVENT_BY_DISCRIMINATOR: Final[dict[tuple[int, ...], str]] = {
    tuple(v): name for name, v in PUMPFUN_EVENT_DISCRIMINATORS.items()
}

#: Anchor logs a base64 blob as ``Program data: <base64>``. This is the prefix we
#: match (case-sensitive, exactly as the runtime emits it).
_PROGRAM_DATA_PREFIX: Final[str] = "Program data: "


def _decode_program_data_events(tx: dict[str, Any]) -> set[str]:
    """Return the set of VERIFIED Anchor event names emitted by ``tx``.

    Anchor programs write ``Program data: <base64>`` lines into
    ``meta.logMessages``; the first eight decoded bytes are the event
    discriminator. We match those against the verified IDL table and return the
    matching event names. Unrecognised blobs and malformed base64 are **ignored**
    (never guessed). This is read-only and cannot raise.
    """
    events: set[str] = set()
    logs = (tx.get("meta") or {}).get("logMessages") or []
    if not isinstance(logs, list):
        return events
    for line in logs:
        if not isinstance(line, str) or not line.startswith(_PROGRAM_DATA_PREFIX):
            continue
        payload = line[len(_PROGRAM_DATA_PREFIX):].strip()
        if not payload:
            continue
        try:
            raw = base64.b64decode(payload, validate=True)
        except (ValueError, binascii.Error):  # malformed base64 -> not an event
            continue
        if len(raw) < 8:
            continue
        name = _EVENT_BY_DISCRIMINATOR.get(tuple(raw[:8]))
        if name is not None:
            events.add(name)
    return events




@dataclass(slots=True)
class DiscoveredToken:
    """A candidate mint detected by the discovery loop.

    ``detected_at`` is wall-clock time (epoch seconds) when this process first
    observed the candidate; ``chain_time`` is the RPC ``blockTime`` when the
    creating transaction was recorded (``None`` when the RPC omitted it). The
    gap between them is discovery latency.
    """

    mint: str
    source: str                      # "pumpfun_curve" | "pumpfun_amm" | "raydium_v4" | ...
    signature: str
    detected_at: float
    chain_time: float | None = None
    state: str = STATE_DISCOVERED
    reason: str = DRC_NEW_TOKEN
    #: Filled in as the candidate flows through the pipeline.
    notes: list[str] = field(default_factory=list)

    @property
    def dedupe_key(self) -> str:
        """Stable identity for restart-safe deduplication."""
        return f"{self.source}:{self.mint}"


class DiscoveryError(RuntimeError):
    """Raised internally on an RPC failure.

    ``permanent`` distinguishes a *configuration/permanent* error (e.g. an invalid
    program id -> JSON-RPC ``-32602 WrongSize``) from a *transient* one (timeout,
    429, 5xx). A permanent error must NOT be retried forever; the discovery loop
    surfaces it and stops hammering the endpoint.
    """

    def __init__(self, message: str, *, permanent: bool = False, code: int | None = None) -> None:
        super().__init__(message)
        self.permanent = permanent
        self.code = code


class DiscoveryConfigError(RuntimeError):
    """Raised at construction when discovery configuration is invalid.

    Kept distinct from :class:`DiscoveryError` so a bad program id fails *loudly
    and immediately* (at engine construction) rather than surfacing as a stream
    of identical RPC errors every poll interval.
    """


class NewTokenDiscovery:
    """Read-only polling discovery loop for new Solana tokens/pools.

    Parameters
    ----------
    rpc_url:
        Read-only Solana JSON-RPC endpoint.
    programs:
        Program ids to scan (defaults: Pump.fun + Raydium v4). Every id is
        validated with the project's Solana public-key parser at construction;
        an invalid id raises :class:`DiscoveryConfigError`.
    batch:
        Signatures requested per program per poll.
    lookback_seconds:
        A signature whose ``blockTime`` is older than this is skipped (bounded
        lookback window). ``None`` disables the window.
    session:
        Optional shared :class:`aiohttp.ClientSession`.
    fetch_concurrency:
        Maximum number of ``getTransaction`` calls issued in parallel within one
        tick. **Default 1 preserves the historical sequential behaviour.** A
        bounded value > 1 reduces detection latency (measured: ~103 ms/tx
        sequential) but the caller must respect the endpoint's rate limit; the
        cooperative 429 breaker still aborts the tick when throttled.
    min_request_interval_s:
        Minimum spacing between *starts* of consecutive RPC requests (global
        pacing). ``0.0`` (default) imposes no pacing. This is applied even when
        ``fetch_concurrency > 1`` so aggregate request rate need not increase.
    """

    def __init__(
        self,
        *,
        rpc_url: str,
        programs: tuple[str, ...] = (PUMP_FUN_PROGRAM, RAYDIUM_V4_PROGRAM),
        batch: int = DEFAULT_BATCH,
        lookback_seconds: int | None = 3_600,
        session: aiohttp.ClientSession | None = None,
        request_timeout: float = 12.0,
        validate_programs: bool = True,
        fetch_concurrency: int = 1,
        min_request_interval_s: float = 0.0,
    ) -> None:
        # Validate program ids up-front (fail loudly, not with a repeating
        # ``WrongSize`` every poll). A program id that does not decode to 32
        # bytes can never be a valid ``getSignaturesForAddress`` param.
        if validate_programs:
            invalid = [p for p in programs if not validate_solana_pubkey(str(p))]
            if invalid:
                raise DiscoveryConfigError(
                    "Invalid Solana program id(s): "
                    + ", ".join(repr(p) for p in invalid)
                    + ". A program id must be base58 decoding to exactly 32 bytes; "
                    "an invalid id is rejected by JSON-RPC with '-32602 WrongSize'."
                )
        self._rpc_url = rpc_url
        self._programs = tuple(str(p) for p in programs)
        self._batch = max(1, int(batch))
        self._lookback = lookback_seconds
        self._session = session
        self._owns_session = session is None
        self._timeout = float(request_timeout)
        #: Bounded intra-tick fetch parallelism (default 1 = historical behaviour).
        self._fetch_concurrency = max(1, int(fetch_concurrency))
        #: Global minimum spacing between request starts (0.0 = no pacing).
        self._min_request_interval_s = max(0.0, float(min_request_interval_s))
        #: Monotonic timestamp of the last request start (for global pacing).
        self._last_request_started_at = 0.0
        #: Serialises the pacing + concurrency gate; held only while *starting* a
        #: request, never across the whole fetch, so it cannot throttle throughput
        #: beyond the configured limits.
        self._fetch_gate = asyncio.Semaphore(self._fetch_concurrency)
        self._pace_lock = asyncio.Lock()
        self._rpc_id = 0
        self._seen: set[str] = set()
        #: Seen *mints* (bounded), so the same token is not emitted twice across a
        #: launch and a later migration/pool event. Distinct from ``_seen`` (which
        #: dedupes signatures). Restart-safe dedupe is layered on by the ledger.
        self._seen_mints: set[str] = set()
        #: Per-process seen set (bounded). Restart-safe dedupe is layered on top
        #: by the ledger's persistent idempotency (see ``paper_sniper``).
        #: ---- Counters (each measures ONE distinct thing; never conflated) ----
        #: Signature-listing RPC calls attempted (getSignaturesForAddress).
        self.signature_polls = 0
        #: Transactions we actually fetched via getTransaction (non-null results).
        self.tx_fetched = 0
        #: getTransaction returned JSON null (a normal "not found") — NOT an error.
        self.tx_null = 0
        #: Fetched transactions that were a JSON object and reached ``_classify``
        #: (i.e. a *successful parse*). This is the denominator for classification
        #: rates; it equals ``tx_fetched`` minus non-object ("malformed") results.
        self.tx_parsed_ok = 0
        #: Fetched but NOT a JSON object (a genuine malformed result). This is the
        #: ONLY meaning of ``tx_parse_errors`` in :meth:`health`.
        self.tx_parse_errors = 0
        #: Unexpected exceptions raised while inspecting a *fetched* transaction
        #: (e.g. a bug in classification). Distinct from ``tx_parse_errors``
        #: (malformed result) so an internal error cannot masquerade as bad data.
        self.tx_inspect_errors = 0
        #: Fetched, parseable, but the chain recorded ``meta.err`` set — i.e. the
        #: transaction FAILED ON-CHAIN. This is a SUBSET of ``tx_parsed_ok`` (and
        #: of ``tx_fetched``); it is NOT a parser failure and NOT an RPC error.
        self.tx_onchain_errors = 0
        #: Fetched, parseable, succeeded on-chain, but did not match the
        #: discovery heuristic (not a Pump/Raydium invocation, or no new mint).
        #: This is the correct "looked at it, not a candidate" denominator.
        self.tx_not_candidate = 0
        #: Fetched, parseable, succeeded on-chain AND matched the heuristic
        #: (== candidates produced by this scanner). Subset of ``tx_parsed_ok``.
        self.tx_classified = 0
        #: Parseable, succeeded, invoked Pump/Raydium, and DID introduce a new
        #: mint — i.e. the parser *should* classify it. Should equal
        #: ``tx_classified``; a divergence indicates a parser defect.
        self.tx_new_mint_events = 0
        #: A launch/migration candidate whose mint was already emitted this
        #: process (e.g. a create followed by a migration). Counted, never
        #: re-emitted. Bounded process-local; the ledger adds restart-safety.
        self.tx_duplicate_events = 0
        #: ---- Per-source metrics (denominators are explicit) ----------------- #
        #: Transactions that *invoke* each recognised program and were inspected.
        self.inspected_by_source: dict[str, int] = {}
        #: Confirmed launch/migration candidates produced, per source.
        self.launches_by_source: dict[str, int] = {}
        #: Duplicate (already-seen mint) events, per attributed source.
        self.duplicates_by_source: dict[str, int] = {}
        #: Recognised-program transactions we could NOT confirm a launch for
        #: (unsupported pattern for that source).
        self.unsupported_by_source: dict[str, int] = {}
        #: Count of VERIFIED Anchor events decoded per event name (observability).
        self.events_by_source: dict[str, int] = {}
        #: RPC-level failures (transport/timeout/HTTP/RPC-error), any method.
        self.rpc_errors = 0
        #: RPC failures classified as permanent (bad config; not retryable).
        self.rpc_permanent_errors = 0
        #: Per-category RPC failure reasons, e.g. {"getTransaction:timeout": 2}.
        self.rpc_error_reasons: dict[str, int] = {}
        #: Classified candidate mints produced.
        self.candidates_found = 0
        #: Set when a permanent (non-retryable) error was seen, so the loop can
        #: stop retrying and surface the configuration problem instead.
        self.permanent_error: str | None = None
        #: Consecutive transient failures (drives the bounded backoff).
        self.consecutive_failures = 0
        #: Monotonic deadline before which we must NOT issue more RPC requests,
        #: set when a 429 exhausts its retries. This is a cooperative circuit
        #: breaker: it stops a rate-limited window from turning into N x 3
        #: immediate retries (the behaviour that amplifies 429s). Monotonic so a
        #: wall-clock change cannot disable it.
        self._rate_limit_until: float = 0.0
        #: How many times the breaker deferred work (a tick/segment was paused).
        self.rate_limit_pauses = 0

    def _rate_limited(self) -> bool:
        """True when the circuit breaker says we must not send more requests."""
        return time.monotonic() < self._rate_limit_until

    def _trip_rate_breaker(self) -> None:
        """Open the breaker for one backoff window after a 429 exhausts retries."""
        ceiling = min(_BACKOFF_BASE * (2 ** (_MAX_ATTEMPTS - 1)), _BACKOFF_CAP)
        self._rate_limit_until = time.monotonic() + ceiling
        self.rate_limit_pauses += 1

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
        """Close the HTTP session when we own it."""
        if self._owns_session and self._session is not None and not self._session.closed:
            await self._session.close()

    # ------------------------------------------------------------------ #
    # Request construction (pure, unit-testable)
    # ------------------------------------------------------------------ #
    @staticmethod
    def build_signatures_request(
        program: str, *, batch: int, rpc_id: int
    ) -> dict[str, Any]:
        """Build a well-formed ``getSignaturesForAddress`` JSON-RPC request.

        The address is the **full** base58 public key (never truncated), and the
        options object carries a bounded ``limit``. Raises
        :class:`DiscoveryConfigError` if the address is not a valid public key, so
        an invalid id can never reach the wire.
        """
        if not validate_solana_pubkey(str(program)):
            raise DiscoveryConfigError(
                f"refusing to build getSignaturesForAddress with invalid address "
                f"{program!r} (must decode to 32 bytes)"
            )
        limit = max(1, int(batch))
        return {
            "jsonrpc": "2.0",
            "id": int(rpc_id),
            "method": "getSignaturesForAddress",
            # Params is a positional array: [address, {limit, commitment}].
            # ``commitment`` is pinned so it matches the ``getTransaction``
            # request (see ``_DEFAULT_COMMITMENT``); otherwise a fresh signature
            # can be listed here and then return null from ``getTransaction``.
            "params": [str(program), {"limit": limit, "commitment": _DEFAULT_COMMITMENT}],
        }

    # ------------------------------------------------------------------ #
    # Error categorization
    # ------------------------------------------------------------------ #
    def _note_rpc_error(self, method: str, reason: str, *, permanent: bool = False) -> None:
        """Record one RPC failure under a stable ``method:reason`` key."""
        key = f"{method}:{reason}"
        self.rpc_error_reasons[key] = self.rpc_error_reasons.get(key, 0) + 1
        self.rpc_errors += 1
        if permanent:
            self.rpc_permanent_errors += 1

    @staticmethod
    def _classify_exception(exc: BaseException) -> tuple[str, bool]:
        """Map an exception to a ``(reason_code, permanent)`` pair.

        Reason codes: ``timeout``, ``rate_limited``, ``transport_error``,
        ``http_4xx``, ``http_5xx``, ``rpc_error``, ``permanent_rpc_error``.
        """
        if isinstance(exc, asyncio.TimeoutError):
            return "timeout", False
        if isinstance(exc, DiscoveryError) and exc.permanent:
            return "permanent_rpc_error", True
        if isinstance(exc, DiscoveryError):
            msg = str(exc)
            if "429" in msg:
                return "rate_limited", False
            if "HTTP 5" in msg:
                return "http_5xx", False
            if "HTTP 4" in msg:
                return "http_4xx", True
            return "rpc_error", False
        return "transport_error", False

    # ------------------------------------------------------------------ #
    # RPC
    # ------------------------------------------------------------------ #
    async def _rpc(self, method: str, params: list[Any]) -> Any:
        """Read-only JSON-RPC ``POST`` with bounded retry for *transient* errors.

        Raises :class:`DiscoveryError`. A **permanent** error (JSON-RPC
        ``-32600/-32601/-32602`` or a 4xx) is marked ``permanent=True`` and is not
        retried — retrying an invalid-parameter request cannot succeed and would
        just repeat ``WrongSize`` every interval.

        Every failure is counted once, under a categorized ``method:reason`` key
        (see :meth:`_note_rpc_error`), so status output can never report zero
        errors when errors occurred.
        """
        session = await self._get_session()
        attempt = 0
        last: Exception | None = None
        while attempt < _MAX_ATTEMPTS:
            attempt += 1
            self._rpc_id += 1
            payload = {
                "jsonrpc": "2.0", "id": self._rpc_id, "method": method, "params": params,
            }
            try:
                await self._pace()
                async with session.post(self._rpc_url, json=payload) as resp:
                    if resp.status >= 500 or resp.status == 429:
                        reason = "rate_limited" if resp.status == 429 else "http_5xx"
                        if attempt < _MAX_ATTEMPTS:
                            await self._sleep_backoff(attempt)
                            continue
                        self._note_rpc_error(method, reason)
                        if resp.status == 429:
                            # Open the cooperative breaker so the REST of this tick
                            # does not immediately re-hammer the endpoint.
                            self._trip_rate_breaker()
                        raise DiscoveryError(f"HTTP {resp.status} from RPC (transient)")
                    if resp.status >= 400:
                        # 4xx (other than 429): a definitive client error.
                        self._note_rpc_error(method, "http_4xx", permanent=True)
                        raise DiscoveryError(
                            f"HTTP {resp.status} from RPC (permanent)", permanent=True
                        )
                    data = await resp.json(content_type=None)
            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                if attempt < _MAX_ATTEMPTS:
                    await self._sleep_backoff(attempt)
                    continue
                reason, _ = self._classify_exception(exc)
                self._note_rpc_error(method, reason)
                raise DiscoveryError(f"RPC {reason}: {type(exc).__name__}") from exc
            if isinstance(data, dict) and data.get("error"):
                err = data["error"]
                code = err.get("code") if isinstance(err, dict) else None
                msg = err.get("message") if isinstance(err, dict) else str(err)
                # -32015 (unsupported tx version) is recoverable by the caller
                # via a version bump; it is neither permanent nor a generic error,
                # and it is NOT counted as a failure (it is handled internally).
                if code == RPC_UNSUPPORTED_TX_VERSION:
                    raise DiscoveryError(
                        f"unsupported tx version from {method}", code=code
                    )
                permanent = isinstance(code, int) and code in _PERMANENT_RPC_CODES
                self._note_rpc_error(
                    method, "permanent_rpc_error" if permanent else "rpc_error",
                    permanent=permanent,
                )
                raise DiscoveryError(
                    f"RPC error ({method}): code={code} message={msg}",
                    permanent=permanent, code=code if isinstance(code, int) else None,
                )
            if not isinstance(data, dict) or "result" not in data:
                # A 200 with no result/error is malformed.
                self._note_rpc_error(method, "malformed_response")
                raise DiscoveryError(f"malformed JSON-RPC response from {method}")
            return data.get("result")
        # Unreachable; the loop either returns or raises.
        raise last or DiscoveryError("RPC failed")

    @staticmethod
    async def _sleep_backoff(attempt: int) -> None:
        """Exponential backoff with full jitter (bounded)."""
        ceiling = min(_BACKOFF_BASE * (2 ** (attempt - 1)), _BACKOFF_CAP)
        await asyncio.sleep(random.uniform(0.0, ceiling))

    async def _pace(self) -> None:
        """Enforce the global minimum spacing between request starts.

        No-op when ``min_request_interval_s`` is 0 (the default). When set, it
        spaces the *starts* of consecutive requests so bounded concurrency does
        not raise the aggregate request rate against a rate-limited endpoint.
        """
        if self._min_request_interval_s <= 0.0:
            return
        async with self._pace_lock:
            now = time.monotonic()
            wait = self._min_request_interval_s - (now - self._last_request_started_at)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_request_started_at = time.monotonic()


    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    async def poll_once(self, *, now: float | None = None) -> list[DiscoveredToken]:
        """Return the newly discovered candidates from one poll tick.

        A failure on one program or one signature never aborts the tick: each is
        caught, counted, and logged. Candidates already seen this process are
        skipped. The returned list preserves discovery order.

        A **permanent** error (invalid params, bad program id) stops the tick and
        sets :attr:`permanent_error`; subsequent ticks short-circuit so the
        endpoint is not hammered with a request that can never succeed.
        """
        now = now if now is not None else time.time()
        if self.permanent_error is not None:
            return []  # a permanent config error was already surfaced
        candidates: list[DiscoveredToken] = []
        for program in self._programs:
            # Cooperative rate-limit breaker: if a previous 429 opened it, stop
            # this tick instead of hammering the endpoint. Work resumes next tick.
            if self._rate_limited():
                log.debug("Discovery tick paused by rate-limit breaker.")
                break
            self.signature_polls += 1
            try:
                request = self.build_signatures_request(
                    program, batch=self._batch, rpc_id=self._rpc_id + 1
                )
                signatures = await self._rpc(
                    str(request["method"]), list(request["params"])
                )
            except DiscoveryError as exc:
                self._record_rpc_failure(program, exc)
                if exc.permanent:
                    return candidates  # surfaced; stop retrying this tick
                continue
            self.consecutive_failures = 0
            if not isinstance(signatures, list):
                continue
            # Filter to unseen signatures first (cheap), then fetch with bounded
            # concurrency. ``fetch_concurrency`` defaults to 1, which reproduces
            # the historical sequential fetch exactly (order and counters).
            pending: list[tuple[str, dict[str, Any]]] = []
            for entry in signatures:
                if not isinstance(entry, dict):
                    continue
                sig = entry.get("signature")
                if not sig or sig in self._seen:
                    continue
                self._seen.add(sig)
                pending.append((str(sig), entry))
            if not pending:
                self._trim_seen()
                continue

            async def _fetch_one(sig: str, entry: dict[str, Any]) -> DiscoveredToken | None:
                # Respect the breaker + fetch gate at the point of issuing work.
                if self._rate_limited():
                    return None
                async with self._fetch_gate:
                    if self._rate_limited():
                        return None
                    try:
                        return await self._inspect(sig, entry, now=now)
                    except DiscoveryError as exc:
                        # A per-transaction RPC failure (already counted by _rpc).
                        log.debug("Discovery getTransaction failed for %s: %s", sig[:12], exc)
                        return None
                    except Exception as exc:  # noqa: BLE001 - one bad tx must not kill the tick
                        log.debug("Discovery inspect failed for %s: %s", sig[:12], exc)
                        self.tx_inspect_errors += 1
                        return None

            results = await asyncio.gather(
                *(_fetch_one(sig, entry) for sig, entry in pending),
                return_exceptions=True,
            )
            for result in results:
                if isinstance(result, DiscoveredToken):
                    self.candidates_found += 1
                    candidates.append(result)
            self._trim_seen()
        return candidates

    def _record_rpc_failure(self, program: str, exc: DiscoveryError) -> None:
        """Log an RPC failure with the RPC **host redacted** and the full address.

        The full program id is logged (it is public configuration, not a secret);
        the RPC URL is reduced to its host so no API token can leak.
        """
        host = redact_rpc_url(self._rpc_url)
        self.consecutive_failures += 1
        if exc.permanent:
            self.permanent_error = str(exc)
            log.error(
                "Discovery PERMANENT configuration error talking to %s for program "
                "%s: %s — discovery will not retry until the configuration is fixed.",
                host, program, exc,
            )
        else:
            log.warning(
                "Discovery transient RPC failure on %s for program %s (attempt %d): %s",
                host, program, self.consecutive_failures, exc,
            )

    def _trim_seen(self) -> None:
        """Bound the in-process seen sets (oldest signatures/mints dropped)."""
        if len(self._seen) > 20_000:
            self._seen = set(list(self._seen)[-5_000:])
        if len(self._seen_mints) > 20_000:
            self._seen_mints = set(list(self._seen_mints)[-5_000:])

    def health(self) -> dict[str, Any]:
        """Return a redacted discovery-health summary for the status report.

        ``permanent_error`` (if set) is a configuration fault that the operator
        must fix; it is **not** a transient condition, so the loop stops retrying.
        Counters are distinct and include explicit **denominators** so rates can
        be computed without conflating conditions:

        * ``tx_fetched``       = ``tx_parsed_ok`` + ``tx_malformed``
        * ``tx_parsed_ok``     = ``tx_onchain_errors`` + ``tx_not_candidate``
                                 + ``tx_classified``
        * ``tx_onchain_errors`` is a SUBSET of ``tx_parsed_ok`` (chain-failed tx),
          NOT a parser failure and NOT an RPC error.
        """
        parsed = self.tx_parsed_ok
        fetched = self.tx_fetched
        return {
            "rpc_host": redact_rpc_url(self._rpc_url),
            "programs": list(self._programs),
            "permanent_error": self.permanent_error,
            "consecutive_transient_failures": self.consecutive_failures,
            "signature_polls": self.signature_polls,
            "candidates_found": self.candidates_found,
            # --- Denominators ------------------------------------------------- #
            "tx_fetched": fetched,
            "tx_parsed_ok": parsed,
            "tx_malformed": self.tx_parse_errors,
            "tx_null": self.tx_null,
            # --- Outcome breakdown (all subsets of tx_parsed_ok) -------------- #
            "tx_onchain_errors": self.tx_onchain_errors,
            "tx_not_candidate": self.tx_not_candidate,
            "tx_classified": self.tx_classified,
            "tx_new_mint_events": self.tx_new_mint_events,
            "tx_duplicate_events": self.tx_duplicate_events,
            # --- Per-source metrics (denominators explicit) ------------------- #
            #: Transactions invoking each recognised program that were inspected.
            "inspected_by_source": dict(self.inspected_by_source),
            #: Confirmed launch/migration candidates per source.
            "launches_by_source": dict(self.launches_by_source),
            #: Duplicate (already-seen mint) events per source.
            "duplicates_by_source": dict(self.duplicates_by_source),
            #: Recognised-program transactions with no confirmable launch pattern.
            "unsupported_by_source": dict(self.unsupported_by_source),
            #: Verified Anchor events decoded (by name) across inspected txs.
            "events_by_source": dict(self.events_by_source),
            "tx_parse_errors": self.tx_parse_errors,
            "tx_inspect_errors": self.tx_inspect_errors,
            # --- Rates (guarded against divide-by-zero) ----------------------- #
            "onchain_error_rate": (self.tx_onchain_errors / parsed) if parsed else None,
            "parse_ok_rate": (parsed / fetched) if fetched else None,
            "classification_rate": (self.tx_classified / parsed) if parsed else None,
            "rpc_errors": self.rpc_errors,
            "rpc_permanent_errors": self.rpc_permanent_errors,
            "rpc_error_reasons": dict(self.rpc_error_reasons),
            # Cooperative rate-limit circuit breaker: how many times a tick was
            # paused because the endpoint returned 429. A non-zero value with a
            # healthy provider means individual requests were throttled (not that
            # the endpoint is down).
            "rate_limit_pauses": self.rate_limit_pauses,
            "rate_limited_now": self._rate_limited(),
        }

    async def _inspect(
        self, signature: Any, entry: dict[str, Any], *, now: float
    ) -> DiscoveredToken | None:
        """Fetch one transaction and classify it (or ``None`` when not a candidate).

        Counter semantics (each incremented exactly once; denominators are
        explicit so rates are computable without conflating conditions):
        * ``tx_null``          — ``getTransaction`` returned JSON ``null`` (a normal
                                 "not found"; **not** an error).
        * ``tx_parse_errors``  — result arrived but was not a JSON object (malformed).
        * ``tx_fetched``       — a non-null object was fetched (``= tx_parsed_ok +
                                 tx_parse_errors``).
        * ``tx_parsed_ok``     — fetched AND a JSON object → reached ``_classify``.
        * ``tx_onchain_errors``— subset of ``tx_parsed_ok``: ``meta.err`` was set
                                 (the chain recorded a FAILED transaction). This is
                                 neither a parser failure nor an RPC error.
        * ``tx_not_candidate`` — subset of ``tx_parsed_ok``: succeeded on-chain but
                                 did not match the heuristic.
        * ``tx_classified``    — subset of ``tx_parsed_ok``: matched → candidate.
        RPC failures raise :class:`DiscoveryError` and are counted by ``_rpc``.
        """
        # Lookback window uses the signature listing's blockTime cheaply, before
        # paying for a full getTransaction.
        block_time = entry.get("blockTime")
        if self._lookback is not None and isinstance(block_time, (int, float)):
            if (now - float(block_time)) > self._lookback:
                return None
        sig = str(signature)
        tx = await self._get_transaction(sig)
        if tx is None:
            # A null result is a normal outcome (pruned / not yet available).
            self.tx_null += 1
            return None
        if not isinstance(tx, dict):
            # A non-object, non-null result is genuinely malformed.
            self.tx_fetched += 1
            self.tx_parse_errors += 1
            return None
        self.tx_fetched += 1
        # Classify inside a guard so an internal error is accounted here (keeping
        # the ``tx_parsed_ok`` denominator sum-balanced) and never leaks into the
        # malformed-result counter. A parseable tx that fails classification is
        # counted as an inspect error, not as bad data.
        try:
            candidate = self._classify(tx, sig, now=now)
        except Exception:  # noqa: BLE001 - a classifier bug must be visible + counted
            self.tx_inspect_errors += 1
            log.exception("Discovery classification failed for %s", sig[:12])
            return None
        # Only a fully-classified transaction enters the parsed_ok denominator, so
        # ``tx_parsed_ok == tx_onchain_errors + tx_not_candidate + tx_classified``
        # always holds exactly.
        self.tx_parsed_ok += 1
        return candidate

    async def _get_transaction(self, signature: str) -> Any:
        """Fetch a parsed transaction, retrying once at a higher tx version.

        Nodes reject versioned (v0+) transactions when the request pins
        ``maxSupportedTransactionVersion`` too low, returning JSON-RPC ``-32015``
        ("Transaction version (N) is not supported"). That is recoverable by
        re-requesting with the node's suggested version — so we retry **once**
        with ``maxSupportedTransactionVersion: 1`` rather than treating it as a
        hard error or an endless retry. Raises :class:`DiscoveryError` for any
        genuinely unrecoverable RPC failure.
        """
        txs = "jsonParsed"
        for version in range(0, _MAX_TX_VERSION + 1):
            try:
                return await self._rpc(
                    "getTransaction",
                    [signature, {
                        "encoding": txs,
                        "maxSupportedTransactionVersion": version,
                        # Match the commitment used to LIST the signature, so a
                        # recently-confirmed signature is not silently null.
                        "commitment": _DEFAULT_COMMITMENT,
                    }],
                )
            except DiscoveryError as exc:
                if exc.code == RPC_UNSUPPORTED_TX_VERSION and version < _MAX_TX_VERSION:
                    continue  # retry once with the higher supported version
                raise
        return None  # pragma: no cover - loop always returns or raises

    def _classify(
        self, tx: dict[str, Any], signature: str, *, now: float
    ) -> DiscoveredToken | None:
        """Classify a parsed transaction as a new-token / LP-add candidate.

        Conservative and identical in spirit to ``sniper.SniperEngine._classify``:
        only successful Pump.fun/Raydium transactions that introduce a mint in
        the post-token-balances (absent from the pre-balances) qualify.

        A transaction the chain recorded with ``meta.err`` set is counted as an
        on-chain error (expected noise) and skipped — it is **not** a parser
        failure and must never inflate the parse-error counter. All outcome
        counters here are SUBSETS of ``tx_parsed_ok``.
        """
        meta = tx.get("meta") or {}
        if meta.get("err") is not None:
            # The chain recorded this transaction as FAILED. This is an on-chain
            # outcome, not a parser failure; it is a subset of tx_parsed_ok.
            self.tx_onchain_errors += 1
            return None

        program_ids = self._invoked_programs(tx)
        is_pump = PUMP_FUN_PROGRAM in program_ids
        is_ray = RAYDIUM_V4_PROGRAM in program_ids
        is_pump_amm = PUMP_AMM_PROGRAM in program_ids
        is_ray_cpmm = RAYDIUM_CPMM_PROGRAM in program_ids
        # A transaction that invokes none of the recognised launch/AMM programs is
        # not a candidate for us (it may merely *reference* a program id).
        if not (is_pump or is_ray or is_pump_amm or is_ray_cpmm):
            self.tx_not_candidate += 1
            return None

        # Decode the VERIFIED Anchor events actually emitted by this transaction.
        events = _decode_program_data_events(tx)
        self._record_source_observation(program_ids, events)

        # Determine the venue that produced the event, then confirm with the
        # authoritative event discriminator where one exists.
        source, reason = self._attribute_source(
            program_ids, events, is_pump=is_pump, is_ray=is_ray,
            is_pump_amm=is_pump_amm, is_ray_cpmm=is_ray_cpmm,
        )

        pre = {b.get("mint") for b in (meta.get("preTokenBalances") or [])}
        post = {b.get("mint") for b in (meta.get("postTokenBalances") or [])}
        new_mints = sorted(m for m in post if m and m not in pre and m != WSOL_MINT)
        if not new_mints:
            self.tx_not_candidate += 1
            # A recognised program was invoked, but no launch/creation/migration
            # event was confirmed -> an unsupported (or non-launch) pattern for
            # that source. Tally it so gaps are visible rather than silent.
            if is_pump:
                self._note_unsupported(SRC_PUMPFUN_CURVE)
            if is_pump_amm:
                self._note_unsupported(SRC_PUMPFUN_AMM)
            if is_ray:
                self._note_unsupported(SRC_RAYDIUM_V4)
            if is_ray_cpmm:
                self._note_unsupported(SRC_RAYDIUM_CPMM)
            return None

        # Pick a DETERMINISTIC mint (sorted) rather than an arbitrary set order.
        mint = new_mints[0]

        # Deduplicate across launch and pool/migration events: the same mint can
        # be seen more than once (e.g. a create followed by a migration). The
        # FIRST observation wins; later ones are counted as duplicates and are
        # never re-emitted as a new candidate.
        if mint in self._seen_mints:
            self.tx_duplicate_events += 1
            self.duplicates_by_source[source] = self.duplicates_by_source.get(source, 0) + 1
            # Still progress the denominator: it was a real, parsed transaction.
            self.tx_classified += 1
            self.tx_new_mint_events += 1
            return None
        self._seen_mints.add(mint)

        # The heuristic matched. ``tx_new_mint_events`` must always equal
        # ``tx_classified``; a divergence would mean a parser defect.
        self.tx_new_mint_events += 1
        self.tx_classified += 1
        self.launches_by_source[source] = self.launches_by_source.get(source, 0) + 1
        chain_time = tx.get("blockTime")
        chain_time_f = float(chain_time) if isinstance(chain_time, (int, float)) else None
        return DiscoveredToken(
            mint=mint,
            source=source,
            signature=signature,
            detected_at=now,
            chain_time=chain_time_f,
            reason=reason,
        )

    def _record_source_observation(
        self, program_ids: set[str], events: set[str]
    ) -> None:
        """Tally, per recognised program, that a transaction was inspected.

        This is the per-source denominator: how many transactions that *invoke*
        each program reached classification. Unsupported patterns (a recognised
        program whose transaction we cannot confirm a launch for) are tracked
        separately in :attr:`unsupported_by_source`.
        """
        for label, prog in (
            (SRC_PUMPFUN_CURVE, PUMP_FUN_PROGRAM),
            (SRC_PUMPFUN_AMM, PUMP_AMM_PROGRAM),
            (SRC_RAYDIUM_V4, RAYDIUM_V4_PROGRAM),
            (SRC_RAYDIUM_CPMM, RAYDIUM_CPMM_PROGRAM),
        ):
            if prog in program_ids:
                self.inspected_by_source[label] = self.inspected_by_source.get(label, 0) + 1
        self.events_by_source["_total"] = self.events_by_source.get("_total", 0) + len(events)

    def _note_unsupported(self, label: str) -> None:
        """Tally a recognised-program transaction we could not confirm a launch for."""
        self.unsupported_by_source[label] = self.unsupported_by_source.get(label, 0) + 1

    def _attribute_source(
        self,
        program_ids: set[str],
        events: set[str],
        *,
        is_pump: bool,
        is_ray: bool,
        is_pump_amm: bool,
        is_ray_cpmm: bool,
    ) -> tuple[str, str]:
        """Return ``(source, reason)`` for a launching transaction.

        Priority is by the *authoritative* signal, and every event-based signal
        is **corroborated by an invocation** of the program whose IDL defines the
        event. A discriminator match alone is NOT proof of a launch: third-party
        aggregators routinely CPI into Pump.fun and the emitted ``Program data:``
        bytes can appear far from the emitting frame in ``logMessages`` (verified
        live — a ``TradeEvent`` blob appeared inside a ``RouteSwap`` invoked by an
        unrelated aggregator program). Therefore:

        * Pump.fun ``CreateEvent`` **and** a ``PUMP_FUN_PROGRAM`` invocation ->
          ``pumpfun_curve`` launch.
        * ``CompletePumpAmmMigrationEvent`` **and** a ``PUMP_FUN_PROGRAM``
          invocation -> ``pumpfun_amm`` migration.
        * ``CreatePoolEvent`` **and** a ``PUMP_AMM_PROGRAM`` invocation ->
          ``pumpfun_amm`` migration.
        * Raydium v4 invocation (no creation event exists) -> ``raydium_v4``.
        * Raydium CPMM invocation -> ``raydium_cpmm`` (recognised; we do NOT
          decode ``initialize`` — heuristic classification only).
        """
        # --- Authoritative migration signals (corroborated by invocation) ---- #
        if "CompletePumpAmmMigrationEvent" in events and is_pump:
            return SRC_PUMPFUN_AMM, DRC_MIGRATION
        if "CreatePoolEvent" in events and is_pump_amm:
            return SRC_PUMPFUN_AMM, DRC_MIGRATION
        # --- Authoritative creation signal (corroborated by invocation) ------ #
        if "CreateEvent" in events and is_pump:
            return SRC_PUMPFUN_CURVE, DRC_NEW_TOKEN
        # --- Invocation-only fallbacks (documented as heuristic) ------------- #
        if is_pump:
            # A bonding-curve transaction that introduces a new mint but emitted
            # no recognised CreateEvent (legacy `create`, or a decode gap).
            return SRC_PUMPFUN_CURVE, DRC_NEW_TOKEN
        if is_ray_cpmm:
            return SRC_RAYDIUM_CPMM, DRC_LIQUIDITY_ADD
        if is_ray:
            return SRC_RAYDIUM_V4, DRC_LIQUIDITY_ADD
        if is_pump_amm:
            return SRC_PUMPFUN_AMM, DRC_LIQUIDITY_ADD
        return SRC_UNKNOWN, DRC_NOT_CANDIDATE

    @staticmethod
    def _invoked_programs(tx: dict[str, Any]) -> set[str]:
        """Return every program id invoked in a transaction (incl. inner ix)."""
        programs: set[str] = set()
        message = tx.get("transaction", {}).get("message", {}) or {}
        for ix in message.get("instructions", []) or []:
            if isinstance(ix, dict) and ix.get("programId"):
                programs.add(str(ix["programId"]))
        for inner in (tx.get("meta", {}) or {}).get("innerInstructions", []) or []:
            if not isinstance(inner, dict):
                continue
            for ix in inner.get("instructions", []) or []:
                if isinstance(ix, dict) and ix.get("programId"):
                    programs.add(str(ix["programId"]))
        return programs


async def run_discovery_loop(
    discovery: NewTokenDiscovery,
    on_candidates: Callable[[list[DiscoveredToken]], Any],
    *,
    poll_seconds: float,
    stop: asyncio.Event,
) -> None:
    """Drive ``discovery`` until ``stop`` is set, invoking ``on_candidates``.

    Transient provider failures are logged and retried on the next tick with a
    bounded sleep (never a tight retry loop). A **permanent** configuration error
    (e.g. an invalid program id) stops the loop from repeatedly issuing a request
    that can never succeed: it polls at a slow, fixed interval so the operator can
    see the error and fix the configuration without a logging storm.
    """
    while not stop.is_set():
        try:
            candidates = await discovery.poll_once()
            if candidates:
                result = on_candidates(candidates)
                if asyncio.iscoroutine(result):
                    await result
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - the loop must survive any tick failure
            log.exception("Discovery tick failed; continuing.")
        # Slow down hard on a permanent configuration error (avoid a hot loop);
        # otherwise wait the configured poll interval, extended modestly when
        # transient failures are accumulating.
        if discovery.permanent_error is not None:
            delay = max(poll_seconds, 60.0)
        else:
            delay = poll_seconds * min(4, 1 + discovery.consecutive_failures)
        try:
            await asyncio.wait_for(stop.wait(), timeout=max(1.0, delay))
        except asyncio.TimeoutError:
            continue

