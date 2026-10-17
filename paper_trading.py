"""
paper_trading.py
================
Deterministic **paper-trading** mode for Hypaspist.

Purpose
-------
Exercise the full decision pipeline (risk policy -> quote/build -> mandatory
pre-signing gate) and a conservative execution model **without any possibility
of signing or broadcasting a real transaction**. This is the safe way to
evaluate strategy behaviour on devnet/offline fixtures.

Hard guarantees (asserted by tests)
-----------------------------------
* This module imports **no** signing or broadcast function and never calls
  ``send_transaction`` / ``sign`` / any wallet key API. The engine only ever
  consumes an :class:`trading.UnsignedSwap` (already-unsigned bytes).
* Paper state lives in a **separate** JSON ledger file, never the real wallet DB.
* No look-ahead: decisions use only data supplied at the moment of the call.
* Missing price data and failed exits are marked explicitly; a position is never
  assumed sellable at the displayed spot price.

Execution model (conservative and explicit)
------------------------------------------
* A configurable ``latency_ms`` is recorded per fill (simulated execution delay).
* Buys fill at a **penalised** price (``slippage_bps`` + ``fee_bps`` applied
  against the taker); sells likewise. There are **no** partial fills unless the
  caller supplies a ``fill_fraction`` (the simulator only models partial fills
  when explicitly asked).
* Failed/rejected signals are recorded too, so reports do not suffer from
  survivorship bias.

This module is intentionally dependency-light (stdlib only) and unit-testable
offline.
"""

from __future__ import annotations

import json
import logging
import math
import os
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:
    from typing import TypeGuard

log = logging.getLogger(__name__)

#: Ledger schema version (bump on an incompatible on-disk format change).
PAPER_LEDGER_VERSION: Final[int] = 1

#: A marker embedded in every report so a consumer cannot mistake simulated
#: state for real funds.
PAPER_MODE_LABEL: Final[str] = "PAPER_ONLY"


def _valid_number(value: Any, *, allow_zero: bool = False) -> "TypeGuard[float]":
    """Return True iff ``value`` is a finite real number within a sane range.

    Rejects ``None``, non-numerics, ``NaN``, ``+/-inf``, and absurd magnitudes
    that would otherwise corrupt the ledger (a guard against NaN/inf poisoning
    balances and PnL). Declared as a ``TypeGuard`` so a caller's numeric
    argument is narrowed to ``float`` after the check (no runtime effect).
    """
    try:
        f = float(value)
    except (TypeError, ValueError):
        return False
    if math.isnan(f) or math.isinf(f):
        return False
    if not allow_zero and f == 0:
        return False
    # A 1e15 SOL position is ~10 million times the total SOL supply; anything
    # beyond it is certainly malformed input.
    if abs(f) > 1e15:
        return False
    return True


#: Maximum accepted length of a caller-supplied dedupe key (characters). Bounds
#: the ledger size and prevents using untrusted text as a path/filename.
MAX_DEDUPE_KEY_LEN: Final[int] = 200


class PaperIdempotencyConflict(RuntimeError):
    """Raised when a dedupe key is reused with a materially different payload.

    Returning the original fill would be misleading (the caller asked for a
    *different* operation under a key already used), so we refuse explicitly
    instead of silently substituting the prior result. The ledger is left
    unchanged.
    """

    def __init__(self, key: str) -> None:
        super().__init__(
            f"Idempotency key {key!r} was already used for a different request; "
            "refusing to reuse it (use a distinct key)."
        )
        self.key = key


def validate_dedupe_key(key: Any) -> str | None:
    """Validate and normalise a caller-supplied dedupe key.

    Returns ``None`` for an absent key (dedup disabled for this call). Raises
    :class:`ValueError` for a malformed key (empty/whitespace, non-string,
    control characters, or over :data:`MAX_DEDUPE_KEY_LEN`). The key is only
    ever used as a **dict key inside the JSON ledger** — never as a filesystem
    path — so path traversal is structurally impossible, but we still reject
    control characters and bound the length.
    """
    if key is None:
        return None
    if not isinstance(key, str):
        raise ValueError("dedupe_key must be a string")
    if key != key.strip() or not key:
        raise ValueError("dedupe_key must be non-empty and not padded with whitespace")
    if len(key) > MAX_DEDUPE_KEY_LEN:
        raise ValueError(f"dedupe_key exceeds {MAX_DEDUPE_KEY_LEN} characters")
    if any(ord(ch) < 0x20 for ch in key):
        raise ValueError("dedupe_key must not contain control characters")
    return key


def _fingerprint(payload: dict[str, Any]) -> str:
    """Return a stable SHA-256 fingerprint of a request payload.

    Used to distinguish "same key, same request" (return the original fill) from
    "same key, different request" (a conflict). Values are stringified
    deterministically so equal payloads always hash equally.
    """
    import hashlib

    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(slots=True)
class PaperFill:
    """One simulated execution (or an explicit failure)."""

    ts: float
    mint: str
    side: str                 # "buy" | "sell"
    requested_amount: float   # SOL for a buy, raw token units for a sell
    filled_amount: float      # after any partial fill
    fill_fraction: float      # 1.0 unless a partial fill was explicitly modelled
    price: float | None       # modelled execution price (None if unavailable)
    fee_sol: float            # simulated platform fee (native SOL)
    slippage_bps: int
    latency_ms: int
    ok: bool
    note: str = ""


@dataclass(slots=True)
class PaperPosition:
    """A virtual open position (average-cost basis)."""

    mint: str
    amount_raw: float = 0.0
    cost_sol: float = 0.0
    entry_price: float | None = None
    opened_at: float = 0.0

    @property
    def avg_price(self) -> float | None:
        if self.amount_raw <= 0:
            return None
        return self.cost_sol / self.amount_raw


@dataclass(slots=True)
class PaperLedger:
    """The persistent paper-trading state (separate from the real wallet)."""

    version: int = PAPER_LEDGER_VERSION
    balance_sol: float = 0.0
    positions: dict[str, PaperPosition] = field(default_factory=dict)
    fills: list[PaperFill] = field(default_factory=list)
    realized_pnl_sol: float = 0.0
    #: Set once at first use; used to reject a ledger written by another schema.
    created_at: float = 0.0
    #: Persistent idempotency records: ``{dedupe_key: {"fingerprint": str,
    #: "fill": <PaperFill dict>}}``. Written atomically with the ledger so a
    #: crash can never persist the fill without its idempotency record (or
    #: vice-versa). Absent in legacy ledgers -> loads as empty (migration).
    idempotency: dict[str, dict[str, Any]] = field(default_factory=dict)
    #: Realized-PnL record per *exit* (one entry per successful sell), used for
    #: win/loss statistics and an equity view. ``{"ts", "mint", "pnl_sol",
    #: "fee_sol", "closed" (bool), "exit_reason"}``. Absent in legacy ledgers ->
    #: loads as empty (backward-compatible migration; version stays 1).
    closed_trades: list[dict[str, Any]] = field(default_factory=list)
    #: Total simulated fees charged (SOL), for transparent fee reporting.
    total_fees_sol: float = 0.0
    #: High-water mark of the wallet balance (for drawdown reporting).
    peak_balance_sol: float = 0.0
    #: Persistent, restart-safe **mint-level** dedupe: ``{mint: first_seen_ts}``.
    #: A mint is entered at most once ever (a launch + a later migration share the
    #: mint). Absent in legacy ledgers -> loads as empty (backward-compatible;
    #: version stays 1). This complements ``idempotency`` (which is
    #: signature-scoped).
    seen_mints: dict[str, float] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "balance_sol": self.balance_sol,
            "positions": {k: asdict(v) for k, v in self.positions.items()},
            "fills": [asdict(f) for f in self.fills],
            "realized_pnl_sol": self.realized_pnl_sol,
            "created_at": self.created_at,
            "idempotency": self.idempotency,
            "closed_trades": self.closed_trades,
            "total_fees_sol": self.total_fees_sol,
            "peak_balance_sol": self.peak_balance_sol,
            "seen_mints": self.seen_mints,
        }

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> "PaperLedger":
        version = int(data.get("version", 0))
        if version != PAPER_LEDGER_VERSION:
            raise ValueError(f"Unsupported paper ledger version: {version}")
        positions = {
            str(k): PaperPosition(**v) for k, v in (data.get("positions") or {}).items()
        }
        fills = [PaperFill(**f) for f in (data.get("fills") or [])]
        # Backward-compatible migration: older ledgers have no ``idempotency``
        # key; default to empty so existing data is preserved exactly.
        raw_idem = data.get("idempotency") or {}
        idempotency = {str(k): dict(v) for k, v in raw_idem.items() if isinstance(v, dict)}
        # Backward-compatible migration for the Phase-8 accounting fields.
        closed_trades = [
            dict(t) for t in (data.get("closed_trades") or []) if isinstance(t, dict)
        ]
        # Backward-compatible migration for the persistent mint-level dedupe:
        # older ledgers have no ``seen_mints`` -> default to empty.
        raw_seen = data.get("seen_mints") or {}
        seen_mints = {
            str(k): float(v) for k, v in raw_seen.items()
            if isinstance(v, (int, float)) and not isinstance(v, bool)
        }
        return cls(
            version=version,
            balance_sol=float(data.get("balance_sol", 0.0)),
            positions=positions,
            fills=fills,
            realized_pnl_sol=float(data.get("realized_pnl_sol", 0.0)),
            created_at=float(data.get("created_at", 0.0)),
            idempotency=idempotency,
            closed_trades=closed_trades,
            total_fees_sol=float(data.get("total_fees_sol", 0.0)),
            peak_balance_sol=float(data.get("peak_balance_sol", 0.0)),
            seen_mints=seen_mints,
        )


class PaperTradingEngine:
    """Deterministic, persistent paper-trading simulator.

    Usage
    -----
    ``record_signal`` records a *rejected* signal (for survivorship-bias-free
    reporting). ``buy`` and ``sell`` model conservative fills against a caller
    supplied price. Every method persists the ledger atomically (write-temp +
    rename) so a crash cannot corrupt balances or duplicate a fill.

    The engine never signs or broadcasts; it holds no key material and imports
    no wallet-signing API. It is safe to run alongside the real engine because
    it uses its own ledger file.
    """

    def __init__(
        self,
        path: str = "paper_ledger.json",
        *,
        starting_balance_sol: float = 10.0,
        fee_bps: int = 100,          # 1% platform fee, mirroring the real fee
        latency_ms: int = 400,       # simulated execution latency
        slippage_bps: int = 100,     # conservative extra slippage vs. intent
    ) -> None:
        self._path = path
        self._fee_bps = max(0, int(fee_bps))
        self._latency_ms = max(0, int(latency_ms))
        self._slippage_bps = max(0, int(slippage_bps))
        self._starting_balance = float(starting_balance_sol)
        # A re-entrancy lock so two threads (or a thread + the asyncio loop via
        # run_in_executor) cannot interleave a read-modify-write on the ledger.
        # The lock spans check -> mutate -> persist, making the whole
        # idempotent operation atomic within the process.
        self._lock = threading.RLock()
        # Persistent idempotency records live *inside* the ledger (``idempotency``)
        # so they survive restarts and are written atomically with the fill.
        #: Bound on the persistent mint-level dedupe map (oldest dropped first).
        self._mint_dedupe_max = 50_000
        self._idempotency_max = 10_000
        #: Set when a corrupt ledger was quarantined at load time (path string,
        #: or ``"<quarantine failed>"``); ``None`` when no recovery occurred.
        self._recovered_from: str | None = None
        self._ledger = self._load_or_init()

    # ------------------------------------------------------------------ #
    # Persistence
    # ------------------------------------------------------------------ #
    def _load_or_init(self) -> PaperLedger:
        """Load the ledger, or create a fresh one. Never raises on absence."""
        if not self._path or not os.path.exists(self._path):
            return PaperLedger(balance_sol=self._starting_balance, created_at=time.time())
        try:
            with open(self._path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            ledger = PaperLedger.from_json(data)
            # A ledger with a non-finite balance/PnL is untrustworthy: quarantine
            # it rather than propagate NaN/inf into future accounting.
            if not _valid_number(ledger.balance_sol, allow_zero=True) or not _valid_number(
                ledger.realized_pnl_sol, allow_zero=True
            ):
                raise ValueError("ledger carries a non-finite balance/PnL")
            return ledger
        except Exception as exc:  # noqa: BLE001 - a corrupt ledger must not be trusted
            # Fail closed: do NOT silently reuse a corrupt ledger (it could hide
            # duplicated fills). Quarantine it (preserving it for recovery) and
            # start clean, loudly reporting the recovery.
            quarantined = f"{self._path}.corrupt-{int(time.time())}"
            try:
                os.replace(self._path, quarantined)
            except OSError:
                quarantined = "<quarantine failed>"
            log.error(
                "Paper ledger at %s is unreadable (%s); quarantined to %s and "
                "starting a fresh ledger.",
                self._path, exc, quarantined,
            )
            self._recovered_from = quarantined
            return PaperLedger(balance_sol=self._starting_balance, created_at=time.time())

    def _persist(self) -> None:
        """Atomically write the ledger (temp file + fsync + replace).

        The idempotency records are part of the same JSON payload, so a crash
        can never persist a fill without its idempotency record (or vice-versa).
        """
        if not self._path:
            return
        tmp = f"{self._path}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self._ledger.to_json(), fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self._path)

    # ------------------------------------------------------------------ #
    # Persistent idempotency
    # ------------------------------------------------------------------ #
    def _idempotency_get(self, key: str) -> dict[str, Any] | None:
        """Return the stored idempotency record for ``key`` (or ``None``)."""
        return self._ledger.idempotency.get(key)

    def _idempotency_store(self, key: str, fingerprint: str, fill: PaperFill) -> None:
        """Record ``fingerprint`` + ``fill`` for ``key`` (bounded, persistent)."""
        self._ledger.idempotency[key] = {
            "fingerprint": fingerprint,
            "fill": asdict(fill),
        }
        while len(self._ledger.idempotency) > self._idempotency_max:
            # Drop the oldest-inserted record (dict preserves insertion order).
            self._ledger.idempotency.pop(next(iter(self._ledger.idempotency)))

    def _idempotency_check(
        self, key: str | None, payload: dict[str, Any]
    ) -> tuple[PaperFill | None, str | None]:
        """Resolve an existing idempotency record for ``(key, payload)``.

        Returns ``(fill, fingerprint)`` where:
        * ``(None, fp)``    -> no record yet; proceed and store under ``fp``.
        * ``(fill, fp)``    -> same key + same payload; return the original fill.
        Raises :class:`PaperIdempotencyConflict` when the key was used with a
        materially different payload.
        """
        if not key:
            return None, None
        record = self._idempotency_get(key)
        fp = _fingerprint(payload)
        if record is None:
            return None, fp
        stored_fp = record.get("fingerprint")
        if stored_fp and stored_fp != fp:
            raise PaperIdempotencyConflict(key)
        # Same payload (or a legacy record without a fingerprint): return the fill.
        raw_fill = record.get("fill")
        if not isinstance(raw_fill, dict):
            # A malformed record is treated as absent (recompute deterministically).
            return None, fp
        try:
            return PaperFill(**raw_fill), fp
        except TypeError:
            return None, fp

    # ------------------------------------------------------------------ #
    # Introspection
    # ------------------------------------------------------------------ #
    @property
    def balance_sol(self) -> float:
        return self._ledger.balance_sol

    @property
    def recovered_from(self) -> str | None:
        """Path the previous (corrupt) ledger was quarantined to, if any."""
        return self._recovered_from

    @property
    def positions(self) -> dict[str, PaperPosition]:
        return self._ledger.positions

    @property
    def realized_pnl_sol(self) -> float:
        return self._ledger.realized_pnl_sol

    @property
    def fills(self) -> list[PaperFill]:
        """Read-only copy of the persistent fill history (oldest first).

        A copy is returned so a caller cannot mutate the ledger through it.
        """
        return list(self._ledger.fills)

    @property
    def total_fees_sol(self) -> float:
        """Total simulated fees charged across all fills (SOL)."""
        return self._ledger.total_fees_sol

    @property
    def peak_balance_sol(self) -> float:
        """High-water mark of the wallet balance (SOL), for drawdown reporting."""
        return self._ledger.peak_balance_sol

    @property
    def closed_trades(self) -> list[dict[str, Any]]:
        """Read-only copy of per-exit realized-PnL records (oldest first)."""
        return [dict(t) for t in self._ledger.closed_trades]

    # ------------------------------------------------------------------ #
    # Persistent, restart-safe mint-level dedupe
    # ------------------------------------------------------------------ #
    def has_seen_mint(self, mint: str) -> bool:
        """True if ``mint`` was already entered (persisted across restarts).

        Signature-scoped idempotency alone cannot stop a *second* signature for
        the same mint (e.g. a migration after a launch) from re-entering, so this
        durable, mint-scoped guard is layered on top.
        """
        return mint in self._ledger.seen_mints

    def mark_mint_seen(self, mint: str, *, ts: float | None = None) -> bool:
        """Record ``mint`` as entered. Returns True if it was newly recorded.

        Persisted atomically with the ledger (same single-writer model as fills).
        Bounded: the oldest half is dropped beyond ``_mint_dedupe_max`` entries so
        a long-running process cannot grow without limit.
        """
        with self._lock:
            if mint in self._ledger.seen_mints:
                return False
            self._ledger.seen_mints[mint] = float(ts if ts is not None else time.time())
            while len(self._ledger.seen_mints) > self._mint_dedupe_max:
                self._ledger.seen_mints.pop(next(iter(self._ledger.seen_mints)))
            self._persist()
            return True

    @property
    def seen_mints(self) -> dict[str, float]:
        """Read-only copy of the persistent mint-level dedupe map."""
        return dict(self._ledger.seen_mints)

    def drawdown_sol(self) -> float:
        """Current drawdown from the balance high-water mark (SOL, >= 0)."""
        peak = self._ledger.peak_balance_sol
        if peak <= 0:
            return 0.0
        return max(0.0, peak - self._ledger.balance_sol)

    def win_rate(self) -> float | None:
        """Fraction of *closed* trades with positive realized PnL, or ``None``."""
        closed = [t for t in self._ledger.closed_trades if t.get("closed")]
        if not closed:
            return None
        wins = sum(1 for t in closed if float(t.get("pnl_sol", 0.0)) > 0)
        return wins / len(closed)

    def unrealized_pnl_sol(self, prices: dict[str, float]) -> float:
        """Return unrealized PnL using *provided* prices only (no look-ahead).

        A position with no supplied price (or a non-finite/negative price)
        contributes 0 and is reported as unvalued via :meth:`report`, never
        assumed sellable at spot.
        """
        total = 0.0
        for mint, pos in self._ledger.positions.items():
            price = prices.get(mint)
            if not _valid_number(price) or pos.amount_raw <= 0:
                continue
            total += pos.amount_raw * float(price) - pos.cost_sol
        return total

    def record_signal(self, mint: str, *, decision: str, reason: str = "") -> PaperFill:
        """Record a *rejected* signal so reports include it (no survivorship bias)."""
        with self._lock:
            fill = PaperFill(
                ts=time.time(), mint=mint, side="signal", requested_amount=0.0,
                filled_amount=0.0, fill_fraction=0.0, price=None, fee_sol=0.0,
                slippage_bps=0, latency_ms=0, ok=False,
                note=f"{decision}:{reason}" if reason else decision,
            )
            self._ledger.fills.append(fill)
            self._persist()
            return fill


    # ------------------------------------------------------------------ #
    # Fills
    # ------------------------------------------------------------------ #
    def _penalised(self, price: float, side: str) -> float:
        """Apply the *slippage* penalty to a quoted price for a given side.

        Fees are charged **once**, explicitly, from the notional in :meth:`buy`
        (``fee = spend * fee_bps``) and in :meth:`sell` (``fee = proceeds *
        fee_bps``); they are deliberately NOT folded into this price too. A
        previous version added ``fee_bps + slippage_bps`` here *and* charged the
        fee again, double-counting the fee. Slippage here always works against
        the taker (buys fill higher, sells fill lower).
        """
        penalty = self._slippage_bps / 10_000.0
        if side == "buy":
            return price * (1.0 + penalty)   # buy fills higher
        return price * (1.0 - penalty)       # sell fills lower

    def buy(
        self,
        mint: str,
        *,
        spend_sol: float,
        price: float | None,
        fill_fraction: float = 1.0,
        note: str = "",
        dedupe_key: str | None = None,
    ) -> PaperFill:
        """Simulate a buy. Fails explicitly when price data is unavailable.

        ``spend_sol`` and ``price`` must be finite, positive, sane numbers;
        ``NaN``, ``inf``, negative, and absurd magnitudes are rejected as
        ``invalid_input`` (never silently coerced).

        Idempotency: a repeated ``dedupe_key`` with the **same** payload returns
        the original fill (persisted across restarts); the **same** key with a
        **different** payload raises :class:`PaperIdempotencyConflict`.
        """
        key = validate_dedupe_key(dedupe_key)
        payload = {
            "op": "buy", "mint": mint, "spend_sol": float(spend_sol),
            "price": price, "fill_fraction": fill_fraction,
        }
        with self._lock:
            existing, fingerprint = self._idempotency_check(key, payload)
            if existing is not None:
                return existing

            now = time.time()
            if not _valid_number(price):
                fill = self._fail(now, mint, "buy", spend_sol, None, note or "price_unavailable")
                return self._record_failed(fill, key, fingerprint)

            if not _valid_number(spend_sol):
                fill = self._fail(now, mint, "buy", spend_sol, float(price), note or "invalid_input")
                return self._record_failed(fill, key, fingerprint)

            spend = float(spend_sol) * max(0.0, min(1.0, float(fill_fraction)))
            if spend <= 0:
                fill = self._fail(now, mint, "buy", spend_sol, float(price), note or "zero_amount")
                return self._record_failed(fill, key, fingerprint)

            if spend > self._ledger.balance_sol:
                fill = self._fail(
                    now, mint, "buy", spend_sol, float(price),
                    note or "insufficient_paper_balance",
                )
                return self._record_failed(fill, key, fingerprint)

            exec_price = self._penalised(float(price), "buy")
            fee = spend * self._fee_bps / 10_000.0
            token_units = (spend - fee) / exec_price
            if token_units <= 0:
                fill = self._fail(
                    now, mint, "buy", spend_sol, exec_price, note or "fee_exceeds_spend",
                    fee=fee,
                )
                return self._record_failed(fill, key, fingerprint)

            pos = self._ledger.positions.get(mint) or PaperPosition(mint=mint, opened_at=now)
            pos.amount_raw += token_units
            pos.cost_sol += spend
            if pos.entry_price is None:
                pos.entry_price = exec_price
            self._ledger.positions[mint] = pos
            self._ledger.balance_sol -= spend
            self._ledger.total_fees_sol += fee
            self._ledger.peak_balance_sol = max(
                self._ledger.peak_balance_sol, self._ledger.balance_sol
            )

            fill = PaperFill(
                ts=now, mint=mint, side="buy", requested_amount=spend_sol,
                filled_amount=token_units, fill_fraction=float(fill_fraction), price=exec_price,
                fee_sol=fee, slippage_bps=self._slippage_bps, latency_ms=self._latency_ms,
                ok=True, note=note,
            )
            self._ledger.fills.append(fill)
            if key and fingerprint:
                self._idempotency_store(key, fingerprint, fill)
            self._persist()
            return fill

    # -- helpers ---------------------------------------------------------- #
    def _fail(
        self,
        now: float,
        mint: str,
        side: str,
        requested: float,
        price: float | None,
        note: str,
        *,
        fee: float = 0.0,
    ) -> PaperFill:
        """Build (but do not record) an explicit failed fill."""
        return PaperFill(
            ts=now, mint=mint, side=side, requested_amount=requested,
            filled_amount=0.0, fill_fraction=0.0, price=price, fee_sol=fee,
            slippage_bps=self._slippage_bps, latency_ms=self._latency_ms,
            ok=False, note=note,
        )

    def _record_failed(self, fill: PaperFill, key: str | None, fingerprint: str | None) -> PaperFill:
        """Append a failed fill, persist, and store it for idempotency."""
        self._ledger.fills.append(fill)
        if key and fingerprint:
            self._idempotency_store(key, fingerprint, fill)
        self._persist()
        return fill


    def sell(
        self,
        mint: str,
        *,
        price: float | None,
        fraction: float = 1.0,
        fill_fraction: float = 1.0,
        note: str = "",
        dedupe_key: str | None = None,
    ) -> PaperFill:
        """Simulate a sell of ``fraction`` of a position. Fails explicitly if no
        price is available (never assumes the position is sellable at spot).

        ``price`` must be finite and positive; ``NaN``/``inf``/negative/absurd
        values are rejected as ``price_unavailable``.

        Idempotency: a repeated ``dedupe_key`` with the **same** payload returns
        the original fill (persisted across restarts); the **same** key with a
        **different** payload raises :class:`PaperIdempotencyConflict`.
        """
        key = validate_dedupe_key(dedupe_key)
        payload = {
            "op": "sell", "mint": mint, "price": price,
            "fraction": fraction, "fill_fraction": fill_fraction,
        }
        with self._lock:
            existing, fingerprint = self._idempotency_check(key, payload)
            if existing is not None:
                return existing

            now = time.time()
            pos = self._ledger.positions.get(mint)
            if pos is None or pos.amount_raw <= 0:
                return self._record_failed(
                    self._fail(now, mint, "sell", 0.0, price, note or "no_position"),
                    key, fingerprint,
                )
            if not _valid_number(price):
                return self._record_failed(
                    self._fail(now, mint, "sell", pos.amount_raw, None,
                               note or "price_unavailable"),
                    key, fingerprint,
                )

            frac = max(0.0, min(1.0, float(fraction))) * max(0.0, min(1.0, float(fill_fraction)))
            sell_units = pos.amount_raw * frac
            if sell_units <= 0:
                return self._record_failed(
                    self._fail(now, mint, "sell", pos.amount_raw, float(price),
                               note or "zero_amount"),
                    key, fingerprint,
                )

            exec_price = self._penalised(float(price), "sell")
            proceeds = sell_units * exec_price
            fee = proceeds * self._fee_bps / 10_000.0
            net = proceeds - fee

            # Average-cost basis reduction.
            cost_removed = pos.cost_sol * (sell_units / pos.amount_raw)
            pos.amount_raw -= sell_units
            pos.cost_sol -= cost_removed
            trade_pnl = net - cost_removed
            self._ledger.realized_pnl_sol += trade_pnl
            self._ledger.balance_sol += net
            self._ledger.total_fees_sol += fee
            self._ledger.peak_balance_sol = max(
                self._ledger.peak_balance_sol, self._ledger.balance_sol
            )
            fully_closed = pos.amount_raw <= 0
            if fully_closed:
                self._ledger.positions.pop(mint, None)
            else:
                self._ledger.positions[mint] = pos
            # Per-exit realized record (win/loss + equity view). Bounded below.
            exit_reason = note.split(":", 1)[1] if note.startswith("paper_sniper_exit:") else note
            self._ledger.closed_trades.append({
                "ts": now, "mint": mint, "pnl_sol": trade_pnl, "fee_sol": fee,
                "closed": fully_closed, "exit_reason": exit_reason,
            })
            if len(self._ledger.closed_trades) > 50_000:
                self._ledger.closed_trades = self._ledger.closed_trades[-25_000:]

            fill = PaperFill(
                ts=now, mint=mint, side="sell", requested_amount=sell_units,
                filled_amount=sell_units, fill_fraction=float(fill_fraction), price=exec_price,
                fee_sol=fee, slippage_bps=self._slippage_bps, latency_ms=self._latency_ms,
                ok=True, note=note,
            )
            self._ledger.fills.append(fill)
            if key and fingerprint:
                self._idempotency_store(key, fingerprint, fill)
            self._persist()
            return fill

    # ------------------------------------------------------------------ #
    # Reporting
    # ------------------------------------------------------------------ #
    def report(self, prices: dict[str, float] | None = None) -> dict[str, Any]:
        """Return a PnL report. Realized and unrealized PnL are reported
        separately; failed trades and rejected signals are included so the
        report is not survivorship-biased.

        Every report carries ``mode == "PAPER_ONLY"`` so a consumer can never
        mistake simulated balances/PnL for real funds.
        """
        prices = prices or {}
        with self._lock:
            unvalued = [m for m in self._ledger.positions if prices.get(m) is None]
            ok_fills = [f for f in self._ledger.fills if f.ok]
            failed_fills = [f for f in self._ledger.fills if not f.ok]
            closed = [t for t in self._ledger.closed_trades if t.get("closed")]
            wins = sum(1 for t in closed if float(t.get("pnl_sol", 0.0)) > 0)
            avg_win = (
                sum(float(t["pnl_sol"]) for t in closed if float(t.get("pnl_sol", 0.0)) > 0) / wins
                if wins else None
            )
            losses = len(closed) - wins
            avg_loss = (
                sum(float(t["pnl_sol"]) for t in closed if float(t.get("pnl_sol", 0.0)) <= 0) / losses
                if losses else None
            )
            return {
                "mode": PAPER_MODE_LABEL,
                "balance_sol": self._ledger.balance_sol,
                "realized_pnl_sol": self._ledger.realized_pnl_sol,
                "unrealized_pnl_sol": self.unrealized_pnl_sol(prices),
                "open_positions": len(self._ledger.positions),
                "unvalued_positions": unvalued,
                "fills_ok": len(ok_fills),
                "fills_failed": len(failed_fills),
                "rejected_signals": len([f for f in self._ledger.fills if f.side == "signal"]),
                "total_fees_sol": self._ledger.total_fees_sol,
                "peak_balance_sol": self._ledger.peak_balance_sol,
                "drawdown_sol": self.drawdown_sol(),
                "closed_trades": len(closed),
                "wins": wins,
                "losses": losses,
                "win_rate": (wins / len(closed)) if closed else None,
                "average_win_sol": avg_win,
                "average_loss_sol": avg_loss,
            }

