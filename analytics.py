"""
analytics.py
============
PHASE 4 — Rug-check / automated audit + dynamic PnL visualiser.

Two independent capabilities live here:

1. **RiskEngine** — a fast async audit of a token before any buy. It queries
   RugCheck (``https://api.rugcheck.xyz``) and *also* performs direct on-chain
   checks so the result is useful even when the external API is unavailable:

   * Mint authority still enabled?  (owner can print unlimited tokens)
   * Freeze authority still enabled? (owner can freeze your wallet)
   * Top-10 holder concentration %   (a whale dump risk)
   * Liquidity (USD)                 (dust pools are un-exitable)

   The engine returns a :class:`RiskReport` with ``safe: bool`` plus the list of
   risk flags, so a snipe can be halted with a clear, user-facing reason.

2. **PnLTracker** — maintains the ``positions`` table (entry price / cost) and
   renders a Trojan-style performance card with up/down indicators, PnL %, and net
   SOL/USD values.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Final

import aiohttp

from config import LAMPORTS_PER_SOL

log = logging.getLogger(__name__)

#: RugCheck public base.
_RUGCHECK_BASE = "https://api.rugcheck.xyz/v1"

#: SPL Token program id (for the on-chain mint-authority read).
_TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"

#: Default minimum acceptable liquidity (USD) required to *PASS*. This is a
#: conservative default, not a universal "safe token" threshold: it only fires
#: a BLOCK when liquidity is *known* and below it, and an UNKNOWN when the
#: liquidity could not be read at all.
_MIN_SAFE_LIQUIDITY_USD = 3_000.0

#: Default maximum acceptable top-10 holder concentration (fraction 0..1).
_MAX_TOP10_CONCENTRATION = 0.60

#: How long (seconds) a cached audit stays usable before it is considered stale.
#: Token state (authority renunciation, holder distribution, liquidity) can
#: change quickly, so a stale PASS must never be reused.
RISK_CACHE_TTL_SECONDS: int = 120

# --------------------------------------------------------------------------- #
# Decision model
# --------------------------------------------------------------------------- #
#: All mandatory checks were completed and met policy.
DECISION_PASS: Final = "PASS"
#: A mandatory check positively identified a prohibited risk condition.
DECISION_BLOCK: Final = "BLOCK"
#: Required data is missing, stale, contradictory, malformed, or unavailable.
DECISION_UNKNOWN: Final = "UNKNOWN"

#: Stable, machine-readable reason codes. Adding codes is backward compatible;
#: renaming one is a breaking change for operators' dashboards.
#: BLOCK-level codes:
RC_MINT_AUTHORITY = "MINT_AUTHORITY_ACTIVE"
RC_FREEZE_AUTHORITY = "FREEZE_AUTHORITY_ACTIVE"
RC_HOLDER_CONCENTRATION = "HOLDER_CONCENTRATION_HIGH"
RC_LOW_LIQUIDITY = "LIQUIDITY_BELOW_MINIMUM"
#: UNKNOWN-level codes (missing / stale / unavailable data):
RC_NO_DATA = "NO_RISK_DATA"
RC_MINT_AUTHORITY_UNKNOWN = "MINT_AUTHORITY_UNKNOWN"
RC_FREEZE_AUTHORITY_UNKNOWN = "FREEZE_AUTHORITY_UNKNOWN"
RC_LIQUIDITY_UNKNOWN = "LIQUIDITY_UNKNOWN"
RC_HOLDER_CONCENTRATION_UNKNOWN = "HOLDER_CONCENTRATION_UNKNOWN"
RC_STALE = "DATA_STALE"
RC_CONFLICTING = "CONFLICTING_PROVIDER_DATA"


@dataclass(slots=True)
class RiskReport:
    """Outcome of a token risk audit — a *structured verdict*, not a boolean.

    Decision semantics
    ------------------
    * ``PASS``  — every mandatory check completed and met policy.
    * ``BLOCK`` — at least one mandatory check found a prohibited condition.
    * ``UNKNOWN`` — required data is missing, stale, contradictory, malformed,
      or unavailable. **UNKNOWN must be treated exactly like BLOCK for any
      transaction authorization** — a caller must never convert missing data
      into a trade.

    ``safe`` is retained for backward compatibility and is defined as
    ``decision == PASS`` only. In particular, a report with no usable data is
    ``UNKNOWN`` and therefore ``safe is False`` — missing data can never become
    ``True``.
    """

    mint: str
    decision: str = DECISION_UNKNOWN
    reasons: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    checked_at: float = 0.0
    data_sources: list[str] = field(default_factory=list)
    data_freshness: str = "unknown"
    failed_checks: list[str] = field(default_factory=list)
    #: Structured cross-provider conflicts: each entry is
    #: ``{"check": str, "a": str, "a_value": Any, "b": str, "b_value": Any}``.
    conflicts: list[dict[str, Any]] = field(default_factory=list)
    #: Per-provider provenance for the fields we compare, e.g.
    #: ``{"rugcheck": {"mint_authority_active": True, "fetched_at": 1.2}, ...}``.
    provider_values: dict[str, dict[str, Any]] = field(default_factory=dict)
    #: Backward-compatible derived field (never set directly by callers).
    safe: bool = False
    risk_flags: list[str] = field(default_factory=list)
    liquidity_usd: float | None = None
    top10_concentration: float | None = None
    mint_authority_active: bool | None = None
    freeze_authority_active: bool | None = None
    score: float | None = None

    def authorizes_trade(self, *, override: bool = False) -> bool:
        """Return True only when a trade may proceed.

        Requires ``decision == PASS``. ``BLOCK`` and ``UNKNOWN`` both refuse.
        The ``override`` flag exists **only** for explicitly scoped, audited
        non-transaction research / paper simulations; it must never be reachable
        from a real transaction-authorization path (the caller is responsible
        for that scoping, and every caller in this codebase passes ``False``).
        """
        if override:
            return True
        return self.decision == DECISION_PASS

    def summary(self) -> str:
        """One-line summary for a Telegram alert."""
        if self.decision == DECISION_PASS:
            return "No critical risk flags detected."
        label = "BLOCKED" if self.decision == DECISION_BLOCK else "UNKNOWN RISK"
        codes = ", ".join(self.reasons or ["unspecified"]) or "unspecified"
        return f"{label}: {codes}"

# --------------------------------------------------------------------------- #
# Risk engine
# --------------------------------------------------------------------------- #
class RiskEngine:
    """Async token audit combining RugCheck + direct on-chain checks.

    ``chain`` is the shared :class:`wallet.ChainClient`. ``jupiter`` is used for
    a liquidity cross-check when RugCheck omits it.
    """

    def __init__(self, chain: Any, jupiter: Any = None, *, cache_ttl: int = RISK_CACHE_TTL_SECONDS) -> None:
        self._chain = chain
        self._jupiter = jupiter
        self._session: aiohttp.ClientSession | None = None
        # Bounded, observable audit cache: {mint: (fetched_at, RiskReport)}.
        # A stale entry is never reused, and a non-PASS decision is never cached
        # as a reusable result (see ``audit``).
        self._cache_ttl = int(cache_ttl)
        self._cache: dict[str, tuple[float, RiskReport]] = {}

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=10, connect=4)
            )
        return self._session

    async def close(self) -> None:
        if self._session is not None and not self._session.closed:
            await self._session.close()

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    async def audit(self, mint: str, *, use_cache: bool = True) -> RiskReport:
        """Audit a token; never raises. Returns a structured :class:`RiskReport`.

        Fail-closed: if a mandatory signal (mint authority, freeze authority,
        liquidity) cannot be obtained, the decision is ``UNKNOWN`` — which
        callers MUST treat exactly like ``BLOCK`` for transaction authorization.
        Missing data can never become ``PASS``.

        ``use_cache`` reuses a recent *PASS* report (within ``cache_ttl``).
        Non-PASS decisions are never cached as reusable, so a transient outage
        cannot pin a token as safe; and a cached PASS is discarded the moment it
        is older than the TTL (token state can change quickly).
        """
        now = time.time()

        # --- Cache read (PASS only, and only while fresh) ----------------- #
        if use_cache:
            entry = self._cache.get(mint)
            if entry is not None:
                fetched_at, cached = entry
                if (now - fetched_at) < self._cache_ttl and cached.decision == DECISION_PASS:
                    return cached
                # Stale or non-PASS -> drop it.
                self._cache.pop(mint, None)

        flags: list[str] = []
        reasons: list[str] = []
        warnings: list[str] = []
        failed: list[str] = []
        sources: list[str] = []
        liquidity: float | None = None
        top10: float | None = None
        mint_auth: bool | None = None
        freeze_auth: bool | None = None
        score: float | None = None
        rugcheck_ok = False
        onchain_ok = False
        # Per-provider copies of the mandatory authority flags, so a disagreement
        # between the (provider) RugCheck value and the (on-chain) value can be
        # detected rather than silently merged.
        rc_mint: bool | None = None
        rc_freeze: bool | None = None
        oc_mint: bool | None = None
        oc_freeze: bool | None = None

        # --- External audit (RugCheck) ----------------------------------- #
        try:
            data = await self._rugcheck(mint)
            if data:
                rugcheck_ok = True
                sources.append("rugcheck")
                score = _as_float(data.get("score"))
                for risk in (data.get("risks") or []):
                    name = str(risk.get("name") or risk.get("description") or "risk")
                    level = str(risk.get("level") or "").lower()
                    if level in ("danger", "high"):
                        flags.append(name)
                        reasons.append(name)
                top_holders = data.get("topHolders") or []
                if isinstance(top_holders, list) and top_holders:
                    try:
                        top10 = sum(float(h.get("pct", 0)) for h in top_holders[:10]) / 100.0
                    except (TypeError, ValueError):
                        top10 = None
                # NOTE: a null authority field means "not reported", so we do NOT
                # treat it as renounced. Only a non-null value updates the flag.
                if data.get("mintAuthority") is not None:
                    rc_mint = bool(data.get("mintAuthority"))
                    mint_auth = rc_mint
                if data.get("freezeAuthority") is not None:
                    rc_freeze = bool(data.get("freezeAuthority"))
                    freeze_auth = rc_freeze
        except Exception as exc:  # noqa: BLE001
            log.debug("RugCheck audit failed for %s: %s", mint, exc)
            failed.append("rugcheck")

        # --- On-chain checks (authoritative for authority status) -------- #
        try:
            onchain = await self._onchain_checks(mint)
            if onchain:
                onchain_ok = True
                sources.append("onchain")
            if onchain.get("mint_authority_active") is not None:
                oc_mint = onchain["mint_authority_active"]
                mint_auth = oc_mint
            if onchain.get("freeze_authority_active") is not None:
                oc_freeze = onchain["freeze_authority_active"]
                freeze_auth = oc_freeze
        except Exception as exc:  # noqa: BLE001
            log.debug("On-chain audit failed for %s: %s", mint, exc)
            failed.append("onchain")

        # --- Cross-provider conflict detection --------------------------- #
        # Compare only semantically-equivalent boolean authority flags. A
        # disagreement on a mandatory check is treated as UNKNOWN (never PASS):
        # we do not know which source is correct.
        conflicts = detect_authority_conflict(
            rugcheck_mint=rc_mint, rugcheck_freeze=rc_freeze,
            onchain_mint=oc_mint, onchain_freeze=oc_freeze,
        )
        if conflicts:
            reasons.append(RC_CONFLICTING)
            for c in conflicts:
                flags.append(
                    f"Conflicting {c['check']}: {c['a']}={c['a_value']} vs "
                    f"{c['b']}={c['b_value']}"
                )

        # --- Liquidity cross-check via Jupiter --------------------------- #
        if liquidity is None and self._jupiter is not None:
            try:
                info = await self._jupiter.resolve_contract_metadata(mint)
                if info is not None and getattr(info, "liquidity_usd", None) is not None:
                    liquidity = info.liquidity_usd
                    sources.append("jupiter")
            except Exception:  # noqa: BLE001
                failed.append("jupiter")

        # --- Evaluate the mandatory checks ------------------------------- #
        # Authority checks (mandatory). True -> BLOCK; None -> UNKNOWN.
        if mint_auth is True:
            flags.append("Mint authority enabled (infinite mint risk)")
            reasons.append(RC_MINT_AUTHORITY)
        elif mint_auth is None:
            reasons.append(RC_MINT_AUTHORITY_UNKNOWN)
        if freeze_auth is True:
            flags.append("Freeze authority enabled (your wallet can be frozen)")
            reasons.append(RC_FREEZE_AUTHORITY)
        elif freeze_auth is None:
            reasons.append(RC_FREEZE_AUTHORITY_UNKNOWN)

        # Holder concentration: known-high -> BLOCK; unknown -> UNKNOWN.
        if top10 is not None and top10 > _MAX_TOP10_CONCENTRATION:
            flags.append(f"Top-10 holders own {top10 * 100:.0f}% (dump risk)")
            reasons.append(RC_HOLDER_CONCENTRATION)
        elif top10 is None:
            reasons.append(RC_HOLDER_CONCENTRATION_UNKNOWN)

        # Liquidity (mandatory): known-low -> BLOCK; unknown -> UNKNOWN.
        if liquidity is not None and liquidity < _MIN_SAFE_LIQUIDITY_USD:
            flags.append(f"Low liquidity (${liquidity:,.0f})")
            reasons.append(RC_LOW_LIQUIDITY)
        elif liquidity is None:
            reasons.append(RC_LIQUIDITY_UNKNOWN)

        # --- Classify the decision --------------------------------------- #
        block_codes = {
            RC_MINT_AUTHORITY, RC_FREEZE_AUTHORITY,
            RC_HOLDER_CONCENTRATION, RC_LOW_LIQUIDITY,
        }
        found_block = [r for r in reasons if r in block_codes]
        found_unknown = [r for r in reasons if r not in block_codes]

        if found_block:
            decision = DECISION_BLOCK
        elif found_unknown:
            # Missing/contradictory data -> UNKNOWN (never a silent PASS).
            decision = DECISION_UNKNOWN
        elif not (rugcheck_ok or onchain_ok or "jupiter" in sources):
            # No source returned *any* signal at all -> UNKNOWN (fail-closed).
            decision = DECISION_UNKNOWN
            reasons.append(RC_NO_DATA)
        else:
            decision = DECISION_PASS
            reasons = []

        if failed:
            warnings.append("sources_failed:" + ",".join(sorted(set(failed))))

        report = RiskReport(
            mint=mint,
            decision=decision,
            reasons=list(dict.fromkeys(reasons)),
            warnings=warnings,
            checked_at=now,
            data_sources=sorted(set(sources)),
            data_freshness="fresh",
            failed_checks=sorted(set(failed)),
            conflicts=list(conflicts),
            provider_values={
                "rugcheck": {
                    "mint_authority_active": rc_mint,
                    "freeze_authority_active": rc_freeze,
                    "fetched_at": now if rugcheck_ok else None,
                },
                "onchain": {
                    "mint_authority_active": oc_mint,
                    "freeze_authority_active": oc_freeze,
                    "fetched_at": now if onchain_ok else None,
                },
            },
            safe=(decision == DECISION_PASS),
            risk_flags=flags,
            liquidity_usd=liquidity,
            top10_concentration=top10,
            mint_authority_active=mint_auth,
            freeze_authority_active=freeze_auth,
            score=score,
        )

        # Cache only a fresh PASS; anything else must be re-evaluated next time.
        # Bound the cache so a long-running process cannot grow without limit.
        if decision == DECISION_PASS:
            self._cache[mint] = (now, report)
            if len(self._cache) > 5_000:
                ordered = sorted(self._cache.items(), key=lambda kv: kv[1][0])
                self._cache = dict(ordered[len(ordered) // 2:])
        else:
            self._cache.pop(mint, None)
        return report


    # ------------------------------------------------------------------ #
    # Data sources
    # ------------------------------------------------------------------ #
    async def _rugcheck(self, mint: str) -> dict[str, Any] | None:
        """Query the RugCheck summary endpoint."""
        session = await self._get_session()
        url = f"{_RUGCHECK_BASE}/tokens/{mint}/report/summary"
        try:
            async with session.get(url) as resp:
                if resp.status != 200:
                    return None
                data = await resp.json(content_type=None)
                return data if isinstance(data, dict) else None
        except (aiohttp.ClientError, TimeoutError):
            return None

    async def _onchain_checks(self, mint: str) -> dict[str, Any]:
        """Read the mint account and derive authority flags via jsonParsed.

        The jsonParsed response exposes ``info.mintAuthority`` and
        ``info.freezeAuthority`` as base58 strings (or ``null`` when renounced),
        which is exactly the signal we need without hand-parsing the binary
        SPL Mint layout.
        """
        result = await self._chain.client.get_account_info_json_parsed(_pubkey(mint))
        out: dict[str, Any] = {}
        value = getattr(result, "value", None)
        if value is None:
            return out
        try:
            info = value.data.parsed["info"]
        except Exception:  # noqa: BLE001
            info = None
        if isinstance(info, dict):
            out["mint_authority_active"] = info.get("mintAuthority") is not None
            out["freeze_authority_active"] = info.get("freezeAuthority") is not None
        return out


def _pubkey(addr: str):
    """Local Pubkey parser (keeps solana imports out of the module top-level)."""
    from solders.pubkey import Pubkey

    return Pubkey.from_string(addr)


def _as_float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def detect_authority_conflict(
    *,
    rugcheck_mint: bool | None,
    rugcheck_freeze: bool | None,
    onchain_mint: bool | None,
    onchain_freeze: bool | None,
) -> list[dict[str, Any]]:
    """Return structured conflicts between RugCheck and on-chain authority data.

    Only **semantically equivalent, boolean** authority flags are compared (both
    answer "is the authority active?"), so units/timestamps are compatible by
    construction. A ``None`` on either side is *missing data*, not a conflict.
    Agreement is **not** proof of safety — it only means the two sources did not
    disagree; the mandatory-check policy still applies.
    """
    conflicts: list[dict[str, Any]] = []
    for check, a, b in (
        ("mint_authority_active", rugcheck_mint, onchain_mint),
        ("freeze_authority_active", rugcheck_freeze, onchain_freeze),
    ):
        if a is None or b is None:
            continue  # missing on one side -> not a conflict
        if bool(a) != bool(b):
            conflicts.append({
                "check": check,
                "a": "rugcheck", "a_value": bool(a),
                "b": "onchain", "b_value": bool(b),
            })
    return conflicts


# --------------------------------------------------------------------------- #
# PnL tracker
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class PnLLine:
    """A single position's computed performance."""

    mint: str
    symbol: str
    entry_price_usd: float | None
    current_price_usd: float | None
    pnl_percent: float | None
    value_usd: float | None
    cost_sol: float
    value_sol: float | None
    is_green: bool | None

    def arrow(self) -> str:
        if self.is_green is None:
            return "."
        return "+" if self.is_green else "-"


class PnLTracker:
    """Tracks positions and renders the performance card.

    ``jupiter`` supplies live prices; ``sol_price_usd`` is optional (when known,
    SOL-denominated values are converted for display).
    """

    def __init__(self, db: Any, jupiter: Any, *, sol_price_usd: float | None = None) -> None:
        self._db = db
        self._jupiter = jupiter
        self._sol_price_usd = sol_price_usd

    async def record_buy(
        self,
        telegram_id: int,
        wallet_pubkey: str,
        token_mint: str,
        *,
        amount_raw: int,
        decimals: int,
        cost_lamports: int,
        entry_price_usd: float | None,
        entry_mcap_usd: float | None,
        symbol: str | None,
    ) -> None:
        """Upsert a position after a buy (averages the entry price)."""
        try:
            await self._db.upsert_position(
                telegram_id, wallet_pubkey, token_mint,
                symbol=symbol, amount_raw=amount_raw, decimals=decimals,
                entry_price_usd=entry_price_usd, entry_mcap_usd=entry_mcap_usd,
                cost_sol_lamports=cost_lamports,
            )
        except Exception:  # noqa: BLE001 - PnL tracking is non-critical
            log.exception("Failed to record position for %s", token_mint)

    async def record_sell(
        self, telegram_id: int, wallet_pubkey: str, token_mint: str, sell_raw: int
    ) -> None:
        """Reduce a position after a sell."""
        try:
            await self._db.reduce_position(telegram_id, wallet_pubkey, token_mint, sell_raw)
        except Exception:  # noqa: BLE001
            log.exception("Failed to reduce position for %s", token_mint)

    async def compute(self, telegram_id: int) -> list[PnLLine]:
        """Compute live PnL lines for every open position."""
        import asyncio

        positions = await self._db.list_positions(telegram_id)
        if not positions:
            return []

        prices = await asyncio.gather(
            *(self._jupiter.resolve_contract_metadata(p.token_mint) for p in positions),
            return_exceptions=True,
        )

        lines: list[PnLLine] = []
        for pos, info in zip(positions, prices):
            current = getattr(info, "usd_price", None) if not isinstance(info, Exception) else None
            entry = pos.entry_price_usd
            pnl_pct: float | None = None
            if entry and current:
                pnl_pct = (current / entry - 1.0) * 100.0

            ui_amount = pos.amount_raw / (10 ** pos.decimals) if pos.decimals else pos.amount_raw
            value_usd = ui_amount * current if current else None
            cost_sol = pos.cost_sol_lamports / LAMPORTS_PER_SOL
            value_sol = None
            if value_usd is not None and self._sol_price_usd:
                value_sol = value_usd / self._sol_price_usd

            lines.append(
                PnLLine(
                    mint=pos.token_mint,
                    symbol=pos.symbol or pos.token_mint[:6],
                    entry_price_usd=entry,
                    current_price_usd=current,
                    pnl_percent=pnl_pct,
                    value_usd=value_usd,
                    cost_sol=cost_sol,
                    value_sol=value_sol,
                    is_green=(pnl_pct >= 0) if pnl_pct is not None else None,
                )
            )
        return lines

    async def render_card(self, telegram_id: int) -> str:
        """Render the Trojan-style PnL performance card."""
        lines = await self.compute(telegram_id)
        if not lines:
            return (
                "Portfolio\n--------------------------------------------------\n"
                "No open positions tracked yet."
            )

        total_cost_sol = sum(l.cost_sol for l in lines)
        total_value_sol = sum(l.value_sol or 0.0 for l in lines)
        body_lines: list[str] = []
        for l in lines:
            pnl_txt = f"{l.pnl_percent:+.2f}%" if l.pnl_percent is not None else "—"
            value_txt = f"{l.value_sol:.4f} SOL" if l.value_sol is not None else "—"
            body_lines.append(f"{l.arrow()} `{l.symbol[:8]}` — {pnl_txt} · {value_txt}")

        overall = "—"
        if total_cost_sol > 0 and total_value_sol > 0:
            overall = f"{(total_value_sol / total_cost_sol - 1.0) * 100:+.2f}%"

        return (
            "Portfolio Performance\n"
            "--------------------------------------------------\n"
            + "\n".join(body_lines)
            + "\n--------------------------------------------------\n"
            f"Cost:  {total_cost_sol:.4f} SOL\n"
            f"Value: {total_value_sol:.4f} SOL\n"
            f"Net PnL: {overall}"
        )


# --------------------------------------------------------------------------- #
# Factory
# --------------------------------------------------------------------------- #
def build_analytics(chain: Any, jupiter: Any, db: Any) -> tuple[RiskEngine, PnLTracker]:
    """Construct the shared risk engine + PnL tracker."""
    return RiskEngine(chain, jupiter), PnLTracker(db, jupiter)

