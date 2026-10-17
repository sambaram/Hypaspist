"""
referral.py
===========
PHASE 5 — Multi-tier referral splitting engine.

Design
------
The referral tree is stored in ``referrals`` (each user -> their direct inviter).
A user's *chain* is walked up to three levels: ``[tier1, tier2, tier3]``.

When a user trades, the collected 1% fee is split **inside the atomic swap
transaction** (see ``trading.compute_referral_splits`` / ``build_fee_transfers``)
so referrers are paid in the same slot as the trade — no separate payout
transaction, no custody risk, no IOU accounting.

Default split (``config.REFERRAL_TIER_SHARES``): tier-1 25%, tier-2 15%,
tier-3 5%; the remaining 55% goes to ``OWNER_FEE_WALLET``.

This module provides the **orchestration**: resolving wallets for the chain,
recording the earnings in ``referral_earnings`` (for the dashboard), and
generating invite links / stats text.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

import config as _config
from database import Database
from trading import FeeSplit, compute_referral_splits

log = logging.getLogger(__name__)


@dataclass(slots=True)
class ReferralResolution:
    """Result of resolving a user's referral chain for a given trade fee."""

    chain_user_ids: list[int]        # telegram ids, tier-1 first
    chain_wallets: list[str]         # their wallet pubkeys (parallel to ids)
    splits: list[FeeSplit]           # fee transfers to attach to the swap
    owner_share: int                 # lamports that go to OWNER_FEE_WALLET


# --------------------------------------------------------------------------- #
# Engine
# --------------------------------------------------------------------------- #
class ReferralEngine:
    """Resolves referral chains and records referral earnings.

    Holds a reference to the shared :class:`database.Database`. Stateless per
    call, so it is safe to share across all worker coroutines.
    """

    def __init__(self, db: Database) -> None:
        self._db = db

    # ------------------------------------------------------------------ #
    # Chain resolution
    # ------------------------------------------------------------------ #
    async def resolve_for_fee(self, telegram_id: int, fee_lamports: int) -> ReferralResolution:
        """Resolve the referrer wallets + exact fee splits for one trade.

        The returned ``chain_wallets`` is fed straight into the swap as
        ``referral_chain``; we also return the precomputed ``splits`` so the
        caller can log/persist without recomputation.
        """
        if fee_lamports <= 0:
            return ReferralResolution([], [], [], 0)

        # Read the schedule lazily: ``REFERRAL_SPLIT_PERCENTAGE`` is applied to
        # ``config.REFERRAL_TIER_SHARES`` at boot, so importing the tuple by value
        # here would freeze the pre-boot default.
        tier_shares = _config.REFERRAL_TIER_SHARES
        chain_ids = await self._db.get_referral_chain(
            telegram_id, max_tiers=len(tier_shares)
        )
        if not chain_ids:
            return ReferralResolution([], [], [], fee_lamports)

        wallets: list[str] = []
        kept_ids: list[int] = []
        for rid in chain_ids:
            wallet = await self._resolve_payout_wallet(rid)
            if wallet:
                wallets.append(wallet)
                kept_ids.append(rid)

        if not wallets:
            return ReferralResolution([], [], [], fee_lamports)

        splits, owner_share = compute_referral_splits(fee_lamports, wallets, tier_shares)
        return ReferralResolution(kept_ids, wallets, splits, owner_share)

    async def _resolve_payout_wallet(self, telegram_id: int) -> str | None:
        """Return the wallet where a referrer receives fees.

        Preference: the explicit primary wallet (``user_wallets``), then the
        legacy ``users.public_key`` (same wallet on older accounts).
        """
        primary = await self._db.primary_wallet(telegram_id)
        if primary is not None:
            return primary.public_key
        user = await self._db.get_user(telegram_id)
        return user.public_key if user is not None else None

    # ------------------------------------------------------------------ #
    # Recording
    # ------------------------------------------------------------------ #
    async def record_earnings(
        self,
        resolution: ReferralResolution,
        from_user_id: int,
        trade_id: int | None = None,
    ) -> None:
        """Persist each referrer's share for the dashboard/analytics.

        Best-effort: a DB hiccup here must never fail a completed trade, so we
        catch internally and log rather than raising.
        """
        if not resolution.splits:
            return
        for tier_index, split in enumerate(resolution.splits):
            if tier_index >= len(resolution.chain_user_ids):
                break
            referrer_id = resolution.chain_user_ids[tier_index]
            try:
                await self._db.record_referral_earning(
                    referrer_id=referrer_id,
                    from_user_id=from_user_id,
                    tier=tier_index + 1,
                    lamports=split.lamports,
                    trade_id=trade_id,
                )
            except Exception:  # noqa: BLE001 - earnings bookkeeping is non-critical
                log.exception("Failed to record referral earning for %s", referrer_id)

    # ------------------------------------------------------------------ #
    # Onboarding / stats
    # ------------------------------------------------------------------ #
    async def attach_referrer_from_payload(self, telegram_id: int, payload: str | None) -> bool:
        """Link a new user to a referrer given a ``/start <payload>`` argument.

        ``payload`` is the referrer's numeric Telegram id carried by the invite
        link. Returns ``True`` if a link was created.
        """
        if not payload:
            return False
        try:
            referrer_id = int(payload.strip())
        except (TypeError, ValueError):
            return False
        ok = await self._db.set_referrer(telegram_id, referrer_id)
        if ok:
            log.info("User %s linked to referrer %s", telegram_id, referrer_id)
        return ok

    async def stats(self, telegram_id: int) -> dict[str, float]:
        """Return a referrer's dashboard numbers (lamports + SOL convenience)."""
        breakdown = await self._db.referral_breakdown(telegram_id)
        total = await self._db.referral_earnings_total(telegram_id)
        direct = await self._db.referral_count(telegram_id)
        return {
            "direct_referrals": float(direct),
            "total_lamports": float(total),
            "total_sol": total / 1_000_000_000,
            "tier1_sol": breakdown.get(1, 0) / 1_000_000_000,
            "tier2_sol": breakdown.get(2, 0) / 1_000_000_000,
            "tier3_sol": breakdown.get(3, 0) / 1_000_000_000,
        }

    def invite_link(self, bot_username: str, telegram_id: int) -> str:
        """Build a t.me deep link that carries the referrer id as the payload."""
        return f"https://t.me/{bot_username}?start={telegram_id}"

    @staticmethod
    def tier_shares_text() -> str:
        """Human-readable description of the referral split (for the UI)."""
        tier_shares = _config.REFERRAL_TIER_SHARES
        lines = []
        for idx, share in enumerate(tier_shares):
            lines.append(f"  Tier {idx + 1}: {share * 100:g}%")
        owner = (1 - sum(tier_shares)) * 100
        lines.append(f"  Owner (platform): {owner:g}%")
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Factory
# --------------------------------------------------------------------------- #
def build_referral_engine(db: Database) -> ReferralEngine:
    """Construct the shared :class:`ReferralEngine` from settings."""
    return ReferralEngine(db)
