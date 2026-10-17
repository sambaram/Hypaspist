"""
multi_wallet.py
===============
PHASE 3 — Multi-wallet matrix (**non-custodial**): link many external wallet
addresses, propose unsigned fund distribution/sweeping, and build unsigned
buy/sell transactions per wallet.

Wallet matrix
-------------
Each user has one **primary** linked address (mirrored in ``users`` and
``user_wallets``) plus up to ``settings.max_wallets_per_user - 1`` extra linked
addresses. Only *public* addresses are stored — Hypaspist never generates,
imports, or holds a private key.

Fund distribution / consolidation
---------------------------------
* **Distribute**: build an unsigned transaction moving SOL from the primary
  address to every sub-wallet so they all hold an equal balance.
* **Sweep**: build unsigned per-wallet transactions moving spendable SOL back
  to the primary.

Both return the Base64 payload for the user to sign in their own wallet.

Bundler (identical orders across wallets)
-----------------------------------------
``bundle_buy`` / ``bundle_sell`` build one **unsigned** swap transaction per
linked wallet; the user signs each. Each carries its own 1% fee, so revenue
scales with the wallet count.
"""

from __future__ import annotations

import base64
import logging
from dataclasses import dataclass
from typing import Any

from solders.instruction import AccountMeta, Instruction
from solders.message import MessageV0
from solders.signature import Signature
from solders.system_program import ID as SYSTEM_PROGRAM_ID
from solders.transaction import VersionedTransaction

from config import LAMPORTS_PER_SOL, settings
from database import Database
from trading import SwapEngine, TradeError
from wallet import public_key_from_base58

log = logging.getLogger(__name__)

#: System program transfer discriminator (SystemInstruction::Transfer == 2).
_SYSTEM_TRANSFER_DISCRIMINATOR = 2

#: Headroom (lamports) left in a wallet when distributing, to cover its future
#: network fees. 1_000_000 lamports = 0.001 SOL.
_DISTRIBUTE_HEADROOM_LAMPORTS = 1_000_000


@dataclass(slots=True, frozen=True)
class WalletView:
    """A wallet plus its live balance, for display."""

    public_key: str
    label: str | None
    is_primary: bool
    sol_lamports: int

    @property
    def sol(self) -> float:
        return self.sol_lamports / LAMPORTS_PER_SOL


class MultiWalletManager:
    """Owns per-user wallet CRUD, distribution, sweeping, and bundling."""

    def __init__(self, db: Database, engine: SwapEngine, chain: Any) -> None:
        self._db = db
        self._engine = engine
        self._chain = chain  # wallet.ChainClient

    # ------------------------------------------------------------------ #
    # Wallet CRUD (address-only, non-custodial)
    # ------------------------------------------------------------------ #
    async def ensure_primary(self, telegram_id: int, public_key: str) -> None:
        """Register a user's primary linked wallet in the matrix (idempotent)."""
        await self._db.add_wallet(
            telegram_id, public_key, label="Primary", is_primary=True
        )

    async def link_primary(self, telegram_id: int, public_key: str) -> None:
        """Non-custodial alias for :meth:`ensure_primary` used by ``/wallet``."""
        await self.ensure_primary(telegram_id, public_key)

    async def link_wallet(
        self, telegram_id: int, public_key: str, label: str | None = None
    ) -> dict[str, str]:
        """Link an additional external wallet address (no key material)."""
        count = await self._db.count_wallets(telegram_id)
        if count >= settings.max_wallets_per_user:
            raise TradeError(f"Wallet limit reached ({settings.max_wallets_per_user} per user).")
        rec = await self._db.add_wallet(
            telegram_id, public_key,
            label=label or f"Wallet {count + 1}", is_primary=False,
        )
        log.info("Linked wallet %s for user %s", rec.public_key, telegram_id)
        return {"public_key": rec.public_key, "label": rec.label or ""}

    async def list_wallets(self, telegram_id: int) -> list[WalletView]:
        """Return every wallet with its live SOL balance (parallel fetches)."""
        import asyncio

        records = await self._db.list_wallets(telegram_id)
        if not records:
            return []
        balances = await asyncio.gather(
            *(self._chain.get_sol_balance(r.public_key) for r in records),
            return_exceptions=True,
        )
        views: list[WalletView] = []
        for rec, bal in zip(records, balances):
            lamports = bal if isinstance(bal, int) else 0
            views.append(WalletView(rec.public_key, rec.label, rec.is_primary, lamports))
        return views

    async def remove_wallet(self, telegram_id: int, public_key: str) -> None:
        """Delete a non-primary wallet from the matrix."""
        await self._db.remove_wallet(telegram_id, public_key)

    # ------------------------------------------------------------------ #
    # Fund distribution / consolidation
    # ------------------------------------------------------------------ #
    async def distribute(self, telegram_id: int) -> str:
        """Build an **unsigned** tx spreading the primary's SOL across sub-wallets.

        The primary keeps the same share as every sub-wallet (net of headroom),
        so after signing all N wallets hold roughly equal SOL. Returns the Base64
        payload for the primary wallet to sign.
        """
        records = await self._db.list_wallets(telegram_id)
        if len(records) < 2:
            raise TradeError("You need at least two wallets to distribute funds.")

        primary = next((r for r in records if r.is_primary), records[0])
        subs = [r for r in records if not r.is_primary]
        if not subs:
            raise TradeError("No sub-wallets to distribute to.")

        primary_balance = await self._chain.get_sol_balance(primary.public_key)
        # Reserve headroom + the fee payer's network cost for every transfer.
        per_wallet_fee_allowance = 5_000
        distributable = primary_balance - _DISTRIBUTE_HEADROOM_LAMPORTS
        per_target = (distributable // len(records)) - per_wallet_fee_allowance
        if per_target <= 0:
            raise TradeError("Primary wallet balance too low to distribute.")

        # Each sub-wallet should hold ~per_target; top it up to that level.
        transfers: list[Instruction] = []
        for sub in subs:
            sub_balance = await self._chain.get_sol_balance(sub.public_key)
            top_up = per_target - sub_balance
            if top_up > 0:
                transfers.append(self._transfer_ix(primary.public_key, sub.public_key, top_up))
        if not transfers:
            raise TradeError("All wallets already hold their target share.")

        return await self._build_unsigned_transfers(
            payer_public_key=primary.public_key,
            instructions=transfers,
        )

    async def sweep(self, telegram_id: int) -> str:
        """Build an **unsigned** tx consolidating sub-wallet SOL to the primary.

        Each sub-wallet is drained down to a small rent-safe buffer so the
        account stays alive. Returns the Base64 payload for the signer's wallet.
        """
        payloads = await self.build_sweep_payloads(telegram_id)
        if not payloads:
            raise TradeError("Nothing to sweep (all sub-wallets are empty).")
        return payloads[0]

    async def build_sweep_payloads(self, telegram_id: int) -> list[str]:
        """Build one unsigned sweep payload per non-empty sub-wallet."""
        records = await self._db.list_wallets(telegram_id)
        if len(records) < 2:
            raise TradeError("No sub-wallets to sweep from.")

        primary = next((r for r in records if r.is_primary), records[0])
        subs = [r for r in records if not r.is_primary]

        payloads: list[str] = []
        for sub in subs:
            balance = await self._chain.get_sol_balance(sub.public_key)
            spendable = balance - settings.min_sol_reserve_lamports
            if spendable <= 5_000:
                continue
            try:
                ix = self._transfer_ix(sub.public_key, primary.public_key, spendable)
                payloads.append(
                    await self._build_unsigned_transfers(
                        payer_public_key=sub.public_key,
                        instructions=[ix],
                    )
                )
            except TradeError as exc:
                log.warning("Sweep payload for %s failed: %s", sub.public_key, exc)
        return payloads


    # ------------------------------------------------------------------ #
    # Local transaction helpers (unsigned / non-custodial)
    # ------------------------------------------------------------------ #
    @staticmethod
    def _transfer_ix(src: str, dst: str, lamports: int) -> Instruction:
        """Build a native SOL transfer instruction {src -> dst}."""
        data = bytes([_SYSTEM_TRANSFER_DISCRIMINATOR]) + int(lamports).to_bytes(8, "little")
        return Instruction(
            program_id=SYSTEM_PROGRAM_ID,
            accounts=[
                AccountMeta(public_key_from_base58(src), True, True),
                AccountMeta(public_key_from_base58(dst), False, True),
            ],
            data=data,
        )

    async def _build_unsigned_transfers(
        self,
        *,
        payer_public_key: str,
        instructions: list[Instruction],
    ) -> str:
        """Compile transfers into an **unsigned** v0 transaction (Base64).

        Distribution/sweep transactions are small and simple, so we build them
        directly (no Jupiter) against a fresh blockhash and return the Base64
        payload for the user's wallet to sign. No key is ever held server-side.
        """
        if not instructions:
            raise TradeError("No instructions to build.")

        payer = public_key_from_base58(payer_public_key)
        resp = await self._chain.client.get_latest_blockhash()
        blockhash = resp.value.blockhash

        message = MessageV0.try_compile(
            payer=payer,
            instructions=instructions,
            address_lookup_table_accounts=[],
            recent_blockhash=blockhash,
        )
        n_sign = message.header.num_required_signatures
        unsigned = VersionedTransaction.populate(message, [Signature.default()] * n_sign)
        return base64.b64encode(bytes(unsigned)).decode("ascii")


    # ------------------------------------------------------------------ #
    # Multi-wallet unsigned fan-out (sign each in your own wallet)
    # ------------------------------------------------------------------ #
    async def bundle_buy(
        self,
        telegram_id: int,
        *,
        token_mint: str,
        sol_per_wallet: float,
        slippage_bps: int,
    ) -> list[dict[str, str]]:
        """Build an **unsigned** buy for every linked wallet.

        Each wallet gets its own unsigned swap transaction (own 1% fee); the
        user signs each in their own wallet. Returns a per-wallet result list
        ``[{wallet, status, payload_b64|error}]``.
        """
        records = await self._db.list_wallets(telegram_id)
        if not records:
            raise TradeError("No wallets linked. Use /wallet first.")

        referral_chain = await self._referral_wallets(telegram_id)

        results: list[dict[str, str]] = []
        for rec in records:
            try:
                swap = await self._engine.buy(
                    user_public_key=rec.public_key,
                    token_mint=token_mint,
                    sol_amount=sol_per_wallet,
                    slippage_bps=slippage_bps,
                    referral_chain=referral_chain,
                )
                # MANDATORY pre-signing gate (validate + fail-closed simulation).
                await self._engine.gate(swap)
                results.append({
                    "wallet": rec.public_key,
                    "status": "ready",
                    "payload_b64": swap.payload_b64,
                })
            except TradeError as exc:
                results.append({"wallet": rec.public_key, "status": "failed", "error": str(exc)})
                log.warning("Bundle buy skipped wallet %s: %s", rec.public_key, exc)
            except Exception as exc:  # noqa: BLE001 - TxGateError (fail-closed)
                results.append({"wallet": rec.public_key, "status": "failed", "error": str(exc)})
                log.warning("Bundle buy gate rejected wallet %s: %s", rec.public_key, exc)
        return results

    async def bundle_sell(
        self,
        telegram_id: int,
        *,
        token_mint: str,
        percent: int,
        slippage_bps: int,
    ) -> list[dict[str, str]]:
        """Build an **unsigned** sell of ``percent`` % from every linked wallet."""
        records = await self._db.list_wallets(telegram_id)
        if not records:
            raise TradeError("No wallets linked. Use /wallet first.")

        referral_chain = await self._referral_wallets(telegram_id)
        results: list[dict[str, str]] = []
        for rec in records:
            try:
                swap = await self._engine.sell(
                    user_public_key=rec.public_key,
                    token_mint=token_mint,
                    percent=percent,
                    slippage_bps=slippage_bps,
                    referral_chain=referral_chain,
                )
                # MANDATORY pre-signing gate (validate + fail-closed simulation).
                await self._engine.gate(swap)
                results.append({
                    "wallet": rec.public_key,
                    "status": "ready",
                    "payload_b64": swap.payload_b64,
                })
            except TradeError as exc:
                results.append({"wallet": rec.public_key, "status": "failed", "error": str(exc)})
                log.warning("Bundle sell skipped wallet %s: %s", rec.public_key, exc)
            except Exception as exc:  # noqa: BLE001 - TxGateError (fail-closed)
                results.append({"wallet": rec.public_key, "status": "failed", "error": str(exc)})
                log.warning("Bundle sell gate rejected wallet %s: %s", rec.public_key, exc)
        return results

    async def _referral_wallets(self, telegram_id: int) -> list[str]:
        """Resolve the trader's referral wallets (Phase 5 integration)."""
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
def build_multi_wallet(db: Database, engine: SwapEngine, chain: Any) -> MultiWalletManager:
    """Construct the shared :class:`MultiWalletManager`."""
    return MultiWalletManager(db, engine, chain)

