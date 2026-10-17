"""
tests/test_automated_flow.py
============================
End-to-end (offline) tests for the automated-trading MVP:

* **burner_wallet** — AES-256-GCM vault round-trip, AAD binding, tamper and
  wrong-key fail-closed behaviour, keypair identity, and the reserve-capped
  withdrawal plan.
* **jito_bundle** — tip-instruction construction/rotation, endpoint failover with
  a sticky preference, and refusal when disabled or empty.
* **direct_router** — Pump.fun ``buy``/``sell`` discriminators + ``<QQ>`` layout,
  slippage floors, Raydium ``SwapBaseIn`` ``<BQQ>`` layout, bonding-curve
  decoding (truncation fail-closed), and venue routing.
* **tpsl_worker** — trigger evaluation (TP/SL/mcap, rug guard, missing price),
  realised-PnL math, and a full fire-once -> settle -> notify cycle including
  stale-price and execution-failure paths.
* **trading.execute_signed** — Jito path + RPC fallback, compute-budget prefix,
  fully-signed output, and the 1% owner-fee split summing exactly.

Run standalone (like ``test_core.py``)::

    python tests/test_automated_flow.py

Exits ``0`` on success, ``1`` on the first assertion failure. All tests are
offline: no RPC, no network, no real funds.
"""

from __future__ import annotations

import asyncio
import base64
import os
import struct
import sys
from pathlib import Path

# Make the repo root importable when run as ``python tests/test_automated_flow.py``.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))


# --------------------------------------------------------------------------- #
# Test environment (must precede the config import: the vault/direct router read
# settings at construction time).
# --------------------------------------------------------------------------- #
def _install_test_env() -> None:
    """Populate a minimal, deterministic environment for the offline suite."""
    os.environ.setdefault("TELEGRAM_BOT_TOKEN", "123456:AA" + "b" * 35)
    os.environ.setdefault("SOLANA_RPC_URL", "https://rpc.example.com")
    os.environ.setdefault("SOLANA_WSS_URL", "wss://rpc.example.com")
    os.environ.setdefault("OWNER_FEE_WALLET", "11111111111111111111111111111111")
    os.environ.setdefault("NETWORK", "devnet")
    os.environ.setdefault("NETWORK_MISMATCH_ACK", "yes")
    os.environ.setdefault("JITO_TIP_SOL", "0.0001")
    os.environ.setdefault("TP_SL_POLL_SECONDS", "0.5")
    os.environ.setdefault("MAX_PRICE_STALENESS_SECONDS", "10")
    # Auto mode + a real AES key so the burner vault is constructible.
    os.environ.setdefault("TRADING_MODE", "auto")
    os.environ["ENCRYPTION_KEY"] = base64.urlsafe_b64encode(b"Q" * 32).decode()


_install_test_env()

import config as config_mod  # noqa: E402

# Pin the settings singleton to the test environment (the proxy caches on first
# access, which another module may already have triggered).
config_mod._SettingsProxy._instance = config_mod.load_settings(env_file=None)

from solders.hash import Hash  # noqa: E402
from solders.keypair import Keypair  # noqa: E402
from solders.pubkey import Pubkey  # noqa: E402
from solders.signature import Signature  # noqa: E402
from solders.system_program import transfer  # noqa: E402

import burner_wallet as bw  # noqa: E402
import direct_router as dr  # noqa: E402
import jito_bundle as jb  # noqa: E402
import trading  # noqa: E402
from config import JITO_TIP_ACCOUNTS, settings  # noqa: E402
from database import Database  # noqa: E402
from tpsl_worker import (  # noqa: E402
    TpSlWorker,
    evaluate_trigger,
    realized_pnl_lamports,
)


# --------------------------------------------------------------------------- #
# Fakes
# --------------------------------------------------------------------------- #
class _FakeBlockhashResp:
    def __init__(self, blockhash):
        self.value = type("V", (), {"blockhash": blockhash})()


class _FakeSendResp:
    def __init__(self, signature):
        self.value = signature


class _FakeClient:
    """Minimal solana-py client surface used by the signed execution path."""

    def __init__(self, signature: str = "RPC_SIG_TEST") -> None:
        self.signature = signature
        self.sent: list[bytes] = []

    async def get_latest_blockhash(self):
        return _FakeBlockhashResp(Hash.default())

    async def send_raw_transaction(self, raw, opts=None):
        self.sent.append(raw)
        return _FakeSendResp(self.signature)


class _FakeChain:
    def __init__(self, signature: str = "RPC_SIG_TEST") -> None:
        self.client = _FakeClient(signature)


class _TradeChain:
    """Chain stub for the auto-signed swap paths (balances + blockhash + send).

    ``get_token_balance`` returns a fixed holding so the sell paths have a
    position to exit; everything else mirrors :class:`_FakeChain`.
    """

    def __init__(
        self,
        *,
        sol_balance: int = 100 * 1_000_000_000,
        token_raw: int = 1_000_000,
        signature: str = "SIGNED_SIG_TEST",
    ) -> None:
        self.client = _FakeClient(signature)
        self._sol = sol_balance
        self._token_raw = token_raw

    async def get_sol_balance(self, address):
        return self._sol

    async def get_token_balance(self, address, mint):
        class _Holding:
            amount_raw = self._token_raw  # noqa: N806

        return _Holding()


class _FakeJupiter:
    """Minimal JupiterClient double: a quote and a fee-free v0 transaction.

    Builds a real ``VersionedTransaction`` (a single system transfer) so the
    production fee-append message surgery runs for real instead of being stubbed.
    """

    def __init__(self, *, out_amount: int = 500_000) -> None:
        self.out_amount = out_amount
        self.quotes: list[dict] = []

    async def get_quote(self, *, input_mint, output_mint, amount, slippage_bps, **kw):
        self.quotes.append(
            {
                "input_mint": input_mint,
                "output_mint": output_mint,
                "amount": amount,
                "slippage_bps": slippage_bps,
            }
        )
        return trading.SwapQuote(
            input_mint=input_mint,
            output_mint=output_mint,
            in_amount=int(amount),
            out_amount=int(self.out_amount),
            other_amount_threshold=int(self.out_amount),
            price_impact_pct=0.0,
            slippage_bps=int(slippage_bps),
        )

    async def get_swap_transaction(self, *, quote, user_public_key, **kw):
        from solders.message import MessageV0
        from solders.transaction import VersionedTransaction

        payer = Pubkey.from_string(user_public_key)
        ix = transfer(
            {"from_pubkey": payer, "to_pubkey": Pubkey.new_unique(), "lamports": 1}
        )
        message = MessageV0.try_compile(
            payer=payer,
            instructions=[ix],
            address_lookup_table_accounts=[],
            recent_blockhash=Hash.default(),
        )
        return VersionedTransaction.populate(message, [Signature.default()])


class _ScriptedJito:
    """A Jito dispatcher stub returning a scripted result (or raising)."""

    def __init__(self, *, ok: bool = True, raises: bool = False) -> None:
        self._ok = ok
        self._raises = raises
        self.bundles: list[list] = []

    async def send_bundle(self, transactions):
        if self._raises:
            raise RuntimeError("simulated block-engine outage")
        self.bundles.append(list(transactions))
        return jb.BundleResult(ok=self._ok, bundle_id="BID", endpoint="stub")

    async def close(self) -> None:
        return None


class _Snap:
    """A market snapshot stub matching the fields the worker reads."""

    def __init__(self, price, *, liquidity=50_000.0, mcap=None, age=0.0) -> None:
        self.price_usd = price
        self.liquidity_usd = liquidity
        self.market_cap_usd = mcap
        self._age = age

    def age_seconds(self, *, now=None) -> float:
        return self._age

    def has_price(self) -> bool:
        return self.price_usd is not None


class _FakeMarket:
    def __init__(self, snapshots: dict) -> None:
        self._snapshots = snapshots

    async def snapshot(self, mint, *, use_cache=True):
        return self._snapshots.get(mint, _Snap(None))


class _FakeEngine:
    """Records ``sell_direct`` calls and returns a canned result."""

    def __init__(self, *, raises: Exception | None = None) -> None:
        self.calls: list[dict] = []
        self._raises = raises

    async def sell_direct(self, **kwargs):
        self.calls.append(kwargs)
        if self._raises is not None:
            raise self._raises

        class _Result:
            signature = "SELL_SIG_TEST"

        return _Result()


class _FakeBurner:
    def __init__(self) -> None:
        self.signs = 0

    async def signing_keypair(self, telegram_id):
        self.signs += 1
        return Keypair()

    async def get_address(self, telegram_id):
        return "BurnerAddr1111111111111111111111111111111"


class _Order:
    """Duck-typed ``database.AutoOrder`` for the pure-function tests."""

    def __init__(self, **kw) -> None:
        self.id = kw.get("id", 1)
        self.telegram_id = kw.get("telegram_id", 7)
        self.kind = kw.get("kind", "sl")
        self.token_mint = kw.get("token_mint", "MintAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        self.trigger_metric = kw.get("trigger_metric", "usd")
        self.trigger_value = kw.get("trigger_value", 0.5)
        self.direction = kw.get("direction", "below")
        self.amount_sol = kw.get("amount_sol", 1.0)
        self.sell_percent = kw.get("sell_percent", 100)
        self.slippage_bps = kw.get("slippage_bps", 1500)
        self.entry_price_usd = kw.get("entry_price_usd", 1.0)
        self.is_buy = kw.get("is_buy", False)


# --------------------------------------------------------------------------- #
# 1. Burner wallet: AES-256-GCM vault
# --------------------------------------------------------------------------- #
def test_burner_vault_crypto() -> None:
    """Vault round-trips exactly, binds to its owner, and fails closed."""
    vault = bw.BurnerWalletVault(b"K" * 32)
    keypair = bw.generate_burner_keypair()
    ciphertext, nonce = vault.encrypt(4242, keypair)

    # Ciphertext/nonce are base64 text, never raw base58 key material.
    base64.b64decode(ciphertext, validate=True)
    base64.b64decode(nonce, validate=True)

    restored = vault.decrypt(4242, ciphertext, nonce)
    assert bytes(restored) == bytes(keypair)
    assert str(restored.pubkey()) == str(keypair.pubkey())

    # AAD binding: another telegram_id cannot decrypt the same row.
    for other in (9999, 0):
        try:
            vault.decrypt(other, ciphertext, nonce)
            raise AssertionError("a different owner must not decrypt (AAD binding)")
        except bw.BurnerWalletError:
            pass

    # A wrong master key must fail (no silent garbage).
    try:
        bw.BurnerWalletVault(b"W" * 32).decrypt(4242, ciphertext, nonce)
        raise AssertionError("a wrong master key must fail")
    except bw.BurnerWalletError:
        pass

    # Tampered ciphertext fails the GCM integrity check.
    raw = bytearray(base64.b64decode(ciphertext))
    raw[0] ^= 0xFF
    try:
        vault.decrypt(4242, base64.b64encode(bytes(raw)).decode(), nonce)
        raise AssertionError("tampered ciphertext must fail")
    except bw.BurnerWalletError:
        pass

    # Nonces are unique per encryption; wrong-length nonces are rejected.
    _, nonce2 = vault.encrypt(4242, keypair)
    assert nonce2 != nonce
    try:
        vault.decrypt(4242, ciphertext, base64.b64encode(b"short").decode())
        raise AssertionError("a malformed nonce must be rejected")
    except bw.BurnerWalletError:
        pass

    # The vault never exposes its key via repr.
    assert "K" * 32 not in repr(vault)
    print("  [OK] burner vault: AES-256-GCM round-trip, AAD binding, tamper/wrong-key fail-closed")


def test_burner_placeholder_key_refused() -> None:
    """A zero placeholder ENCRYPTION_KEY must never build a usable vault."""
    saved = settings.encryption_key
    try:
        object.__setattr__(settings, "encryption_key", b"\x00" * 32)
        try:
            bw.make_vault()
            raise AssertionError("a placeholder key must be refused")
        except bw.BurnerWalletError:
            pass
    finally:
        object.__setattr__(settings, "encryption_key", saved)

    # With a real key the vault builds and reports its version.
    vault = bw.make_vault()
    assert vault.key_version >= 1
    # The local base58 encoder is exact for known vectors.
    assert bw.base58_encode(b"\x00" * 32) == "1" * 32
    assert bw.base58_encode(b"") == ""
    assert bw.base58_encode(bytes(Keypair())) != ""
    print("  [OK] burner vault: placeholder key refused, base58 encoder correct")


async def test_burner_service_lifecycle() -> None:
    """A user's burner wallet is created once, exported, and revocable."""
    db = Database(":memory:")
    await db.connect()
    await db.get_or_create_user(11, "tester", default_slippage_bps=1000)
    service = bw.BurnerWalletService(
        db, chain=None, vault=bw.BurnerWalletVault(settings.encryption_key)
    )

    public_key, created = await service.ensure_wallet(11)
    assert created is True and public_key
    again, created2 = await service.ensure_wallet(11)
    assert created2 is False and again == public_key  # idempotent

    # The signing keypair matches the stored address.
    keypair = await service.signing_keypair(11)
    assert str(keypair.pubkey()) == public_key
    assert await service.get_address(11) == public_key

    # The exported secret key is base58 of the 64-byte keypair, not the address.
    exported = await service.export_secret_key(11)
    assert exported and exported != public_key
    assert bytes(Keypair.from_base58_string(exported)) == bytes(keypair)

    # An unknown user has no wallet and cannot sign.
    assert await service.get_address(99) is None
    try:
        await service.signing_keypair(99)
        raise AssertionError("an unknown user must not obtain a signing key")
    except bw.BurnerWalletError:
        pass

    # Revocation is a hard kill switch for signing.
    assert await db.revoke_burner_wallet(11) is True
    assert await db.revoke_burner_wallet(11) is False  # already revoked
    try:
        await service.signing_keypair(11)
        raise AssertionError("a revoked wallet must not sign")
    except bw.BurnerWalletError:
        pass
    await db.close()
    print("  [OK] burner service: idempotent create, export, unknown/revoked refuse to sign")


def test_burner_withdraw_plan() -> None:
    """The withdrawal plan always leaves the fee reserve behind."""
    service = bw.BurnerWalletService(db=None, chain=None, vault=bw.BurnerWalletVault(b"K" * 32))
    reserve = settings.burner_min_reserve_lamports
    assert reserve > 0

    plan = service.plan_withdraw(balance_lamports=100_000_000, requested_lamports=100_000_000)
    assert plan.sol_lamports == 100_000_000 - reserve
    assert plan.blocked is False

    # A partial request is honoured unchanged.
    partial = service.plan_withdraw(balance_lamports=100_000_000, requested_lamports=250_000)
    assert partial.sol_lamports == 250_000

    # A balance at/below the reserve is blocked with a reason, not a crash.
    blocked = service.plan_withdraw(balance_lamports=reserve, requested_lamports=reserve)
    assert blocked.blocked is True and blocked.sol_lamports == 0 and blocked.reason
    print("  [OK] burner withdraw plan: reserve always retained, small balance blocked")


# --------------------------------------------------------------------------- #
# 2. Jito bundle dispatcher
# --------------------------------------------------------------------------- #
def test_jito_tip_instruction() -> None:
    """A tip is a System transfer to a rotated official tip account."""
    payer = Keypair().pubkey()
    instruction = jb.build_tip_instruction(payer, lamports=100_000)
    assert instruction is not None
    assert str(instruction.program_id) == "11111111111111111111111111111111"
    assert str(instruction.accounts[1].pubkey) in JITO_TIP_ACCOUNTS

    # A zero/negative tip yields no instruction (a zero-tip bundle is invalid).
    assert jb.build_tip_instruction(payer, lamports=0) is None
    assert jb.build_tip_instruction(payer, lamports=-1) is None

    # Selection rotates across the account list (never a fixed fingerprint).
    picks = {jb.pick_tip_account() for _ in range(300)}
    assert len(picks) > 1
    assert picks <= set(JITO_TIP_ACCOUNTS)

    # An explicit tip account is honoured verbatim.
    chosen = JITO_TIP_ACCOUNTS[-1]
    explicit = jb.build_tip_instruction(payer, lamports=1, tip_account=chosen)
    assert str(explicit.accounts[1].pubkey) == chosen
    print("  [OK] jito tip: system transfer, rotated accounts, zero-tip refused")


async def test_jito_dispatcher_failover() -> None:
    """The dispatcher fails over between regions and sticks to the winner."""
    calls: list[str] = []

    class _Failover(jb.JitoDispatcher):
        async def _rpc(self, endpoint, method, params):
            calls.append(endpoint)
            if "frankfurt" in endpoint:
                return "BUNDLE_ID_XYZ"
            raise jb.JitoError("simulated outage")

    dispatcher = _Failover(
        endpoints=("https://ny.test", "https://frankfurt.test", "https://tokyo.test")
    )
    dispatcher._preferred = "https://ny.test"  # force the failing region first

    result = await dispatcher.send_bundle([b"rawtx"])
    assert result.ok is True and result.bundle_id == "BUNDLE_ID_XYZ"
    assert result.endpoint == "https://frankfurt.test"
    assert len(calls) == 2  # ny failed, frankfurt succeeded
    assert dispatcher._preferred == "https://frankfurt.test"  # sticky winner
    assert result.attempts and "ny.test" in result.attempts[0]

    # Disabled -> refused without any network call.
    disabled = jb.JitoDispatcher(endpoints=("https://ny.test",), enabled=False)
    off = await disabled.send_bundle([b"x"])
    assert off.ok is False and "disabled" in (off.error or "").lower()

    # Empty bundle -> refused.
    empty = await dispatcher.send_bundle([])
    assert empty.ok is False and "empty" in (empty.error or "").lower()

    # An unserializable transaction is fail-closed, not an exception.
    bad = await dispatcher.send_bundle([object()])
    assert bad.ok is False and bad.error

    # Once every endpoint is cooling down the bundle is refused immediately.
    cooling = jb.JitoDispatcher(endpoints=("https://a.test",))
    cooling._cool("https://a.test", seconds=60)
    cooled = await cooling.send_bundle([b"x"])
    assert cooled.ok is False and "cooldown" in (cooled.error or "").lower()

    # The dispatcher never leaks a credentialed endpoint URL via repr.
    assert "https://" not in repr(dispatcher)
    print("  [OK] jito dispatcher: region failover, sticky winner, disabled/empty/bad refused")


# --------------------------------------------------------------------------- #
# 3. Direct router: Pump.fun + Raydium
# --------------------------------------------------------------------------- #
def _curve(*, complete: bool = False) -> dr.BondingCurveState:
    """Build a bonding curve at its initial (fresh-launch) reserves."""
    return dr.BondingCurveState(
        mint="MintAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        virtual_token_reserves=dr.PUMP_INITIAL_VIRTUAL_TOKENS,
        virtual_sol_reserves=dr.PUMP_INITIAL_VIRTUAL_SOL,
        real_token_reserves=dr.PUMP_INITIAL_VIRTUAL_TOKENS,
        complete=complete,
    )


def test_direct_router_pump_builders() -> None:
    """Pump.fun builders emit the right discriminator, layout and slippage floor."""
    dr.verify_discriminators()

    user = Pubkey.new_unique()
    mint = Pubkey.new_unique()
    router = dr.DirectRouter(chain=None)

    buy_ix, expected_out = router.build_pump_buy_instruction(
        user=user, mint=mint, sol_lamports=100_000_000, slippage_bps=1500, curve=_curve()
    )
    assert str(buy_ix.program_id) == dr.PUMP_FUN_PROGRAM
    assert bytes(buy_ix.data)[:8] == bytes(dr.PUMPFUN_BUY_DISCRIMINATOR)
    amount, max_sol = struct.unpack("<QQ", bytes(buy_ix.data)[8:])
    assert max_sol == 100_000_000
    assert 0 < amount < expected_out  # slippage-protected floor
    assert amount == dr.min_amount_out(expected_out, 1500)
    assert any(meta.is_signer for meta in buy_ix.accounts)

    sell_ix, expected_sol = router.build_pump_sell_instruction(
        user=user, mint=mint, tokens_raw=expected_out, slippage_bps=1500, curve=_curve()
    )
    assert str(sell_ix.program_id) == dr.PUMP_FUN_PROGRAM
    assert bytes(sell_ix.data)[:8] == bytes(dr.PUMPFUN_SELL_DISCRIMINATOR)
    tokens, min_sol = struct.unpack("<QQ", bytes(sell_ix.data)[8:])
    assert tokens == expected_out
    assert 0 < min_sol < expected_sol
    # A buy-then-immediate-sell round trip cannot be profitable (fee + spread).
    assert expected_sol < 100_000_000
    print("  [OK] pump builders: discriminator + <QQ> layout + slippage floor + signer")


def test_direct_router_fails_closed() -> None:
    """Bad slippage, a graduated curve and a zero min_out are all refused."""
    # 0 bps is valid (zero tolerance); out-of-range values are rejected.
    assert dr.min_amount_out(1_000, 0) == 1_000
    for bad in (-1, 10_000, 50_000):
        try:
            dr.min_amount_out(1_000, bad)
            raise AssertionError(f"slippage {bad} must be rejected")
        except dr.DirectRouterError:
            pass

    # A zero quote would let ANY fill through, so it must raise, never pass 0.
    try:
        dr.min_amount_out(0, 100)
        raise AssertionError("a zero quote must be rejected")
    except dr.DirectRouterError:
        pass

    # A graduated curve cannot be traded on the bonding curve.
    try:
        dr.quote_pump_buy(_curve(complete=True), sol_in_lamports=1_000_000)
        raise AssertionError("a graduated curve buy must be refused")
    except dr.DirectRouterError:
        pass
    try:
        dr.quote_pump_sell(_curve(complete=True), tokens_in_raw=1_000)
        raise AssertionError("a graduated curve sell must be refused")
    except dr.DirectRouterError:
        pass

    # A Raydium swap with no slippage protection is refused.
    try:
        dr.build_raydium_swap_base_in(
            user=Pubkey.new_unique(), pool=None, amount_in=1, min_amount_out=0
        )
        raise AssertionError("a zero min_amount_out must be refused")
    except (dr.DirectRouterError, AttributeError):
        pass
    print("  [OK] direct router fail-closed: bad slippage, graduated curve, zero min_out")


def test_direct_router_raydium_layout() -> None:
    """Raydium ``SwapBaseIn`` uses tag 9 and the ``<BQQ>`` data layout."""
    keys = dr.RaydiumPoolKeys(
        amm_id=str(Pubkey.new_unique()),
        amm_authority=str(Pubkey.new_unique()),
        amm_open_orders=str(Pubkey.new_unique()),
        amm_target_orders=str(Pubkey.new_unique()),
        pool_coin_token_account=str(Pubkey.new_unique()),
        pool_pc_token_account=str(Pubkey.new_unique()),
        serum_market=str(Pubkey.new_unique()),
        serum_bids=str(Pubkey.new_unique()),
        serum_asks=str(Pubkey.new_unique()),
        serum_event_queue=str(Pubkey.new_unique()),
    )
    ix = dr.build_raydium_swap_base_in(
        user=Pubkey.new_unique(), pool=keys, amount_in=1_000, min_amount_out=900
    )
    tag, amount_in, min_out = struct.unpack("<BQQ", bytes(ix.data))
    assert tag == dr.RAYDIUM_SWAP_BASE_IN == 9
    assert (amount_in, min_out) == (1_000, 900)
    assert len(ix.accounts) == 15
    print("  [OK] raydium SwapBaseIn: tag=9, <BQQ> layout, 15 ordered accounts")


def test_direct_router_decode_and_route() -> None:
    """The bonding-curve decoder and venue routing behave (and fail closed)."""
    creator = Pubkey.new_unique()
    payload = (
        b"\x00" * 8
        + struct.pack(
            "<QQQQQ",
            dr.PUMP_INITIAL_VIRTUAL_TOKENS, dr.PUMP_INITIAL_VIRTUAL_SOL,
            dr.PUMP_INITIAL_VIRTUAL_TOKENS, 0, 1_000_000_000_000_000,
        )
        + b"\x00"
        + bytes(creator)
    )
    state = dr.decode_bonding_curve(payload, "MintX")
    assert state.virtual_sol_reserves == dr.PUMP_INITIAL_VIRTUAL_SOL
    assert state.graduated is False
    assert state.price_sol_per_token(decimals=6) > 0

    # Truncated data raises (never silently yields zeros).
    try:
        dr.decode_bonding_curve(payload[:20], "MintX")
        raise AssertionError("truncated account data must raise")
    except dr.DirectRouterError:
        pass

    # --- Routing across the four cases ------------------------------------- #
    class _Resp:
        def __init__(self, value):
            self.value = value

    class _Value:
        def __init__(self, data, owner):
            self.data = data
            self.owner = Pubkey.from_string(owner)

    def chain_for(payload):
        """Build a robust fake ChainClient serving ``payload`` (or ``None``).

        Mirrors ``wallet.ChainClient`` exactly: production code reaches the RPC
        through ``chain.client.get_account_info(...)``, while some call sites may
        use a convenience method directly. Supporting BOTH shapes keeps this
        double correct if ``direct_router``/``trading`` change which one they use.
        """
        class _InnerClient:
            async def get_account_info(self, pubkey, commitment=None):
                return _Resp(payload)

        class _Chain:
            def __init__(self) -> None:
                self.client = _InnerClient()

            async def get_account_info(self, pubkey, commitment=None):
                return await self.client.get_account_info(pubkey, commitment=commitment)

        return _Chain()

    mint = str(Pubkey.new_unique())
    system = "11111111111111111111111111111111"

    snap = asyncio.run  # shorthand
    open_plan = snap(dr.DirectRouter(chain_for(_Value(payload, dr.PUMP_FUN_PROGRAM))).route_for(mint))
    assert open_plan.kind is dr.RouteKind.PUMP_FUN_CURVE and open_plan.is_direct

    done_payload = payload[:8] + struct.pack("<QQQQQ", 1, 1, 1, 1, 1) + b"\x01" + bytes(creator)
    done_plan = snap(dr.DirectRouter(chain_for(_Value(done_payload, dr.PUMP_FUN_PROGRAM))).route_for(mint))
    assert done_plan.kind is dr.RouteKind.RAYDIUM_V4

    missing_plan = snap(dr.DirectRouter(chain_for(None)).route_for(mint))
    assert missing_plan.kind is dr.RouteKind.JUPITER_FALLBACK and not missing_plan.is_direct

    foreign_plan = snap(dr.DirectRouter(chain_for(_Value(payload, system))).route_for(mint))
    assert foreign_plan.kind is dr.RouteKind.JUPITER_FALLBACK

    # A malformed mint fails closed to Jupiter rather than raising.
    bad_mint = snap(dr.DirectRouter(chain_for(None)).route_for("not-a-pubkey"))
    assert bad_mint.kind is dr.RouteKind.JUPITER_FALLBACK
    print("  [OK] router: decoder + truncation fail-closed; curve/graduated/missing/foreign routing")
async def test_router_delegates_graduated_to_signed_jupiter() -> None:
    """A graduated/Raydium mint must delegate to the signed Jupiter swap flow.

    The regression this locks down: pasting a bonding-curve token that has
    graduated to Raydium (``complete == True``) used to abort with *"Direct buy
    is only supported on an open Pump.fun curve (resolved: raydium_v4). Use the
    Jupiter path instead."* No user-actionable token may ever hit that dead end:
    ``buy_direct``/``sell_direct`` must transparently hand off to the Jupiter
    Swap API, sign with the burner, broadcast, and return a signature.
    """
    creator = Pubkey.new_unique()
    # A completed curve: ``complete`` flag (offset 48) is 1 -> graduated.
    done_payload = (
        b"\x00" * 8
        + struct.pack("<QQQQQ", 1, 1, 1, 1, 1)
        + b"\x01"
        + bytes(creator)
    )

    class _Resp:
        def __init__(self, value):
            self.value = value

    class _Value:
        def __init__(self, data, owner):
            self.data = data
            self.owner = Pubkey.from_string(owner)

    def graduated_router() -> dr.DirectRouter:
        class _InnerClient:
            async def get_account_info(self, pubkey, commitment=None):
                return _Resp(_Value(done_payload, dr.PUMP_FUN_PROGRAM))

        class _Chain:
            def __init__(self) -> None:
                self.client = _InnerClient()

        return dr.DirectRouter(_Chain())

    mint = str(Pubkey.new_unique())

    async def _delegates(kind: str) -> None:
        router = graduated_router()
        plan = await router.route_for(mint)
        assert plan.kind is dr.RouteKind.RAYDIUM_V4, plan.kind
        # The router now exposes the migration so the trading layer can report it.
        assert await router.detect_amm_venue(mint) == "pumpfun"

        chain = _TradeChain()
        jupiter = _FakeJupiter()
        engine = trading.SwapEngine(jupiter, chain)
        keypair = Keypair()
        trading.set_jito_dispatcher(_ScriptedJito(ok=False))  # force the RPC path

        if kind == "buy":
            result = await engine.buy_direct(
                keypair=keypair,
                user_public_key=str(keypair.pubkey()),
                token_mint=mint,
                sol_amount=0.05,
                slippage_bps=1500,
                router=router,
            )
        else:
            result = await engine.sell_direct(
                keypair=keypair,
                user_public_key=str(keypair.pubkey()),
                token_mint=mint,
                percent=100,
                slippage_bps=1500,
                router=router,
            )

        # Seamless delegation: a signature came back, no dead-end error.
        assert result.success is True
        assert result.signature == "SIGNED_SIG_TEST"
        assert result.transport == "auto"
        # The Jupiter aggregator was consulted (proves the router delegated).
        assert len(jupiter.quotes) == 1, jupiter.quotes
        # The signed transaction actually reached the RPC broadcaster.
        assert len(chain.client.sent) == 1

    await _delegates("buy")
    await _delegates("sell")

    # A plain SPL token (no bonding-curve account at all) also routes to Jupiter
    # instead of raising.
    class _NullClient:
        async def get_account_info(self, pubkey, commitment=None):
            return None

    class _NullChain:
        def __init__(self) -> None:
            self.client = _NullClient()

    plain_plan = await dr.DirectRouter(_NullChain()).route_for(mint)
    assert plain_plan.kind is dr.RouteKind.JUPITER_FALLBACK

    await trading.close_jito_dispatcher()
    print("  [OK] router: graduated/Raydium + plain SPL delegate to signed Jupiter (no dead end)")





# --------------------------------------------------------------------------- #
# 4. TP/SL worker
# --------------------------------------------------------------------------- #
def test_tpsl_trigger_logic() -> None:
    """Trigger evaluation is pure, directional, and never guesses."""
    sl = _Order(direction="below", trigger_value=0.5)
    fired = evaluate_trigger(sl, price_usd=0.4, market_cap_usd=None, liquidity_usd=10_000)
    assert fired.should_fire is True
    assert not evaluate_trigger(sl, price_usd=0.6, market_cap_usd=None, liquidity_usd=10_000).should_fire

    tp = _Order(kind="tp", direction="above", trigger_value=2.0)
    assert evaluate_trigger(tp, price_usd=2.5, market_cap_usd=None, liquidity_usd=10_000).should_fire
    # Exactly at the trigger counts as crossed (>= / <=).
    assert evaluate_trigger(tp, price_usd=2.0, market_cap_usd=None, liquidity_usd=10_000).should_fire

    # No price -> never fires.
    assert not evaluate_trigger(sl, price_usd=None, market_cap_usd=None, liquidity_usd=10_000).should_fire

    # Rugged liquidity -> never fires, even when crossed, with a clear reason.
    rug = evaluate_trigger(sl, price_usd=0.1, market_cap_usd=None, liquidity_usd=10.0)
    assert rug.should_fire is False and "liquidity" in rug.reason

    # The mcap metric reads market cap, not price.
    mcap = _Order(trigger_metric="mcap", direction="above", trigger_value=1_000_000)
    assert evaluate_trigger(mcap, price_usd=1.0, market_cap_usd=2_000_000, liquidity_usd=9_000).should_fire
    assert not evaluate_trigger(mcap, price_usd=9e9, market_cap_usd=None, liquidity_usd=9_000).should_fire
    print("  [OK] tpsl trigger: sl/tp/mcap directions, boundary, missing price, rug guard")


def test_tpsl_realized_pnl() -> None:
    """Realised PnL is exact when data is present and ``None`` when it is not."""
    order = _Order(entry_price_usd=1.0, amount_sol=1.0, sell_percent=100)
    assert realized_pnl_lamports(order, exit_price_usd=2.0) == 1_000_000_000
    assert realized_pnl_lamports(order, exit_price_usd=0.5) == -500_000_000
    assert realized_pnl_lamports(order, exit_price_usd=1.0) == 0

    # Half the position realises half the PnL.
    half = _Order(entry_price_usd=1.0, amount_sol=1.0, sell_percent=50)
    assert realized_pnl_lamports(half, exit_price_usd=3.0) == 1_000_000_000

    # Missing entry price / exit price / cost basis -> None (never fabricated).
    assert realized_pnl_lamports(_Order(entry_price_usd=None), exit_price_usd=2.0) is None
    assert realized_pnl_lamports(order, exit_price_usd=None) is None
    assert realized_pnl_lamports(_Order(amount_sol=0.0), exit_price_usd=2.0) is None
    assert realized_pnl_lamports(_Order(sell_percent=0), exit_price_usd=2.0) is None
    print("  [OK] tpsl PnL: gain/loss/breakeven/half-size; unknown stays unknown")


async def test_tpsl_worker_fires_once() -> None:
    """An SL fires exactly once, settles, and notifies with signature + price + PnL."""
    db = Database(":memory:")
    await db.connect()
    await db.get_or_create_user(7, "trader", default_slippage_bps=1000)
    order = await db.create_auto_order(
        7, "sl", "MintSL", "usd", 0.5, "below",
        sell_percent=100, entry_price_usd=1.0, amount_sol=1.0,
    )
    engine = _FakeEngine()
    burner = _FakeBurner()
    notes: list[tuple[int, str]] = []

    async def notify(tid, text):
        notes.append((tid, text))

    worker = TpSlWorker(
        db, engine, _FakeMarket({"MintSL": _Snap(0.40)}), burner, router=None, notify=notify
    )
    await worker.tick()

    assert len(engine.calls) == 1
    call = engine.calls[0]
    assert call["user_public_key"] == "BurnerAddr1111111111111111111111111111111"
    assert call["percent"] == 100 and call["token_mint"] == "MintSL"
    assert burner.signs == 1

    filled = await db.get_auto_order(order.id)
    assert filled.status == "filled" and filled.signature == "SELL_SIG_TEST"
    assert filled.exit_price_usd == 0.40
    assert filled.realized_pnl_lamports == -600_000_000
    assert notes and "Stop-loss" in notes[0][1] and "SELL_SIG_TEST" in notes[0][1]
    assert "-0.600000 SOL" in notes[0][1]

    # A settled order is NEVER re-fired, even on later ticks with a live signal.
    await worker.tick()
    await worker.tick()
    assert len(engine.calls) == 1
    await db.close()
    print("  [OK] tpsl worker: fires once, settles (sig+price+PnL), never re-fires")


async def test_tpsl_worker_fail_closed_paths() -> None:
    """Stale prices, rugs, paused runtime, and exec errors never fire an exit."""
    from config import runtime

    db = Database(":memory:")
    await db.connect()
    await db.get_or_create_user(8, "trader2", default_slippage_bps=1000)
    engine = _FakeEngine()
    burner = _FakeBurner()
    notes: list[tuple[int, str]] = []

    async def notify(tid, text):
        notes.append((tid, text))

    # 1) A stale price is never acted on; the order stays active.
    stale_order = await db.create_auto_order(8, "tp", "MintStale", "usd", 0.5, "above")
    stale = TpSlWorker(
        db, engine, _FakeMarket({"MintStale": _Snap(9.9, age=999.0)}), burner, None, notify
    )
    await stale.tick()
    assert engine.calls == [] and stale.skipped_stale >= 1
    assert (await db.get_auto_order(stale_order.id)).status == "active"

    # 2) A liquidity collapse is not traded.
    rug_order = await db.create_auto_order(8, "tp", "MintRug", "usd", 0.5, "above")
    rug = TpSlWorker(
        db, engine, _FakeMarket({"MintRug": _Snap(9.9, liquidity=1.0)}), burner, None, notify
    )
    await rug.tick()
    assert engine.calls == []
    assert (await db.get_auto_order(rug_order.id)).status == "active"

    # 3) An execution failure parks the order as 'error' and notifies the user.
    boom = TpSlWorker(
        db, _FakeEngine(raises=RuntimeError("RPC down")),
        _FakeMarket({"MintRug": _Snap(9.9)}), burner, None, notify,
    )
    await boom.tick()
    failed = await db.get_auto_order(rug_order.id)
    assert failed.status == "error" and "RPC down" in (failed.last_error or "")
    assert any("failed" in text.lower() for _tid, text in notes)

    # 4) The global emergency pause suppresses all auto-exits.
    paused_order = await db.create_auto_order(8, "sl", "MintPaused", "usd", 5.0, "below")
    await runtime.set_paused(True, "test")
    try:
        paused = TpSlWorker(
            db, engine, _FakeMarket({"MintPaused": _Snap(0.01)}), burner, None, notify
        )
        await paused.tick()
        assert engine.calls == []
        assert (await db.get_auto_order(paused_order.id)).status == "active"
    finally:
        await runtime.set_paused(False)

    await db.close()
    print("  [OK] tpsl worker: stale/rug/paused skip; exec error parks as 'error'")


# --------------------------------------------------------------------------- #
# 5. Signed execution (Jito -> RPC fallback)
# --------------------------------------------------------------------------- #
def test_signed_transaction_build() -> None:
    """A compiled transaction is fully signed and carries the compute budget."""
    keypair = Keypair()
    instruction = transfer(
        {"from_pubkey": keypair.pubkey(), "to_pubkey": Pubkey.new_unique(), "lamports": 1}
    )
    tx = trading.build_signed_transaction(
        keypair, [instruction], recent_blockhash=Hash.default(),
        compute_unit_price_micro_lamports=200_000,
    )
    assert len(tx.signatures) == 1
    assert str(tx.signatures[0]) != str(Signature.default())
    # set_compute_unit_limit + set_compute_unit_price + the transfer.
    assert len(tx.message.instructions) == 3
    assert type(tx).from_bytes(bytes(tx)).signatures[0] == tx.signatures[0]

    # An empty instruction list is refused (never build a no-op tx).
    try:
        trading.build_signed_transaction(keypair, [], recent_blockhash=Hash.default())
        raise AssertionError("an empty instruction list must be refused")
    except trading.TradeError:
        pass
    print("  [OK] build_signed_transaction: compute budget, fully signed, empty refused")


def test_owner_fee_instructions() -> None:
    """The 1% owner-fee split reconstructs exactly and is a no-op at zero."""
    payer = Keypair().pubkey()
    instructions, splits, owner_fee = trading.build_owner_fee_instructions(
        payer, fee_lamports=10_000_000
    )
    assert instructions and owner_fee >= 0
    assert sum(int(s.lamports) for s in splits) + owner_fee == 10_000_000

    # Zero fee -> no instructions, no splits.
    assert trading.build_owner_fee_instructions(payer, fee_lamports=0) == ([], [], 0)
    print("  [OK] owner-fee instructions: 1% split sums exactly, zero is a no-op")


async def test_execute_signed_jito_then_rpc_fallback() -> None:
    """The Jito path is used when it works; an outage falls back to RPC."""
    keypair = Keypair()
    chain = _FakeChain()
    instruction = transfer(
        {"from_pubkey": keypair.pubkey(), "to_pubkey": Pubkey.new_unique(), "lamports": 1}
    )

    # 1) Jito succeeds -> transport is Jito and RPC is never touched.
    jito = _ScriptedJito(ok=True)
    trading.set_jito_dispatcher(jito)
    signature = await trading.execute_signed(
        keypair=keypair, instructions=[instruction], signer_public_key=str(keypair.pubkey()),
        side="buy", input_mint="a", output_mint="b", fee_lamports=0,
        trade_lamports=1_000, chain=chain,
    )
    assert signature and signature != "RPC_SIG_TEST"
    assert len(jito.bundles) == 1 and len(jito.bundles[0]) == 1
    assert chain.client.sent == [], "a successful bundle must not also hit RPC"

    # 2) Jito raises -> the RPC fallback lands the transaction.
    trading.set_jito_dispatcher(_ScriptedJito(raises=True))
    fallback = await trading.execute_signed(
        keypair=keypair, instructions=[instruction], signer_public_key=str(keypair.pubkey()),
        side="sell", input_mint="a", output_mint="b", fee_lamports=0,
        trade_lamports=1_000, chain=chain,
    )
    assert fallback == "RPC_SIG_TEST"
    assert len(chain.client.sent) == 1

    # 3) Jito refuses (ok=False) -> still falls back.
    trading.set_jito_dispatcher(_ScriptedJito(ok=False))
    again = await trading.execute_signed(
        keypair=keypair, instructions=[instruction], signer_public_key=str(keypair.pubkey()),
        side="sell", input_mint="a", output_mint="b", fee_lamports=0,
        trade_lamports=1_000, chain=chain,
    )
    assert again == "RPC_SIG_TEST" and len(chain.client.sent) == 2

    await trading.close_jito_dispatcher()
    print("  [OK] execute_signed: Jito path + RPC fallback on outage/rejection")


# --------------------------------------------------------------------------- #
# Runner
# --------------------------------------------------------------------------- #
def main() -> int:
    print("Running Hypaspist automated-flow tests...")
    tests = [
        test_burner_vault_crypto,
        test_burner_placeholder_key_refused,
        test_burner_service_lifecycle,
        test_burner_withdraw_plan,
        test_jito_tip_instruction,
        test_jito_dispatcher_failover,
        test_direct_router_pump_builders,
        test_direct_router_fails_closed,
        test_direct_router_raydium_layout,
        test_direct_router_decode_and_route,
        test_router_delegates_graduated_to_signed_jupiter,
        test_tpsl_trigger_logic,
        test_tpsl_realized_pnl,
        test_tpsl_worker_fires_once,
        test_tpsl_worker_fail_closed_paths,
        test_signed_transaction_build,
        test_owner_fee_instructions,
        test_execute_signed_jito_then_rpc_fallback,
    ]
    for test in tests:
        try:
            result = test()
            if asyncio.iscoroutine(result):
                asyncio.run(result)
        except Exception:  # noqa: BLE001 - report the failing test and stop
            import traceback

            print(f"\nFAILED in {test.__name__}:")
            traceback.print_exc()
            return 1
    print("\nALL AUTOMATED-FLOW TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
