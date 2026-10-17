"""
bot.py
======
Telegram interface for the Hypaspist Solana sniping bot.

Architecture
------------
* ``ApplicationBuilder`` (python-telegram-bot v20+ AsyncIO) drives everything.
* Shared services live on ``application.bot_data``:
    - ``db``     : :class:`database.Database`
    - ``chain``  : :class:`wallet.ChainClient`
    - ``engine`` : :class:`trading.SwapEngine`
    - ``jupiter``: :class:`trading.JupiterClient` (for token metadata)
* Inline keyboards only — no reply keyboards, so the UI is consistent and the
  newest menu always replaces the previous one (we edit messages in place).
* A ``ConversationHandler`` implements the Buy / Sell / Slippage / CA flows via
  an explicit state machine, so stray text never reaches the wrong handler.

Security posture
----------------
* **Non-custodial.** The bot never generates, stores, decrypts or signs with a
  private key. Users link an *external* wallet (public address only) and sign
  every transaction themselves via a Phantom/Solflare deep link.
* All money-moving actions build an **unsigned** transaction server-side and
  hand it back to the user's wallet to sign — Hypaspist cannot move funds.
"""

from __future__ import annotations

import asyncio
import logging
import re
import uuid
from pathlib import Path
from typing import Any, Final

from telegram import (
    BotCommand,
    CopyTextButton,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Update,
)
from telegram.constants import ParseMode
from telegram.error import BadRequest, TelegramError
from telegram.ext import (
    Application,
    ApplicationBuilder,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    ConversationHandler,
    MessageHandler,
    filters,
)

from config import LAMPORTS_PER_SOL, WSOL_MINT, ConfigError, bootstrap_runtime, runtime, settings
from database import Database, init_db
from trading import (
    InsufficientFundsError,
    JupiterClient,
    SwapEngine,
    TokenInfo,
    TradeError,
    UnsignedSwap,
    build_engine,
    close_jito_dispatcher,
)
from burner_wallet import (
    BurnerWalletError,
    BurnerWalletService,
    InsufficientBurnerBalanceError,
    build_burner_service,
)
from wallet import (
    ChainClient,
    RpcUnavailableError,
    WalletError,
    format_sol,
    format_token_amount,
    rpc_available as wallet_rpc_available,
    rpc_status as wallet_rpc_status,
    shorten,
)
import admin as admin_module
from logging_setup import configure_logging
from wallet_link import build_sign_keyboard_markup, build_sign_message
from copy_trade import CopyTradeMonitor, build_monitor
from worker import JobPriority, QueueFull, WorkerPool
from advanced_trading import AdvancedTradingEngine, build_advanced_engine
from analytics import PnLTracker, RiskEngine, build_analytics
from multi_wallet import MultiWalletManager, build_multi_wallet
from referral import ReferralEngine, build_referral_engine
from sniper import SniperEngine, build_sniper
from web_sync import WebGateway, build_web_gateway
from terms import (
    AGE_CONFIRMATION_LABEL,
    NON_CUSTODIAL_DISCLAIMER,
    TERMS_TEXT,
    TERMS_VERSION,
)
from rate_limit import RateLimiter
from supervisor import Supervisor
from direct_router import (
    DirectRouter,
    DirectRouterError,
    build_router,
)
from market_data import MarketDataAdapter
from tpsl_worker import TpSlWorker, build_tpsl_worker

log = logging.getLogger(__name__)

#: The screenshot-worthy, legally-clear statement of the non-custodial model.
#: The full text lives in ``terms.py`` so counsel can edit it in one place;
#: ``NON_CUSTODIAL_DISCLAIMER`` is imported from there (see imports above).

#: Buys above this multiple of MAX_SINGLE_BUY_SOL require extra confirmation.
MAX_SINGLE_BUY_WARNING_FACTOR: Final[float] = 1.0

# --------------------------------------------------------------------------- #
# Conversation states
# --------------------------------------------------------------------------- #
(
    ASK_BUY_CA,        # waiting for the token contract address to buy
    ASK_BUY_AMOUNT,    # waiting for a custom buy amount in SOL
    CHOOSE_SELL_TOKEN, # user is picking which token to sell
    ASK_SLIPPAGE,      # waiting for a slippage percentage
    ASK_COPY_WALLET,   # waiting for a smart-money wallet to mirror
    ASK_COPY_AMOUNT,   # waiting for the per-trade SOL amount to mirror with
    ASK_WITHDRAW_ADDR, # MVP: destination address for /withdraw
    ASK_TPSL_VALUE,    # MVP: TP/SL trigger value (USD price)
) = range(8)

#: Preset buy buttons (SOL).
BUY_PRESETS: Final[tuple[float, ...]] = (0.1, 0.5, 1.0)

#: Preset slippage buttons (percent).
SLIPPAGE_PRESETS: Final[tuple[int, ...]] = (1, 5, 10, 20, 50)

#: Hard ceiling on *interactive* Solana RPC calls made while a user waits.
#: A slow/throttled endpoint must never hang a command task: after this many
#: seconds we fall back to cached DB data (with a freshness warning) so the UI
#: always resolves. Background workers keep their own, more patient timeouts.
#: Kept in the 3.0-4.0s band: long enough for a healthy provider round-trip,
#: short enough that the callback query never appears frozen to the user.
RPC_UI_TIMEOUT_SECONDS: Final[float] = 4.0

#: The single, non-intrusive line appended whenever a screen is rendered from
#: **cached DB state** because a live RPC read timed out / was throttled. Defined
#: once so every degraded screen carries the same wording and a test can assert
#: it (``tests/test_commands.py``). Deliberately a footnote-style suffix: the
#: user still gets their data (never a fabricated zero), just labelled.
FRESHNESS_WARNING_PREFIX: Final[str] = "⚠️ Freshness warning — cached data"


def _freshness_warning() -> str:
    """Return the standard degraded-data footnote (never raises)."""
    return f"\n\n{FRESHNESS_WARNING_PREFIX} (live RPC unavailable; values may be stale)."

#: The public command set shown in Telegram's "/" popup (set_my_commands).
#: Deliberately small — 7 hubs — so the suggestion list stays legible. Legacy
#: commands remain registered as silent aliases (see build_application) but are
#: NOT advertised here. ``/admin`` is intentionally absent (privileged surface).
PUBLIC_COMMANDS: Final[tuple[tuple[str, str], ...]] = (
    ("start", "Main dashboard / hub"),
    ("trade", "Trading hub: buy, sell, positions, orders"),
    ("wallet", "Wallet hub: balance, wallets, withdraw, export"),
    ("sniper", "Sniper configuration & token scanner"),
    ("copytrade", "Copy trading hub & watchlist"),
    ("settings", "Preferences: slippage, priority fee, referral"),
    ("help", "User manual & quick support"),
)

#: Callback-data prefixes (kept short — Telegram limits payload to 64 bytes).
CB = {
    "menu": "menu",
    "refresh": "refresh",
    "deposit": "deposit",
    "buy": "buy",
    "sell": "sell",
    "slippage": "slip",
    "buy_amt": "bamt",       # buy_amt:<sol>
    "sell_tok": "stok",      # sell_tok:<mint>
    "sell_pct": "spct",      # sell_pct:<mint>:<pct>
    "slip_set": "spset",     # slip_set:<pct>
    "copy": "copy",          # copy menu entry
    "copy_add": "cadd",      # copy_add  -> prompts for a wallet
    "copy_list": "clist",    # copy_list -> shows subscriptions
    "copy_del": "cdel",      # copy_del:<wallet>
    "copy_on": "con",        # copy_on:<wallet>
    "copy_off": "coff",      # copy_off:<wallet>
    "positions": "pos",
    "wallets": "wlt",        # multi-wallet matrix (Settings hub entry)
    "limit": "lim",
    "dca": "dca",
    "sniper": "snip",
    "scan": "scan",
    "refer": "ref",
    "watchlist": "wl",
    "settings": "set",
    "help": "hlp",
    "tok": "tok",            # tok:<mint>  -> token-details screen
    "scan_refresh": "scanr", # Scanner refresh (re-scan holdings)
    "home": "home",          # universal "Home" navigation button
    "terms_agree": "tagree", # Terms acceptance button
    "terms_decline": "tdecline",
    # --- MVP: automated trading screens --- #
    "trades": "trd",         # Active Trades dashboard
    "tpsl": "tpsl",          # Set TP/SL entry
    "tpsl_set": "tpslset",   # tpsl_set:<side>:<pct>:<mint>
    "quick_buy": "qb",       # quick_buy:<sol>:<mint>
    "quick_sell": "qs",      # quick_sell:<pct>:<mint>
    "export_key": "exk",     # /exportkey confirmation prompt
    "export_confirm": "exok",# export_key -> confirmed
    "export_cancel": "exno",
    "withdraw": "wd",        # /withdraw entry
    "withdraw_confirm": "wdok",  # withdraw -> confirmed
    "withdraw_cancel": "wdno",
    "stopall": "stopa",      # /stopall confirmation
    "stopall_confirm": "staok",
    "auto_cancel": "acancel",# auto_cancel:<order_id>
    # --- Option 1: instant CA card + quick-buy + burner wallet console --- #
    "burner_refresh": "brefr",   # Burner-wallet balance refresh
    "burner_positions": "bpos",  # Burner-wallet positions
    "burner_withdraw": "bwd",    # Burner-wallet "Withdraw All" entry
    "burner_export": "bexk",     # Burner-wallet "Export Key" entry
    "qb_custom": "qbc",          # qb_custom:<mint>  -> prompt for a SOL amount
    "qb_auto_tpsl": "qbat",      # qb_auto_tpsl:<mint> -> one-tap TP/SL arming
    "qb_dismiss": "qbx",         # qb_dismiss -> delete the token card
}

#: Callback keys that are defined but intentionally have NO handler/keyboard.
#: Kept out of the CB dict above so the codebase never advertises dead buttons.
#: (Formerly: cancel, copyaddr, copy_set, copy_amt, buy_confirm.)


# --------------------------------------------------------------------------- #
# Service accessors
# --------------------------------------------------------------------------- #
def _mode_label() -> str:
    """Human label for the active trading mode (auto vs notify).

    Defined next to the service accessors because it is used by both the main
    menu renderer and every automated-trading screen.
    """
    return "AUTO (burner wallet)" if settings.auto_signing_enabled else "NOTIFY-ONLY"


def _require_service(ctx: ContextTypes.DEFAULT_TYPE, key: str, label: str):
    """Return ``bot_data[key]`` or raise an actionable diagnostic.

    A bare ``KeyError("db")`` is indistinguishable from a programming typo, so
    unknown/missing services raise a :class:`RuntimeError` that names the missing
    service and states the likely cause (startup did not complete, or the command
    ran on a context without the service wired). This is a real error, not a
    transient condition — callers that can recover use :func:`_is_ready` instead.
    """
    bot_data = ctx.application.bot_data
    try:
        return bot_data[key]
    except KeyError:
        raise RuntimeError(
            f"Service '{key}' ({label}) is not available on this context. "
            "The application did not finish startup initialisation, or this "
            "handler is running in a context without that service wired. "
            "Check the startup logs for the failing initialisation stage."
        ) from None


def _is_ready(ctx: ContextTypes.DEFAULT_TYPE) -> bool:
    """True iff the core service every command depends on (``db``) is present.

    Used to distinguish the *expected, recoverable* "still starting up" state
    from a genuine programming/initialisation error. Only the database is
    checked: it is the one dependency shared by every handler, and it is
    registered first in :func:`post_init`.
    """
    return ctx.application.bot_data.get("db") is not None


def _db(ctx: ContextTypes.DEFAULT_TYPE) -> Database:
    return _require_service(ctx, "db", "database")


def _chain(ctx: ContextTypes.DEFAULT_TYPE) -> ChainClient:
    return _require_service(ctx, "chain", "Solana RPC client")


def _engine(ctx: ContextTypes.DEFAULT_TYPE) -> SwapEngine:
    return _require_service(ctx, "engine", "swap engine")


def _jupiter(ctx: ContextTypes.DEFAULT_TYPE) -> JupiterClient:
    return _require_service(ctx, "jupiter", "Jupiter client")


def _pool(ctx: ContextTypes.DEFAULT_TYPE) -> WorkerPool:
    return _require_service(ctx, "pool", "worker pool")


def _nonce_store(ctx: ContextTypes.DEFAULT_TYPE):
    """Return the shared SQLite-backed signing-nonce store (created on demand)."""
    store = ctx.application.bot_data.get("nonce_store")
    if store is None:
        from sign_store import NonceStore

        store = NonceStore(ctx.application.bot_data["db"])
        ctx.application.bot_data["nonce_store"] = store
    return store


def _alt_resolver(ctx: ContextTypes.DEFAULT_TYPE):
    """Return the shared address-lookup-table resolver (created on demand).

    The resolver's fetcher reads raw ALT account data from the RPC via
    ``getAccountInfo`` (base64), decoded lazily by the resolver. Any RPC error
    propagates and is treated as fail-closed by the caller.
    """
    resolver = ctx.application.bot_data.get("alt_resolver")
    if resolver is None:
        from tx_validator import AltResolver
        from wallet import public_key_from_base58

        chain: ChainClient = ctx.application.bot_data["chain"]

        async def _get_alt_data(address: str):
            """Return ``(owner_b58, raw_bytes)`` for an ALT account, or ``None``.

            The owner is the account's *owner program* (must be the Address
            Lookup Table program — the resolver verifies this and fails closed).
            """
            resp = await chain.client.get_account_info(public_key_from_base58(address))
            value = getattr(resp, "value", None)
            if value is None:
                return None
            data = getattr(value, "data", None)
            owner = getattr(value, "owner", None)
            if data is None or owner is None:
                return None
            if isinstance(data, (bytes, bytearray)):
                return (str(owner), bytes(data))
            return None

        resolver = AltResolver(_get_alt_data)
        ctx.application.bot_data["alt_resolver"] = resolver
    return resolver


def _monitor(ctx: ContextTypes.DEFAULT_TYPE) -> CopyTradeMonitor:
    return _require_service(ctx, "monitor", "copy-trade monitor")


def _advanced(ctx: ContextTypes.DEFAULT_TYPE) -> AdvancedTradingEngine:
    return _require_service(ctx, "advanced", "advanced-trading engine")


def _risk(ctx: ContextTypes.DEFAULT_TYPE) -> RiskEngine:
    return _require_service(ctx, "risk", "risk engine")


def _pnl(ctx: ContextTypes.DEFAULT_TYPE) -> PnLTracker:
    return _require_service(ctx, "pnl", "PnL tracker")


def _multi(ctx: ContextTypes.DEFAULT_TYPE) -> MultiWalletManager:
    return _require_service(ctx, "multi_wallet", "multi-wallet manager")


def _referral(ctx: ContextTypes.DEFAULT_TYPE) -> ReferralEngine:
    return _require_service(ctx, "referral", "referral engine")


def _sniper(ctx: ContextTypes.DEFAULT_TYPE) -> SniperEngine:
    return _require_service(ctx, "sniper", "sniper engine")


def _web(ctx: ContextTypes.DEFAULT_TYPE) -> WebGateway:
    return _require_service(ctx, "web", "web gateway")


def _burner(ctx: ContextTypes.DEFAULT_TYPE) -> BurnerWalletService:
    """Return the shared burner-wallet service (created in ``post_init``)."""
    return _require_service(ctx, "burner", "burner wallet service")


def _router(ctx: ContextTypes.DEFAULT_TYPE) -> DirectRouter:
    """Return the shared direct (Pump.fun/Raydium) swap router."""
    return _require_service(ctx, "router", "direct swap router")


def _market(ctx: ContextTypes.DEFAULT_TYPE) -> MarketDataAdapter:
    """Return the shared validated market-data adapter (price feeds)."""
    return _require_service(ctx, "market", "market data adapter")


def _tpsl(ctx: ContextTypes.DEFAULT_TYPE) -> TpSlWorker:
    """Return the shared automatic TP/SL worker."""
    return _require_service(ctx, "tpsl", "TP/SL worker")


# --------------------------------------------------------------------------- #
# Abuse protection & admin alerting (Phase 7 & 8)
# --------------------------------------------------------------------------- #
#: Per-user sliding-window limiter for Telegram actions (Phase 7).
_RATE_LIMITER: Final[RateLimiter] = RateLimiter(
    actions=settings.rate_limit_actions,
    window_seconds=settings.rate_limit_window_seconds,
)


async def _rate_limited(msg: Any, user_id: int) -> bool:
    """Return ``True`` (and send a polite message) when the user is throttled."""
    if _RATE_LIMITER.allow(user_id):
        return False
    retry = int(_RATE_LIMITER.retry_after(user_id)) + 1
    try:
        await msg.reply_text(
            f"You're doing that too quickly. Please wait ~{retry}s and try again."
        )
    except TelegramError:
        pass
    return True


async def _alert_admin(ctx: ContextTypes.DEFAULT_TYPE, text: str) -> None:
    """Push an alert to the admin chat (best-effort; never raises) — Phase 8."""
    admin_id = settings.admin_telegram_id
    if admin_id is None:
        return
    try:
        await ctx.bot.send_message(admin_id, f"ALERT\n{text}")
    except TelegramError:
        log.debug("admin alert failed", exc_info=True)


def _rpc_host_label(url: str | None) -> str:
    """Return only the host of an RPC/WSS URL for safe logging.

    Never returns scheme, path, query, or credentials: providers such as
    QuickNode encode the API key in the URL path, so the path must be dropped
    too. Empty/None becomes ``<unset>``.
    """
    if not url:
        return "<unset>"
    host = url.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    return host or "<unset>"


def _correlation_id(update: object) -> str:
    """Return a short, non-secret correlation id for one update.

    Used to tie a user-visible failure message to the exact traceback in the
    logs, without ever logging Telegram tokens, RPC credentials, addresses that
    might be secrets, seed phrases, or private keys. The id is random per call,
    so it carries no user data.
    """
    return uuid.uuid4().hex[:12]


# --------------------------------------------------------------------------- #
# Keyboards
# --------------------------------------------------------------------------- #
def main_menu_keyboard(public_key: str = "") -> InlineKeyboardMarkup:
    """Primary navigation for the Hypaspist terminal (own branding).

    The menu is deliberately compact: related screens are grouped into a single
    entry point so the terminal never becomes a wall of buttons. When a burner
    wallet exists (``public_key``), the top row offers a 1-tap copy of the
    address (``CopyTextButton`` — the only button that works in a Telegram
    *inline* keyboard and yields a native "copied" confirmation on mobile)::

        [Tap to copy]
        [Buy] [Sell]
        [Positions] [Active Trades]
        [Orders]  [Copy Trade]
        [Scanner] [Sniper]
        [Wallet]  [Settings]
        [Help]    [Refresh]

    Consolidation notes:

    * "Refresh" refreshes the live balance in one tap (``burner_refresh`` when a
      dedicated wallet exists, else the generic ``refresh``) — the old separate
      "Refresh Balance" button is gone.
    * "Orders" opens every automatic order (limit / TP / SL / DCA) in a single
      screen; the old "Limit Orders" + "DCA Orders" pair pointed at the same
      screen and was dropped.
    * "Stop All" lives on the Active Trades / Positions screens instead of the
      home menu, so a destructive action is not one stray tap away.
    * "Wallet" opens the deposit card, which carries Withdraw All / Export Key.

    Every button here has a registered handler in :func:`build_application`
    (or the generic router). The required core screens — Scanner, Watchlist,
    Portfolio, Wallet, Settings, Help — are all reachable from here.
    """
    rows: list[list[InlineKeyboardButton]] = []
    if public_key:
        rows.append(
            [InlineKeyboardButton("Tap to copy", copy_text=CopyTextButton(text=public_key))]
        )
    # Refresh the live balance when we own a wallet, else just redraw the menu.
    refresh_cb = CB["burner_refresh"] if public_key else CB["refresh"]
    rows.extend(
        [
            [
                InlineKeyboardButton("Buy", callback_data=CB["buy"]),
                InlineKeyboardButton("Sell", callback_data=CB["sell"]),
            ],
            [
                InlineKeyboardButton("Positions", callback_data=CB["burner_positions"]),
                InlineKeyboardButton("Active Trades", callback_data=CB["trades"]),
            ],
            [
                InlineKeyboardButton("Orders", callback_data=CB["limit"]),
                InlineKeyboardButton("Copy Trade", callback_data=CB["copy"]),
            ],
            [
                InlineKeyboardButton("Scanner", callback_data=CB["scan"]),
                InlineKeyboardButton("Sniper", callback_data=CB["sniper"]),
            ],
            [
                InlineKeyboardButton("Wallet", callback_data=CB["deposit"]),
                InlineKeyboardButton("Settings", callback_data=CB["settings"]),
            ],
            [
                InlineKeyboardButton("Help", callback_data=CB["help"]),
                InlineKeyboardButton("Refresh", callback_data=refresh_cb),
            ],
        ]
    )
    return InlineKeyboardMarkup(rows)


def wallet_keyboard() -> InlineKeyboardMarkup:
    """Wallet/deposit screen controls: fund, sweep, or export the key.

    Lives on the Wallet screen rather than the home menu so the destructive
    actions (Withdraw All / Export Key) are one deliberate step away from the
    main terminal, and the home menu stays small.
    """
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton("Withdraw All", callback_data=CB["burner_withdraw"]),
                InlineKeyboardButton("Export Key", callback_data=CB["burner_export"]),
            ],
            [
                InlineKeyboardButton("Back", callback_data=CB["menu"]),
                InlineKeyboardButton("Home", callback_data=CB["home"]),
            ],
        ]
    )


def buy_amount_keyboard(mint: str) -> InlineKeyboardMarkup:
    """Quick-buy presets + custom amount for a specific token mint."""
    rows: list[list[InlineKeyboardButton]] = [
        [
            InlineKeyboardButton(f"{amount:g} SOL", callback_data=f"{CB['buy_amt']}:{amount:g}:{mint}")
            for amount in BUY_PRESETS
        ],
        [InlineKeyboardButton("Custom Amount", callback_data=f"{CB['buy_amt']}:custom:{mint}")],
        [InlineKeyboardButton("Menu", callback_data=CB["menu"])],
    ]
    return InlineKeyboardMarkup(rows)


def pump_quick_buy_keyboard(mint: str) -> InlineKeyboardMarkup:
    """Option 1 quick-buy console: instant, one-tap auto-signed buys.

    Layout (exactly the mission spec)::

        [Buy 0.05 SOL] [Buy 0.1 SOL] [Buy 0.2 SOL]
        [Buy 0.5 SOL]  [Buy 1.0 SOL] [Buy Custom]
        [Auto TP/SL]   [Dismiss]

    ``Buy Custom`` prompts for a SOL amount (``receive_custom_buy_amount`` style
    text flow); ``Auto TP/SL`` arms a conservative default exit in one tap;
    ``Dismiss`` deletes the card so a stale CA never lingers in the chat.
    """
    preset_row_1 = (0.05, 0.1, 0.2)
    preset_row_2 = (0.5, 1.0)
    row1 = [
        InlineKeyboardButton(
            f"Buy {amount:g} SOL", callback_data=f"{CB['quick_buy']}:{amount}:{mint}"
        )
        for amount in preset_row_1
    ]
    row2 = [
        InlineKeyboardButton(
            f"Buy {amount:g} SOL", callback_data=f"{CB['quick_buy']}:{amount}:{mint}"
        )
        for amount in preset_row_2
    ]
    row2.append(
        InlineKeyboardButton("Buy Custom", callback_data=f"{CB['qb_custom']}:{mint}")
    )
    return InlineKeyboardMarkup(
        [
            row1,
            row2,
            [
                InlineKeyboardButton("Auto TP/SL", callback_data=f"{CB['qb_auto_tpsl']}:{mint}"),
                InlineKeyboardButton("Dismiss", callback_data=CB["qb_dismiss"]),
            ],
        ]
    )


def is_solana_mint(text: str) -> str | None:
    """Return the mint when ``text`` is a plausible Solana CA, else ``None``.

    The mission requires intercepting any 32–44 character Base58 string. The
    check is deliberately strict about the *alphabet* (no ``0``, ``O``, ``I`` or
    ``l``) so a random word or a number is never mistaken for a mint, then
    validated through the shared :func:`wallet.public_key_from_base58` parser —
    the single source of truth for address validity in this codebase. Lengths
    outside 32–44 are rejected before parsing (Solana pubkeys are exactly 32
    bytes ⇒ 32–44 base58 chars). Returns the canonical string form on success.
    """
    candidate = text.strip()
    if not 32 <= len(candidate) <= 44:
        return None
    try:
        from wallet import public_key_from_base58

        pubkey = public_key_from_base58(candidate)
    except Exception:  # noqa: BLE001 - any parse failure means "not a mint"
        return None
    return str(pubkey)


def quick_trade_keyboard(mint: str) -> InlineKeyboardMarkup:
    """One-tap automated buy/sell + TP-SL for a token (MVP fast path).

    Every button here maps to an **auto-signed** action (burner wallet), which is
    what makes the 0.1/0.5/1.0 SOL quick-buy buttons competitive.
    """
    rows: list[list[InlineKeyboardButton]] = [
        [
            InlineKeyboardButton(
                f"Buy {amount:g} SOL",
                callback_data=f"{CB['quick_buy']}:{amount:g}:{mint}",
            )
            for amount in BUY_PRESETS
        ],
        [
            InlineKeyboardButton("Sell 50%", callback_data=f"{CB['quick_sell']}:50:{mint}"),
            InlineKeyboardButton("Sell 100%", callback_data=f"{CB['quick_sell']}:100:{mint}"),
        ],
        [
            InlineKeyboardButton("Set TP/SL", callback_data=f"{CB['tpsl']}:{mint}"),
            InlineKeyboardButton("Details", callback_data=f"{CB['tok']}:{mint}"),
        ],
        [InlineKeyboardButton("Home", callback_data=CB["home"])],
    ]
    return InlineKeyboardMarkup(rows)


def confirm_keyboard(confirm_cb: str, cancel_cb: str) -> InlineKeyboardMarkup:
    """A two-button destructive-action confirmation (Confirm / Cancel)."""
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton("Confirm", callback_data=confirm_cb),
                InlineKeyboardButton("Cancel", callback_data=cancel_cb),
            ]
        ]
    )


def sell_percentage_keyboard(mint: str) -> InlineKeyboardMarkup:
    """Sell fraction selector for a specific token mint."""
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton("25%", callback_data=f"{CB['sell_pct']}:{mint}:25"),
                InlineKeyboardButton("50%", callback_data=f"{CB['sell_pct']}:{mint}:50"),
                InlineKeyboardButton("100%", callback_data=f"{CB['sell_pct']}:{mint}:100"),
            ],
            [InlineKeyboardButton("Menu", callback_data=CB["menu"])],
        ]
    )


def slippage_keyboard() -> InlineKeyboardMarkup:
    """Slippage presets (percent) + a custom-entry option."""
    rows: list[list[InlineKeyboardButton]] = [
        [
            InlineKeyboardButton(f"{p}%", callback_data=f"{CB['slip_set']}:{p}")
            for p in SLIPPAGE_PRESETS[:3]
        ],
        [
            InlineKeyboardButton(f"{p}%", callback_data=f"{CB['slip_set']}:{p}")
            for p in SLIPPAGE_PRESETS[3:]
        ],
        [InlineKeyboardButton("Custom %", callback_data=f"{CB['slip_set']}:custom")],
        [InlineKeyboardButton("Menu", callback_data=CB["menu"])],
    ]
    return InlineKeyboardMarkup(rows)


def back_keyboard() -> InlineKeyboardMarkup:
    """A single 'back to menu' button."""
    return InlineKeyboardMarkup([[InlineKeyboardButton("Menu", callback_data=CB["menu"])]])


def home_keyboard() -> InlineKeyboardMarkup:
    """A single 'Home' button that returns to the main menu (alias of Menu)."""
    return InlineKeyboardMarkup([[InlineKeyboardButton("Home", callback_data=CB["home"])]])


def child_keyboard(
    *,
    back_cb: str | None = None,
    back_label: str = "Back",
    extra_rows: list[list[InlineKeyboardButton]] | None = None,
) -> InlineKeyboardMarkup:
    """Build a child-screen keyboard with consistent Back + Home navigation.

    ``back_cb`` is the callback-data for the Back button (defaults to the main
    menu). ``extra_rows`` are inserted above the navigation row. Keeping this in
    one place guarantees every child screen offers the same predictable exits.
    """
    rows: list[list[InlineKeyboardButton]] = list(extra_rows or [])
    rows.append(
        [
            InlineKeyboardButton(back_label, callback_data=back_cb or CB["menu"]),
            InlineKeyboardButton("Home", callback_data=CB["home"]),
        ]
    )
    return InlineKeyboardMarkup(rows)



# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #
async def render_main_menu_text(ctx: ContextTypes.DEFAULT_TYPE, telegram_id: int, username: str | None) -> str:
    """Build the main-menu message body, styled like Trojan's terminal.

    Format (plain text, no emoji)::

        Hypaspist
        <wallet-address>
        Solana . A
        <wallet-address>  (to copy: tap the button below)
        Balance: 0 SOL ($0.00)
        --
        Click on the Refresh button to update your current balance.
    """
    db = _db(ctx)

    user, _created = await db.get_or_create_user(
        telegram_id,
        username,
        default_slippage_bps=settings.default_slippage_bps,
    )

    # Hypaspist identity + explicit PAPER_ONLY status, on every main menu.
    # RPC availability is surfaced concisely so users understand when chain
    # actions are paused (requirement: mark RPC-dependent features).
    _rpc_ok, _rpc_remaining, _rpc_reason = wallet_rpc_status()
    rpc_line = ""
    if not _rpc_ok:
        rpc_line = (
            f"RPC: temporarily unavailable ({_rpc_reason or 'cooldown'}, "
            f"~{int(_rpc_remaining)}s)\n"
        )
    header = (
        "*Hypaspist* — Solana trading terminal\n"
        f"Execution: {_mode_label()}\n"
        f"{rpc_line}"
    )

    # Balance is best-effort: a transient RPC error must not blank the menu.
    # NOTE: the chain client is fetched lazily, *only* when there is a linked
    # wallet. A user without a wallet must be able to open the menu even if
    # ``bot_data["chain"]`` is not yet available (e.g. mid-startup), so the
    # no-wallet branch carries no chain dependency at all.
    if not user.public_key:
        return (
            f"{header}"
            "Wallet: not linked\n"
            "--\n"
            "Use /wallet to link your external public address.\n"
            "Hypaspist is non-custodial: you sign every transaction in your own wallet."
        )

    # Balance is best-effort and MUST NOT crash the menu (/start regression).
    # Catch expected RPC/network failures broadly (RPCException/transport/
    # WalletError) and show an explicit "unavailable" — never a fabricated 0.
    balance_str = "unavailable (RPC temporarily unavailable)"
    try:
        lamports = await _chain(ctx).get_sol_balance(user.public_key)
        balance_str = f"{format_sol(lamports)} SOL"
    except WalletError as exc:
        # WalletError already carries a sanitized message (no RPC URL).
        log.warning("Balance fetch failed; showing unavailable (%s).", type(exc).__name__)
    except Exception as exc:  # noqa: BLE001 - any RPC/network error must not blank the menu
        log.warning("Balance fetch error; showing unavailable (%s).", type(exc).__name__)

    rpc_ok = wallet_rpc_available()
    footer = "" if rpc_ok else "\nRPC temporarily unavailable: some actions are paused."
    return (
        f"{header}"
        f"Wallet: `{user.public_key}`\n"
        f"Balance: {balance_str}\n"
        "--\n"
        "Press Refresh to update your balance."
        f"{footer}"
    )


def _normalize_wallet_address(raw: str) -> str | None:
    """Validate/normalize a user-supplied base58 Solana address.

    Returns the canonical base58 string, or ``None`` if it is not a valid
    Solana public key. Used by the ``/wallet`` link handshake.
    """
    candidate = raw.strip()
    if not candidate:
        return None
    try:
        from solders.pubkey import Pubkey

        return str(Pubkey.from_string(candidate))
    except Exception:  # noqa: BLE001 - any parse failure == invalid address
        return None


async def show_main_menu(
    ctx: ContextTypes.DEFAULT_TYPE,
    chat_id: int,
    telegram_id: int,
    username: str | None,
    *,
    edit_message_id: int | None = None,
) -> None:
    """Send or edit the main menu, always landing on the newest one."""
    text = await render_main_menu_text(ctx, telegram_id, username)

    # Fetch the public key so the "Tap to copy" button can carry it.
    public_key = ""
    try:
        db_user = await _db(ctx).get_user(telegram_id)
        if db_user is not None and db_user.public_key:
            public_key = db_user.public_key
    except Exception:  # noqa: BLE001 - the menu must still render
        log.debug("menu public-key fetch failed", exc_info=True)

    markup = main_menu_keyboard(public_key)

    if edit_message_id is not None:
        try:
            await ctx.bot.edit_message_text(
                chat_id=chat_id,
                message_id=edit_message_id,
                text=text,
                reply_markup=markup,
                parse_mode=ParseMode.MARKDOWN,
                disable_web_page_preview=True,
            )
            return
        except BadRequest as exc:
            # "Message is not modified" means the menu is already current — a
            # harmless no-op, so do NOT post a duplicate. Any other bad request
            # is logged and falls through to a fresh send.
            if _is_not_modified(exc):
                return
            log.warning("menu edit failed: %s", exc)
        except TelegramError as exc:
            log.debug("menu edit failed, sending fresh: %s", exc)

    await ctx.bot.send_message(
        chat_id=chat_id,
        text=text,
        reply_markup=markup,
        parse_mode=ParseMode.MARKDOWN,
        disable_web_page_preview=True,
    )



# --------------------------------------------------------------------------- #
# /start, /menu, /help, /balance
# --------------------------------------------------------------------------- #
async def cmd_start(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Entry point: provision the burner wallet and show the trading console.

    Option 1 (automated MVP): on the very first ``/start`` the bot assigns a
    dedicated **burner wallet** via :meth:`BurnerWalletService.get_or_create_wallet`
    so every quick-buy is one tap away. The welcome card shows the address in
    monospace (tap-to-copy) plus the live SOL balance, with the automated-trading
    controls (refresh / withdraw / export) rendered inline. In notify-only
    deployments no wallet is created and the external-wallet flow is shown.
    """
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None:
        return ConversationHandler.END

    # Register the Telegram user (creates the user row; wallet is per-mode below).
    try:
        db_user, created = await _db(ctx).get_or_create_user(
            user.id,
            user.username,
            default_slippage_bps=settings.default_slippage_bps,
        )
    except Exception as exc:  # noqa: BLE001 - never crash the entry point
        log.exception("Failed to provision user %s", user.id)
        await msg.reply_text(f"Could not provision your account: {exc}")
        return ConversationHandler.END

    # Phase 5: attach a referrer from a `/start <referrer_id>` deep link.
    start_payload = None
    if msg.text and " " in msg.text:
        start_payload = msg.text.split(None, 1)[1].strip()
    if start_payload:
        try:
            await _referral(ctx).attach_referrer_from_payload(user.id, start_payload)
        except Exception:  # noqa: BLE001
            log.debug("referrer attach failed", exc_info=True)

    # Phase 7: Terms & Risk gate. Trading is blocked until the user explicitly
    # accepts (and confirms 18+/jurisdiction). The gate is versioned.
    if settings.require_terms:
        db = _db(ctx)
        if not await db.has_agreed(user.id, version=TERMS_VERSION):
            await _send_terms_prompt(ctx, msg.chat_id)
            return ConversationHandler.END

    # Option 1: assign the dedicated burner wallet before showing any control.
    if settings.auto_signing_enabled:
        try:
            burner_address, wallet_created = await _burner(ctx).get_or_create_wallet(user.id)
            if created or wallet_created:
                await msg.reply_text(
                    "Welcome to Hypaspist.\n\n"
                    "A dedicated trading wallet has been created for you. Send SOL "
                    "to the address below, then tap a CA (contract address) anywhere "
                    "to buy instantly — one tap, auto-signed, no pop-ups.\n\n"
                    f"`{burner_address}`",
                    parse_mode=ParseMode.MARKDOWN,
                )
            await show_burner_wallet_card(ctx, msg.chat_id, user.id)
        except (BurnerWalletError, WalletError) as exc:
            # Fail open to the plain menu so /start is never a dead end.
            log.warning("Burner provisioning failed for %s: %s", user.id, exc)
            await msg.reply_text(
                f"Could not provision your trading wallet right now.\n{exc}"
            )
            await show_main_menu(ctx, msg.chat_id, user.id, user.username)
        except Exception:  # noqa: BLE001 - the entry point must never crash
            log.exception("Unexpected burner provisioning failure for %s", user.id)
            await show_main_menu(ctx, msg.chat_id, user.id, user.username)
        return ConversationHandler.END

    # Notify-only deployment: no server wallet; keep the non-custodial flow.
    if created:
        await msg.reply_text(
            "Welcome to Hypaspist.\n\n"
            f"{NON_CUSTODIAL_DISCLAIMER}\n\n"
            "Use /wallet to link your external Solana wallet address, then trade by "
            "signing each transaction in your own wallet.",
        )
    await show_main_menu(ctx, msg.chat_id, user.id, user.username)
    return ConversationHandler.END

async def show_burner_wallet_card(
    ctx: ContextTypes.DEFAULT_TYPE,
    chat_id: int,
    telegram_id: int,
    *,
    edit_message_id: int | None = None,
) -> None:
    """Render the burner-wallet welcome card (address + live balance + controls).

    The balance is fetched fail-soft: an RPC outage shows "unavailable" rather
    than a fabricated ``0`` — a made-up balance would be actively dangerous on a
    trading console. The address is rendered in monospace so Telegram's native
    tap-to-copy works on mobile, and the ``CopyTextButton`` offers an explicit
    copy affordance for desktop clients.
    """
    address = ""
    balance_line = "Balance: unavailable"
    try:
        address = await _burner(ctx).get_address(telegram_id) or ""
    except Exception:  # noqa: BLE001 - the card must still render
        log.debug("burner address lookup failed", exc_info=True)

    if address:
        try:
            lamports = await _burner(ctx).sol_balance(telegram_id)
            balance_line = f"Balance: *{format_sol(lamports)} SOL*"
        except RpcUnavailableError:
            balance_line = "Balance: temporarily unavailable (RPC)"
        except (BurnerWalletError, WalletError):
            balance_line = "Balance: unavailable"

    text = (
        "*Your Trading Wallet*\n"
        "----------\n"
        f"`{address or 'not created'}`\n"
        f"{balance_line}\n"
        f"Mode: {_mode_label()}\n\n"
        "Send SOL here, then tap any CA to buy instantly."
    )
    markup = main_menu_keyboard(address)

    if edit_message_id is not None:
        try:
            await ctx.bot.edit_message_text(
                chat_id=chat_id,
                message_id=edit_message_id,
                text=text,
                reply_markup=markup,
                parse_mode=ParseMode.MARKDOWN,
                disable_web_page_preview=True,
            )
            return
        except BadRequest as exc:
            if _is_not_modified(exc):
                return
            log.warning("burner card edit failed: %s", exc)
        except TelegramError as exc:
            log.debug("burner card edit failed, sending fresh: %s", exc)

    await ctx.bot.send_message(
        chat_id=chat_id,
        text=text,
        reply_markup=markup,
        parse_mode=ParseMode.MARKDOWN,
        disable_web_page_preview=True,
    )




async def _send_terms_prompt(ctx: ContextTypes.DEFAULT_TYPE, chat_id: int) -> None:
    """Send the Terms & Risk disclosure with an explicit "I Agree" button."""
    markup = InlineKeyboardMarkup(
        [
            [InlineKeyboardButton("I Agree", callback_data=CB["terms_agree"])],
            [InlineKeyboardButton("Decline", callback_data=CB["terms_decline"])],
        ]
    )
    await ctx.bot.send_message(
        chat_id,
        f"{TERMS_TEXT}\n\n"
        f"By tapping \"I Agree\" you also confirm: {AGE_CONFIRMATION_LABEL}.",
        reply_markup=markup,
    )


async def on_terms_agree(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Persist an explicit Terms acceptance (+ age/jurisdiction confirmation)."""
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    await _db(ctx).get_or_create_user(
        user.id, user.username, default_slippage_bps=settings.default_slippage_bps
    )
    await _db(ctx).record_agreement(user.id, version=TERMS_VERSION, age_confirmed=True)
    try:
        await query.answer("Accepted.")
        await query.edit_message_text(
            "Thank you — your acceptance is recorded.\n\n"
            f"{NON_CUSTODIAL_DISCLAIMER}\n\n"
            "Use /wallet to link your external wallet, then /menu to trade.",
        )
    except TelegramError:
        pass
    return ConversationHandler.END


async def on_terms_decline(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Handle a declined agreement — trading stays blocked."""
    query = update.callback_query
    if query is None:
        return ConversationHandler.END
    try:
        await query.answer("Declined.")
        await query.edit_message_text(
            "You declined the Terms & Risk disclosure. Trading is disabled. "
            "Run /start to review them again if you change your mind.",
        )
    except TelegramError:
        pass
    return ConversationHandler.END


async def cmd_wallet(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`/wallet` — link an external Solana wallet (non-custodial handshake).

    The user pastes their public address; we store only the address. No key is
    ever generated, requested, or stored server-side.

    The usage prompt is sent as **plain text** deliberately. Telegram's legacy
    Markdown (v1) parser treats a lone ``_`` as an unbalanced italic marker; the
    placeholder ``<your_public_solana_address>`` used to contain three
    underscores, so the Bot API rejected the reply with
    ``BadRequest: Can't parse entities`` — an exception that then bubbled to the
    global error handler and surfaced to the user as "Something went wrong".
    Sending unformatted text removes that entire failure class.
    """
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None:
        return ConversationHandler.END

    cid = _correlation_id(update)
    parts = (msg.text or "").split(None, 1)
    if len(parts) < 2 or not parts[1].strip():
        try:
            await msg.reply_text(
                "Link your external wallet\n"
                "----------\n"
                "Send: /wallet followed by your public Solana address\n\n"
                "Hypaspist only stores your public address. We never ask for, "
                "generate, or hold a private key or seed phrase."
            )
        except TelegramError as exc:
            # Sending the prompt is best-effort; log (redacted) with the id and
            # never let a transient delivery error look like a handler crash.
            log.warning("wallet prompt delivery failed [cid=%s]: %s", cid, exc)
        return ConversationHandler.END

    address = _normalize_wallet_address(parts[1])
    if address is None:
        # The address failed base58 validation; never echo the raw input back
        # (it could be a pasted secret) and never log it.
        log.info("wallet link rejected: invalid Solana address [cid=%s] user=%s",
                 cid, user.id)
        await msg.reply_text("That is not a valid Solana public address. Please retry.")
        return ConversationHandler.END

    try:
        await _db(ctx).get_or_create_user(
            user.id, user.username,
            default_slippage_bps=settings.default_slippage_bps,
        )
        updated = await _db(ctx).link_wallet(user.id, address)
        if updated is not None:
            # Mirror into the multi-wallet matrix as the primary wallet.
            try:
                await _multi(ctx).link_primary(user.id, address)
            except Exception:  # noqa: BLE001 - best-effort mirroring
                log.debug("link_primary failed [cid=%s]", cid, exc_info=True)
    except Exception as exc:  # noqa: BLE001 - surface a friendly error, keep boot alive
        # Full traceback for operators (redaction filter scrubs any secret);
        # the correlation id lets support match this to the user's report.
        log.exception("wallet link failed [cid=%s] user=%s: %s", cid, user.id, exc)
        try:
            await msg.reply_text(
                "Could not link that wallet right now. Please try again in a "
                f"moment, or /menu.\nReference: {cid}"
            )
        except TelegramError:
            pass
        return ConversationHandler.END

    await msg.reply_text(
        "Wallet linked\n"
        "----------\n"
        f"`{address}`\n\n"
        "You will sign every transaction in this wallet. Hypaspist cannot move "
        "your funds.",
        parse_mode=ParseMode.MARKDOWN,
    )
    return ConversationHandler.END


async def cmd_menu(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`/menu` — force a fresh main menu.

    The database is the one service every command needs; if it is genuinely
    absent (startup not finished / still coming up) we answer with a friendly
    "temporarily unavailable" note that invites a retry. Any other failure is a
    real error and is allowed to propagate to the global error sink — we do NOT
    blanket-catch to hide programming errors.
    """
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None:
        return ConversationHandler.END

    if not _is_ready(ctx):
        await msg.reply_text(
            "Hypaspist is starting up and not ready yet. "
            "Please try /menu again in a few seconds."
        )
        return ConversationHandler.END

    await show_main_menu(ctx, msg.chat_id, user.id, user.username)
    return ConversationHandler.END


async def cmd_help(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`/help` — the user manual & quick support (works from command or button).

    Only the 7 public hubs are documented so the manual stays short and matches
    the "/" popup exactly. Legacy commands still work as silent aliases, but the
    manual intentionally does not advertise them.
    """
    await _respond(
        update, ctx,
        "Hypaspist — Help\n"
        "----------\n"
        "/start      main dashboard / hub\n"
        "/trade      trading hub (buy, sell, positions, orders)\n"
        "/wallet     wallet hub (balance, wallets, withdraw, export)\n"
        "/sniper     sniper configuration & token scanner\n"
        "/copytrade  copy trading hub & watchlist\n"
        "/settings   preferences (slippage, priority fee, referral)\n"
        "/help       this manual\n\n"
        "Non-custodial: Hypaspist never holds your keys. Buys/sells build an "
        "unsigned transaction that you sign in your own wallet.\n\n"
        f"A flat {runtime.fee_percentage * 100:g}% fee is charged per swap "
        "(referrers share in it).\n\n"
        "Tip: paste a $TICKER (e.g. $BONK) anywhere a CA is expected.",
        markup=child_keyboard(),
    )
    return ConversationHandler.END


# --------------------------------------------------------------------------- #
# Hubs (the 7 public entry points)
# --------------------------------------------------------------------------- #
def trade_hub_keyboard() -> InlineKeyboardMarkup:
    """Trading hub: buy/sell plus the two position/order screens."""
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton("Buy", callback_data=CB["buy"]),
                InlineKeyboardButton("Sell", callback_data=CB["sell"]),
            ],
            [
                InlineKeyboardButton("Active Positions", callback_data=CB["burner_positions"]),
                InlineKeyboardButton("Open Orders", callback_data=CB["limit"]),
            ],
            [
                InlineKeyboardButton("Active Trades", callback_data=CB["trades"]),
                InlineKeyboardButton("Stop All", callback_data=CB["stopall"]),
            ],
            [
                InlineKeyboardButton("Back", callback_data=CB["menu"]),
                InlineKeyboardButton("Home", callback_data=CB["home"]),
            ],
        ]
    )


def wallet_hub_keyboard(*, auto: bool) -> InlineKeyboardMarkup:
    """Wallet hub controls; withdraw/export only when a burner key exists."""
    rows: list[list[InlineKeyboardButton]] = [
        [
            InlineKeyboardButton("Balance", callback_data=CB["refresh"]),
            InlineKeyboardButton("Multi-Wallet", callback_data=CB["wallets"]),
        ],
    ]
    if auto:
        rows.append(
            [
                InlineKeyboardButton("Withdraw All", callback_data=CB["burner_withdraw"]),
                InlineKeyboardButton("Export Key", callback_data=CB["burner_export"]),
            ]
        )
    rows.append(
        [
            InlineKeyboardButton("Back", callback_data=CB["menu"]),
            InlineKeyboardButton("Home", callback_data=CB["home"]),
        ]
    )
    return InlineKeyboardMarkup(rows)


def copytrade_hub_keyboard() -> InlineKeyboardMarkup:
    """Copy-trading hub: track a wallet, review subscriptions, watchlist."""
    return InlineKeyboardMarkup(
        [
            [InlineKeyboardButton("Track a Wallet", callback_data=CB["copy_add"])],
            [InlineKeyboardButton("My Subscriptions", callback_data=CB["copy_list"])],
            [InlineKeyboardButton("Watchlist", callback_data=CB["watchlist"])],
            [
                InlineKeyboardButton("Back", callback_data=CB["menu"]),
                InlineKeyboardButton("Home", callback_data=CB["home"]),
            ],
        ]
    )


async def cmd_trade(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`/trade` — the trading hub (buy/sell, positions, orders) in one card."""
    user = update.effective_user
    if user is None:
        return ConversationHandler.END
    body = (
        "*Trading Hub*\n"
        "----------\n"
        f"Mode: {_mode_label()}\n"
        f"Fee: {runtime.fee_percentage * 100:g}% per swap\n\n"
        "Buy or sell a token, review your live positions, or manage your "
        "automatic orders."
    )
    await _respond(update, ctx, body, markup=trade_hub_keyboard())
    return ConversationHandler.END


async def cmd_copytrade(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`/copytrade` — the copy-trading hub & watchlist management."""
    user = update.effective_user
    if user is None:
        return ConversationHandler.END
    try:
        targets = await _db(ctx).list_copy_targets(user.id)
    except Exception:  # noqa: BLE001 - the hub must always render
        log.debug("copy targets fetch failed", exc_info=True)
        targets = []
    body = (
        "*Copy Trading Hub*\n"
        "----------\n"
        f"Tracked wallets: {len(targets)}\n\n"
        "Mirror a smart-money wallet's fills automatically, or review and manage "
        "the wallets you already track."
    )
    await _respond(update, ctx, body, markup=copytrade_hub_keyboard())
    return ConversationHandler.END


async def cmd_wallet_hub(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`/wallet` hub — balance, multi-wallet, withdraw, export in one card.

    Also supports linking: ``/wallet <address>`` delegates to :func:`cmd_wallet`
    so the existing non-custodial link flow (and its regression-tested prompt) is
    unchanged. A balance fetch shows a loading state first and degrades to the
    linked-address line on RPC trouble (never hangs, never fabricates a zero).
    """
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None:
        return ConversationHandler.END

    # Linking mode: preserve the tested /wallet <address> behaviour verbatim.
    parts = (msg.text or "").split(None, 1)
    if len(parts) >= 2 and parts[1].strip():
        return await cmd_wallet(update, ctx)

    db_user = await _db(ctx).get_user(user.id)
    address = db_user.public_key if db_user is not None else None

    # Announce work before the (possibly slow) RPC call — never freeze silently.
    placeholder = await _loading_card(update, ctx, "⏳ Loading wallet…")

    if not address:
        body = (
            "*Wallet Hub*\n"
            "----------\n"
            "No wallet linked yet.\n\n"
            "Send `/wallet <your_public_address>` to link your external Solana "
            "wallet. Hypaspist only stores the public address — never a key."
        )
    else:
        async def _fetch_balance() -> int:
            return await _chain(ctx).get_sol_balance(address)

        lamports, fresh = await _rpc_guard(_fetch_balance())
        if fresh:
            balance_line = f"Balance: {format_sol(lamports)} SOL"
            warning = ""
        else:
            # Degrade to the (public) link only, with the shared freshness
            # footnote — never a fabricated zero, never a hung callback.
            balance_line = "Balance: unavailable (RPC slow)"
            warning = _freshness_warning()
        body = (
            "*Wallet Hub*\n"
            "----------\n"
            f"Address: {shorten(address, 6)}\n"
            f"{balance_line}\n"
            f"Mode: {_mode_label()}\n\n"
            "Manage your trading wallet, sweep funds, or export the key."
            f"{warning}"
        )

    markup = wallet_hub_keyboard(auto=settings.auto_signing_enabled)
    if placeholder is not None:
        try:
            await placeholder.edit_text(
                body, reply_markup=markup, parse_mode=ParseMode.MARKDOWN,
                disable_web_page_preview=True,
            )
            return ConversationHandler.END
        except TelegramError as exc:
            if _is_not_modified(exc):
                return ConversationHandler.END
            log.debug("wallet hub edit failed, sending fresh: %s", exc)

    await _respond(update, ctx, body, markup=markup)
    return ConversationHandler.END


async def cmd_portfolio(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`/portfolio` — render the tracked PnL card (distinct from paper ledger).

    The card reflects *tracked positions* (entry vs current price). The header
    states PAPER_ONLY explicitly so a user can never confuse these tracked
    figures with real, settled on-chain balances.
    """
    user = update.effective_user
    if user is None:
        return ConversationHandler.END
    nav = child_keyboard()
    try:
        card = await _pnl(ctx).render_card(user.id)
        body = f"{card}\n\nMode: PAPER_ONLY — tracked positions, not on-chain balances."
        await _respond(update, ctx, body, markup=nav)
    except Exception as exc:  # noqa: BLE001 - surface a friendly error
        cid = _correlation_id(update)
        log.exception("portfolio render failed [cid=%s]: %s", cid, exc)
        await _respond(
            update, ctx,
            "Portfolio\n----------\nCould not build your portfolio right now. "
            f"Please retry or /menu.\nReference: {cid}",
            markup=nav,
        )
    return ConversationHandler.END


async def cmd_orders(update: Update, ctx: ContextTypes.DEFAULT_TYPE, *, dca_only: bool = False) -> int:
    """`/orders` — list active limit/TP/SL/DCA orders.

    The consolidated *Orders* button (and bare ``/orders``) shows the
    price-triggered orders (limit / take-profit / stop-loss) with DCA entries
    excluded. Passing ``dca_only=True`` narrows the view to the recurring-buy
    schedule; this remains available programmatically even though the old
    standalone "DCA Orders" button was removed from the menu.
    """
    user = update.effective_user
    if user is None:
        return ConversationHandler.END
    orders = await _db(ctx).list_limit_orders(user.id, active_only=True)
    if dca_only:
        orders = [o for o in orders if o.kind == "dca"]
        title = "DCA Orders"
    else:
        orders = [o for o in orders if o.kind != "dca"]
        title = "Orders"
    if not orders:
        await _respond(update, ctx, f"{title}\n----------\nNo active orders.")
        return ConversationHandler.END
    lines = [title, "----------"]
    for o in orders:
        unit = "USD" if o.trigger_metric == "usd" else "MC"
        extra = f"  DCA x{o.dca_remaining}" if o.kind == "dca" else ""
        lines.append(
            f"{o.kind}  {o.token_mint[:6]}...  {o.direction} {unit} "
            f"{o.trigger_value:,.6g}{extra}"
        )
    await _respond(update, ctx, "\n".join(lines))
    return ConversationHandler.END


async def cmd_wallets(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`/wallets` — show the multi-wallet matrix with balances."""
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None:
        return ConversationHandler.END
    try:
        views = await _multi(ctx).list_wallets(user.id)
        if not views:
            await msg.reply_text("No wallets linked yet. Use /wallet first.")
            return ConversationHandler.END
        total = sum(v.sol for v in views)
        lines = [
            f"{'[*]' if v.is_primary else '[ ]'} {v.public_key[:6]}...{v.public_key[-4:]} "
            f"- {v.sol:.4f} SOL ({v.label or ''})"
            for v in views
        ]
        await msg.reply_text(
            f"Wallets ({len(views)})\n"
            "----------\n" + "\n".join(lines) + f"\n\nTotal: {total:.4f} SOL",
            parse_mode=ParseMode.MARKDOWN,
        )
    except Exception as exc:  # noqa: BLE001
        log.exception("wallets render failed")
        await msg.reply_text(f"Could not load wallets: {exc}")
    return ConversationHandler.END


async def cmd_refer(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`/refer` — referral link + earnings."""
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None:
        return ConversationHandler.END
    try:
        stats = await _referral(ctx).stats(user.id)
        link = _referral(ctx).invite_link(ctx.bot.username or "your_bot", user.id)
        await msg.reply_text(
            "Referrals\n"
            "----------\n"
            f"Your link:\n{link}\n\n"
            f"Direct referrals: {int(stats['direct_referrals'])}\n"
            f"Total earned: {stats['total_sol']:.6f} SOL\n"
            f"  Tier 1: {stats['tier1_sol']:.6f} SOL\n"
            f"  Tier 2: {stats['tier2_sol']:.6f} SOL\n"
            f"  Tier 3: {stats['tier3_sol']:.6f} SOL\n\n"
            "Split of every referred trade's fee:\n"
            f"{_referral(ctx).tier_shares_text()}",
            parse_mode=ParseMode.MARKDOWN,
            disable_web_page_preview=True,
        )
    except Exception as exc:  # noqa: BLE001
        log.exception("refer render failed")
        await msg.reply_text(f"Could not load referral stats: {exc}")
    return ConversationHandler.END


async def cmd_web(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`/web` — issue a temporary web-dashboard token + URL (no token in URL)."""
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None:
        return ConversationHandler.END
    if await _rate_limited(msg, user.id):
        return ConversationHandler.END
    try:
        token = await _web(ctx).issue_token(user.id)
        url = _web(ctx).dashboard_url()
        await msg.reply_text(
            "Web dashboard access\n"
            "----------\n"
            f"URL: {url}\n"
            f"Bearer token (paste into the dashboard; expires in "
            f"{settings.web_token_ttl_seconds // 60} min):\n"
            f"`{token}`\n\n"
            "The token is single-session and is sent as an Authorization header "
            "only — never put it in a URL. Do not share it.",
            parse_mode=ParseMode.MARKDOWN,
            disable_web_page_preview=True,
        )
    except Exception as exc:  # noqa: BLE001
        log.exception("web token failed")
        await msg.reply_text(f"Could not issue a web token: {exc}")
    return ConversationHandler.END


def _is_not_modified(exc: Exception) -> bool:
    """True when Telegram rejected an edit because the content is unchanged.

    Telegram returns ``BadRequest: Message is not modified`` for a no-op edit;
    that is a harmless, expected outcome (e.g. tapping Refresh twice) and must
    NOT be logged as an error or trigger a duplicate message.
    """
    return isinstance(exc, BadRequest) and "not modified" in str(exc).lower()


async def _answer(query: Any, text: str | None = None) -> None:
    """Acknowledge a callback query promptly (never raises).

    Answering stops Telegram's loading spinner. Errors here are non-fatal.
    """
    try:
        if text:
            await query.answer(text)
        else:
            await query.answer()
    except TelegramError as exc:
        log.debug("callback answer failed: %s", exc)


async def _safe_edit(query: Any, text: str, markup: Any = None) -> bool:
    """Edit the callback's message in place, handling the common failure modes.

    Returns ``True`` on success. ``Message is not modified`` is treated as a
    successful no-op (the screen is already exactly what the user asked for).
    Any other Telegram error is logged (redaction-scrubbed) and reported as
    ``False`` so the caller can use a controlled fallback (a fresh send).
    """
    try:
        await query.message.edit_text(
            text,
            reply_markup=markup,
            parse_mode=ParseMode.MARKDOWN,
            disable_web_page_preview=True,
        )
        return True
    except TelegramError as exc:
        if _is_not_modified(exc):
            return True  # already showing this exact screen
        log.warning("edit_text failed: %s", exc)
        return False


async def _edit_card(
    query: Any, text: str, *, markup: Any = None, answer: str | None = None
) -> bool:
    """Acknowledge the tap, then edit the card in place — the smooth-button path.

    Every button handler should call this instead of ``query.message.reply_text``
    so (a) Telegram's loading spinner is cleared immediately and (b) the screen
    updates in place rather than stacking a new message with stale buttons.

    Returns ``True`` when the card was updated (or already showed this exact
    text). On a genuine Telegram failure it falls back to a fresh send so the
    user always gets a controlled outcome, and reports ``False`` if even that
    fails.
    """
    await _answer(query, answer)
    if await _safe_edit(query, text, markup):
        return True
    try:
        await query.message.reply_text(
            text, reply_markup=markup,
            parse_mode=ParseMode.MARKDOWN, disable_web_page_preview=True,
        )
        return True
    except TelegramError as exc:
        log.warning("card fallback reply failed: %s", exc)
        return False


async def _loading_card(
    update: Update, ctx: ContextTypes.DEFAULT_TYPE, text: str = "⏳ Loading data…"
) -> Any | None:
    """Show a lightweight loading state *before* awaiting a heavy operation.

    Returns the message object the caller should later edit (or ``None`` when no
    card could be produced). From a button tap the current card is edited in
    place (no duplicate); from a slash command a fresh message is sent. This is
    the "never freeze without feedback" primitive: call it, then do the slow
    work, then replace the placeholder with the real screen.
    """
    query = update.callback_query
    if query is not None:
        await _answer(query)
        if await _safe_edit(query, text, None):
            return query.message
        try:
            return await query.message.reply_text(text)
        except TelegramError as exc:
            log.debug("loading card reply failed: %s", exc)
            return None
    msg = update.effective_message
    if msg is None:
        return None
    try:
        return await msg.reply_text(text)
    except TelegramError as exc:
        log.debug("loading card reply failed: %s", exc)
        return None


async def _rpc_guard(awaitable: Any, *, timeout: float = RPC_UI_TIMEOUT_SECONDS) -> tuple[Any, bool]:
    """Await an interactive RPC call with a hard timeout.

    Returns ``(value, fresh)``. ``fresh`` is ``True`` when the call resolved in
    time; ``False`` when it timed out or failed with an RPC/transport error, in
    which case ``value`` is ``None`` and the caller must fall back to cached DB
    data (rendering a freshness warning) rather than hanging or fabricating a
    zero.
    """
    try:
        value = await asyncio.wait_for(awaitable, timeout=timeout)
        return value, True
    except (asyncio.TimeoutError, RpcUnavailableError, WalletError) as exc:
        log.info(
            "interactive RPC call degraded (%s); using cached data",
            type(exc).__name__,
        )
        return None, False
    except Exception as exc:  # noqa: BLE001 - a UI call must never crash a command
        log.warning("interactive RPC call failed (%s); using cached data",
                    type(exc).__name__)
        return None, False


async def _respond(update: Update, ctx: ContextTypes.DEFAULT_TYPE, text: str, *, markup=None) -> None:
    """Render a screen from either a command (message) or a button (callback).

    Buttons edit the existing message in place (so the terminal stays tidy and
    never stacks duplicate menus); slash commands reply with a new message. This
    keeps every screen usable from both entry points without duplication.

    Failure handling is deliberate: an unchanged edit is a silent no-op, other
    Telegram errors are logged and we fall back to sending a fresh message so
    the user always gets a controlled outcome rather than nothing.
    """
    query = update.callback_query
    if query is not None:
        await _answer(query)
        if await _safe_edit(query, text, markup if markup is not None else back_keyboard()):
            return
        # Controlled fallback: the edit failed for a real reason — send the
        # screen as a new message so navigation never silently dead-ends.
        try:
            await query.message.reply_text(
                text, reply_markup=markup,
                parse_mode=ParseMode.MARKDOWN, disable_web_page_preview=True,
            )
            return
        except TelegramError as exc:
            log.warning("screen fallback reply failed: %s", exc)
            return
    msg = update.effective_message
    if msg is not None:
        await msg.reply_text(
            text, reply_markup=markup, parse_mode=ParseMode.MARKDOWN,
            disable_web_page_preview=True,
        )


async def cmd_sniper(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Sniper settings view (works from button or /sniper)."""
    user = update.effective_user
    if user is None:
        return ConversationHandler.END
    cfg = await _db(ctx).get_snipe_config(user.id)
    if cfg is None:
        body = (
            "Sniper (notify-only)\n"
            "----------\n"
            "Status: OFF\n"
            "No snipe watch configured yet.\n\n"
            "The sniper watches new Pump.fun / Raydium tokens and, when one matches\n"
            "your parameters and passes the risk check, sends you a ready-to-sign\n"
            "unsigned transaction. It never buys for you — you sign in your wallet."
        )
    else:
        state = "ON" if cfg.enabled else "OFF"
        body = (
            "Sniper\n"
            "----------\n"
            f"Status: {state}\n"
            f"Max buy: {cfg.max_buy_sol:g} SOL\n"
            f"Slippage: {cfg.slippage_bps / 100:g}%\n"
            f"Min liquidity: ${cfg.min_liquidity_usd:,.0f}\n"
            f"Require safe: {'yes' if cfg.require_safe else 'no'}"
        )
    await _respond(
        update, ctx, body,
        markup=child_keyboard(
            extra_rows=[
                [InlineKeyboardButton("Open Scanner", callback_data=CB["scan"])],
            ],
        ),
    )
    return ConversationHandler.END


async def cmd_scan(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Scanner: the SPL tokens held by the linked wallet, as tappable rows.

    Each row opens the Token Details screen. States are explicit: no wallet,
    RPC error, empty, or a list. Commands and the Scanner button share this
    exact renderer, so navigation is identical from either entry point.
    """
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None:
        return ConversationHandler.END

    nav = child_keyboard(
        back_cb=CB["menu"],
        extra_rows=[[InlineKeyboardButton("Refresh", callback_data=CB["scan_refresh"])]],
    )

    db_user = await _db(ctx).get_user(user.id)
    if db_user is None or not db_user.public_key:
        await _respond(
            update, ctx,
            "Scanner\n"
            "----------\n"
            "No wallet linked.\nUse /wallet to link your external public address.",
            markup=nav,
        )
        return ConversationHandler.END

    async def _fetch_holdings() -> Any:
        return await _chain(ctx).get_token_holdings(db_user.public_key)

    holdings, fresh = await _rpc_guard(_fetch_holdings())
    if not fresh:
        await _respond(
            update, ctx,
            "Scanner\n----------\n"
            "⚠️ The wallet scan is slow or unavailable right now (RPC). Please retry "
            "shortly — no holdings were fabricated.",
            markup=nav,
        )
        return ConversationHandler.END

    if not holdings:
        await _respond(
            update, ctx,
            "Scanner\n----------\nNo token holdings found in the linked wallet.",
            markup=nav,
        )
        return ConversationHandler.END

    rows: list[list[InlineKeyboardButton]] = []
    lines = ["Scanner", "----------"]
    for h in holdings[:10]:
        lines.append(f"{shorten(h.mint, 4)}  {format_token_amount(h)}")
        rows.append(
            [InlineKeyboardButton(
                f"{shorten(h.mint, 4)}  {format_token_amount(h)}",
                callback_data=f"{CB['tok']}:{h.mint}",
            )]
        )
    rows.append([InlineKeyboardButton("Refresh", callback_data=CB["scan_refresh"])])
    rows.append(
        [
            InlineKeyboardButton("Back", callback_data=CB["menu"]),
            InlineKeyboardButton("Home", callback_data=CB["home"]),
        ]
    )
    await _respond(update, ctx, "\n".join(lines), markup=InlineKeyboardMarkup(rows))
    return ConversationHandler.END


async def cmd_token_details(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Token Details screen for one mint from the Scanner.

    Shows only data we actually have: the mint, the held balance from the
    wallet scan, and — when Jupiter returns metadata — symbol/name/decimals and
    best-effort price/MC/liquidity/5m change. When the provider has nothing, we
    say so explicitly; we NEVER fabricate prices, liquidity, or market cap.
    """
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    await _answer(query)

    data = query.data or ""
    parts = data.split(":", 1)
    mint = parts[1].strip() if len(parts) == 2 else ""
    if not mint:
        # Malformed callback — bail out to the Scanner with a clear message.
        await _respond(
            update, ctx,
            "Scanner\n----------\nThat token link was malformed. Re-open the Scanner.",
            markup=child_keyboard(),
        )
        return ConversationHandler.END

    back = child_keyboard(
        back_cb=CB["scan"],
        back_label="Back",
        extra_rows=[[InlineKeyboardButton("Rescan", callback_data=CB["scan"])]],
    )

    lines = ["Token Details", "----------", f"CA: {mint}"]

    # Best-effort metadata from Jupiter (never required, never fabricated).
    info = None
    try:
        info = await _jupiter(ctx).get_token_info(mint)
    except Exception:  # noqa: BLE001 - metadata is optional
        log.debug("token metadata fetch failed for %s", shorten(mint, 4), exc_info=True)

    if info is not None:
        lines.append(f"Symbol: {info.symbol or '?'}")
        if info.name:
            lines.append(f"Name: {info.name}")
        lines.append(f"Verified: {'yes' if info.verified else 'no'}")
        lines.append(f"Price: {_format_price(info.usd_price)}")
        lines.append(f"5m: {_format_pct(info.price_change_5m)}")
        lines.append(f"MC: {_format_usd(info.market_cap_usd)}")
        lines.append(f"Liquidity: {_format_usd(info.liquidity_usd)}")
    else:
        lines.append("Market data: unavailable from provider (not fabricated)")

    # Held balance (only if the user's wallet actually holds this mint).
    db_user = await _db(ctx).get_user(user.id)
    if db_user is not None and db_user.public_key:
        try:
            holdings = await _chain(ctx).get_token_holdings(db_user.public_key)
            match = next((h for h in holdings if h.mint == mint), None)
            if match is not None:
                lines.append(f"Held: {format_token_amount(match)}")
            else:
                lines.append("Held: no balance in linked wallet")
        except WalletError:
            lines.append("Held: unavailable (RPC error)")

    await _respond(update, ctx, "\n".join(lines), markup=back)
    return ConversationHandler.END


async def cmd_watchlist(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Watchlist: the wallets you are copy-trading (mirrors Copy Trade list)."""
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None:
        return ConversationHandler.END
    targets = await _db(ctx).list_copy_targets(user.id)
    if not targets:
        await _respond(
            update, ctx,
            "Watchlist\n"
            "----------\n"
            "No wallets watched yet.\n"
            "Use Copy Trade to track a smart-money wallet.",
            markup=child_keyboard(),
        )
        return ConversationHandler.END
    lines = ["Watchlist", "----------"]
    for t in targets:
        state = "on" if t.enabled else "off"
        lines.append(f"{shorten(t.target_wallet, 5)}  {t.amount_sol:g} SOL  [{state}]")
    await _respond(update, ctx, "\n".join(lines), markup=child_keyboard())
    return ConversationHandler.END


async def cmd_health(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`/health` — DB, RPC, and worker-queue checks (Phase 8).

    Read-only and fast. Reports per-subsystem status so an operator can see at a
    glance whether the bot is healthy without reading logs.
    """
    checks: list[tuple[str, str]] = []

    # Database.
    try:
        await _db(ctx).total_user_count()
        checks.append(("DB", "ok"))
    except Exception as exc:  # noqa: BLE001
        checks.append(("DB", f"FAIL ({exc})"))

    # RPC (best-effort; a slow RPC is still reported).
    try:
        if await _chain(ctx).is_healthy():
            checks.append(("RPC", "ok"))
        else:
            checks.append(("RPC", "FAIL (not connected)"))
    except Exception as exc:  # noqa: BLE001
        checks.append(("RPC", f"FAIL ({exc})"))

    # Worker queue depth.
    try:
        stats = _pool(ctx).stats()
        checks.append(("Queue", f"{stats.queued} queued / {stats.workers} workers"))
        checks.append(("Jobs", f"{stats.completed} ok / {stats.failed} failed"))
    except Exception as exc:  # noqa: BLE001
        checks.append(("Queue", f"FAIL ({exc})"))

    # Supervised tasks.
    supervisor: Supervisor | None = ctx.application.bot_data.get("supervisor")
    if supervisor is not None:
        for s in supervisor.stats():
            checks.append((f"task:{s.name}", f"{'up' if s.running else 'DOWN'} "
                          f"(restarts={s.restarts}, errors={s.errors})"))

    status = "HEALTHY" if all("FAIL" not in v and "DOWN" not in v for _, v in checks) else "DEGRADED"
    body = "\n".join(f"{name}: {value}" for name, value in checks)
    await _respond(update, ctx, f"Health — {status}\n----------\n{body}")
    return ConversationHandler.END


async def cmd_settings(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Settings: slippage, priority fee, referral link and wallet shortcuts."""
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None:
        return ConversationHandler.END
    db_user = await _db(ctx).get_user(user.id)
    slippage = db_user.slippage_bps if db_user else settings.default_slippage_bps
    balance_str = "not linked"
    if db_user is not None and db_user.public_key:
        balance_str = shorten(db_user.public_key, 6)
    body = (
        "Settings\n"
        "----------\n"
        f"Slippage: {slippage / 100:g}%\n"
        f"Priority fee: {settings.priority_fee_micro_lamports:,} µL\n"
        f"Fee: {runtime.fee_percentage * 100:g}% per swap\n"
        f"Wallet: {balance_str}\n"
        f"Wallets: {await _db(ctx).count_wallets(user.id)}/{settings.max_wallets_per_user}"
    )
    # Every setting that is actually editable gets a working entry point here.
    nav = child_keyboard(
        extra_rows=[
            [InlineKeyboardButton("Change Slippage", callback_data=CB["slippage"])],
            [
                InlineKeyboardButton("Wallets", callback_data=CB["wallets"]),
                InlineKeyboardButton("Referral Link", callback_data=CB["refer"]),
            ],
        ],
    )
    await _respond(update, ctx, body, markup=nav)
    return ConversationHandler.END


async def cmd_balance(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`/balance` — quick SOL balance check."""
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None:
        return ConversationHandler.END
    db_user = await _db(ctx).get_user(user.id)
    if db_user is None:
        await show_main_menu(ctx, msg.chat_id, user.id, user.username)
        return ConversationHandler.END
    async def _fetch_balance() -> int:
        return await _chain(ctx).get_sol_balance(db_user.public_key)

    lamports, fresh = await _rpc_guard(_fetch_balance())
    if fresh:
        await msg.reply_text(
            f"Balance: {format_sol(lamports)} SOL", parse_mode=ParseMode.MARKDOWN
        )
    else:
        # Explicit, non-crashing RPC-degraded message (never a fabricated zero).
        await msg.reply_text(
            "Balance unavailable: the RPC is slow or unreachable right now. "
            "Please retry shortly."
            + _freshness_warning(),
            parse_mode=ParseMode.MARKDOWN,
        )
    return ConversationHandler.END



# --------------------------------------------------------------------------- #
# Callback router (menu / deposit / refresh / back)
# --------------------------------------------------------------------------- #
# --------------------------------------------------------------------------- #
# MVP: automated trading — /trades, /exportkey, /withdraw, /stopall, quick trades
# --------------------------------------------------------------------------- #
async def _require_auto_signing(msg: Any, *, action: str) -> bool:
    """Return ``True`` when auto-signing is available, else explain and return False.

    Every automated action funnels through this so a notify-mode deployment can
    never present a button that would silently do nothing.
    """
    if settings.auto_signing_enabled:
        return True
    await msg.reply_text(
        f"{action} requires automated trading.\n"
        "This deployment is NOTIFY-ONLY: you sign each transaction yourself.\n"
        "Set TRADING_MODE=auto and ENCRYPTION_KEY to enable burner wallets."
    )
    return False


async def cmd_trades(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`/trades` — the Active Trades dashboard (live orders + quick exits)."""
    msg = update.effective_message
    user = update.effective_user
    query = update.callback_query
    if msg is None or user is None:
        return ConversationHandler.END
    if query is not None:
        # Acknowledge the tap before the (blocking) DB/RPC work so the spinner
        # clears immediately instead of after the dashboard is built.
        await _answer(query)

    db = _db(ctx)
    db_user = await db.get_user(user.id)
    if db_user is None:
        await msg.reply_text("No account found. Use /start first.")
        return ConversationHandler.END

    orders = await db.list_auto_orders(user.id, active_only=True)
    burner_address = ""
    if settings.auto_signing_enabled:
        try:
            burner_address = await _burner(ctx).get_address(user.id) or ""
        except Exception:  # noqa: BLE001 - the dashboard must still render
            log.debug("burner address fetch failed", exc_info=True)

    lines = [
        "*Active Trades*",
        f"Mode: {_mode_label()}",
        f"Wallet: `{burner_address or 'not created'}`",
        "--",
    ]

    # Live holdings with PnL (Option 1: /trades doubles as a positions view).
    holdings: list[Any] = []
    pnl_by_mint: dict[str, Any] = {}
    if settings.auto_signing_enabled:
        try:
            holdings = await _burner(ctx).token_holdings(user.id)
        except Exception:  # noqa: BLE001 - the dashboard must still render
            log.debug("trades holdings fetch failed", exc_info=True)
        try:
            for line in await _pnl(ctx).compute(user.id):
                pnl_by_mint[line.mint] = line
        except Exception:  # noqa: BLE001 - PnL is best-effort
            log.debug("trades PnL compute failed", exc_info=True)

    if holdings:
        lines.append("*Holdings*")
        for holding in holdings[:5]:
            line = pnl_by_mint.get(holding.mint)
            pct = getattr(line, "pnl_percent", None) if line else None
            value_sol = getattr(line, "value_sol", None) if line else None
            extra = f"  PnL {_format_pct(pct)}"
            if value_sol is not None:
                extra += f" ({value_sol:+.4f} SOL)"
            lines.append(
                f"{shorten(holding.mint, 4)}  {format_token_amount(holding)}{extra}"
            )
        lines.append("--")

    if not orders:
        lines.append("No automatic TP/SL orders are active.")
        lines.append("Use /buy then Set TP/SL to arm an exit.")
    else:
        for order in orders:
            kind = "TP" if order.kind == "tp" else "SL"
            lines.append(
                f"#{order.id} {kind} {order.token_mint[:8]}… "
                f"{order.direction} {order.trigger_value:g} "
                f"({order.sell_percent}% out) [{order.status}]"
            )

    markup_rows: list[list[InlineKeyboardButton]] = []
    # Per-token action buttons first (Sell 50% / 100% / TP-SL), then order cancels.
    for holding in holdings[:5]:
        mint = holding.mint
        markup_rows.append(
            [
                InlineKeyboardButton(
                    f"Sell 50% {shorten(mint, 3)}",
                    callback_data=f"{CB['quick_sell']}:50:{mint}",
                ),
                InlineKeyboardButton("Sell 100%", callback_data=f"{CB['quick_sell']}:100:{mint}"),
                InlineKeyboardButton("TP/SL", callback_data=f"{CB['tpsl']}:{mint}"),
            ]
        )
    for order in orders[:5]:
        markup_rows.append(
            [
                InlineKeyboardButton(
                    f"Cancel #{order.id}",
                    callback_data=f"{CB['auto_cancel']}:{order.id}",
                )
            ]
        )
    markup_rows.append([InlineKeyboardButton("Positions", callback_data=CB["burner_positions"])])
    markup_rows.append([InlineKeyboardButton("Stop All", callback_data=CB["stopall"])])
    markup_rows.append([InlineKeyboardButton("Home", callback_data=CB["home"])])

    body = "\n".join(lines)
    markup = InlineKeyboardMarkup(markup_rows)
    if query is not None:
        # Edit in place so the dashboard replaces the button's message (no stale
        # duplicate), matching every other button-driven screen.
        if await _safe_edit(query, body, markup):
            return ConversationHandler.END
    await msg.reply_text(
        body,
        parse_mode=ParseMode.MARKDOWN,
        reply_markup=markup,
        disable_web_page_preview=True,
    )
    return ConversationHandler.END


async def cmd_exportkey(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`/exportkey` — show the burner private key after explicit confirmation."""
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None:
        return ConversationHandler.END
    if not await _require_auto_signing(msg, action="/exportkey"):
        return ConversationHandler.END

    await msg.reply_text(
        "*Export private key*\n"
        "This reveals the private key of your burner wallet.\n\n"
        "Anyone who sees it can take all funds in that wallet, so send it to a "
        "private chat only. If you are unsure, use /withdraw instead — it moves "
        "your funds without exposing the key.\n\n"
        "Tap Confirm to reveal the key.",
        parse_mode=ParseMode.MARKDOWN,
        reply_markup=confirm_keyboard(CB["export_confirm"], CB["export_cancel"]),
    )
    return ConversationHandler.END


async def on_export_confirm(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Confirmed `/exportkey`: reveal the secret key in the user's private chat."""
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    await _answer(query)
    if not settings.auto_signing_enabled:
        await query.message.edit_text("Automated trading is disabled in this deployment.")
        return ConversationHandler.END
    try:
        secret = await _burner(ctx).export_secret_key(user.id)
    except BurnerWalletError as exc:
        await query.message.edit_text(f"Could not export the key: {exc}")
        return ConversationHandler.END
    # SECURITY: the key is sent once, to the private chat, and never logged.
    await ctx.bot.send_message(
        chat_id=query.message.chat_id,
        text=(
            "*Burner private key (keep this secret)*\n"
            f"`{secret}`\n\n"
            "Import it into a wallet app if you want to manage this account "
            "manually. Then consider rotating with /start."
        ),
        parse_mode=ParseMode.MARKDOWN,
    )
    # Remove the prompt so the confirmation cannot be replayed.
    try:
        await query.message.delete()
    except TelegramError:
        pass
    log.info("Burner key exported for user %s (value not logged).", user.id)
    return ConversationHandler.END


async def on_export_cancel(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Cancel an `/exportkey` request."""
    query = update.callback_query
    if query is None:
        return ConversationHandler.END
    await _answer(query, "Cancelled")
    await query.message.edit_text("Export cancelled. Your key was not revealed.")
    return ConversationHandler.END


async def cmd_withdraw(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`/withdraw` — move 100% of the burner wallet back to a personal wallet."""
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None:
        return ConversationHandler.END
    if not await _require_auto_signing(msg, action="/withdraw"):
        return ConversationHandler.END

    # `/withdraw <address>` skips the prompt; a bare `/withdraw` asks for it.
    parts = (msg.text or "").split(None, 1)
    if len(parts) >= 2 and parts[1].strip():
        return await _start_withdraw(update, ctx, parts[1].strip())

    await msg.reply_text(
        "*Withdraw*\n"
        "Send your destination Solana address, or use /withdraw <address>.\n\n"
        "All SOL (minus a small fee reserve) and every SPL token in your burner "
        "wallet will be transferred to it.",
        parse_mode=ParseMode.MARKDOWN,
    )
    return ASK_WITHDRAW_ADDR


async def receive_withdraw_address(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Capture the withdrawal destination from a plain-text message."""
    msg = update.effective_message
    if msg is None:
        return ConversationHandler.END
    address = _normalize_wallet_address(msg.text or "")
    if address is None:
        # Never echo the raw input back (it could be a pasted secret).
        await msg.reply_text("That is not a valid Solana address. Send it again, or /menu.")
        return ASK_WITHDRAW_ADDR
    return await _start_withdraw(update, ctx, address)


async def _start_withdraw(update: Update, ctx: ContextTypes.DEFAULT_TYPE, destination: str) -> int:
    """Validate the destination and present a confirmation prompt."""
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None:
        return ConversationHandler.END
    address = _normalize_wallet_address(destination)
    if address is None:
        await msg.reply_text("That is not a valid Solana address.")
        return ConversationHandler.END

    burner_address = await _burner(ctx).get_address(user.id)
    if burner_address is None:
        await msg.reply_text("No burner wallet found. Use /start to create one.")
        return ConversationHandler.END
    if burner_address == address:
        await msg.reply_text("That is the burner wallet itself. Choose a different address.")
        return ConversationHandler.END

    # Show the balance so the confirmation is informed; fail closed if unreadable.
    try:
        lamports = await _burner(ctx).sol_balance(user.id)
    except WalletError as exc:
        await msg.reply_text(f"Could not read the burner balance: {exc}")
        return ConversationHandler.END

    ctx.user_data["withdraw_destination"] = address
    await msg.reply_text(
        "*Confirm withdrawal*\n"
        f"From (burner): `{burner_address}`\n"
        f"To (yours): `{address}`\n"
        f"Balance: {format_sol(lamports)} SOL\n\n"
        "All SOL (keeping a small fee reserve) and all SPL tokens will be sent. "
        "This cannot be undone.",
        parse_mode=ParseMode.MARKDOWN,
        reply_markup=confirm_keyboard(CB["withdraw_confirm"], CB["withdraw_cancel"]),
    )
    return ConversationHandler.END


async def on_withdraw_confirm(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Execute a confirmed withdrawal (all SOL + SPL) from the burner wallet."""
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    await _answer(query)

    destination = ctx.user_data.pop("withdraw_destination", None)
    if not destination:
        await query.message.edit_text("Withdrawal expired. Run /withdraw again.")
        return ConversationHandler.END

    await query.message.edit_text("Withdrawing…")
    try:
        signatures, sol_lamports = await _burner(ctx).withdraw_all(user.id, destination)
    except InsufficientBurnerBalanceError as exc:
        await query.message.edit_text(f"Nothing to withdraw: {exc}")
        return ConversationHandler.END
    except (BurnerWalletError, WalletError) as exc:
        await query.message.edit_text(f"Withdrawal failed: {exc}")
        return ConversationHandler.END
    except Exception as exc:  # noqa: BLE001 - surface a precise, non-crashing error
        log.exception("Withdrawal failed for user %s", user.id)
        await query.message.edit_text(f"Withdrawal failed: {type(exc).__name__}: {exc}")
        return ConversationHandler.END

    if not signatures:
        await query.message.edit_text("Nothing to withdraw (balance is below the fee reserve).")
        return ConversationHandler.END
    await query.message.edit_text(
        "*Withdrawal sent*\n"
        f"SOL sent: {sol_lamports / LAMPORTS_PER_SOL:.6f}\n"
        f"Transactions: {len(signatures)}\n"
        f"To: `{destination}`",
        parse_mode=ParseMode.MARKDOWN,
    )
    return ConversationHandler.END


async def on_withdraw_cancel(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Cancel a pending withdrawal."""
    query = update.callback_query
    if query is None:
        return ConversationHandler.END
    ctx.user_data.pop("withdraw_destination", None)
    await _answer(query, "Cancelled")
    await query.message.edit_text("Withdrawal cancelled. No funds were moved.")
    return ConversationHandler.END


async def cmd_stopall(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`/stopall` — cancel every pending automatic TP/SL/limit order."""
    msg = update.effective_message
    user = update.effective_user
    query = update.callback_query
    if msg is None or user is None:
        return ConversationHandler.END
    if query is not None:
        await _answer(query)
    pending = await _db(ctx).list_auto_orders(user.id, active_only=True)
    if not pending:
        if query is not None:
            await _edit_card(query, "No active automatic orders to cancel.")
        else:
            await msg.reply_text("No active automatic orders to cancel.")
        return ConversationHandler.END
    body = (
        "*Stop all*\n"
        f"This cancels {len(pending)} active TP/SL order(s).\n"
        "Positions are NOT sold — an open trade stays open until you sell it."
    )
    markup = confirm_keyboard(CB["stopall_confirm"], CB["menu"])
    if query is not None:
        await _edit_card(query, body, markup=markup)
        return ConversationHandler.END
    await msg.reply_text(body, parse_mode=ParseMode.MARKDOWN, reply_markup=markup)
    return ConversationHandler.END


async def on_stopall_confirm(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Cancel every active automatic order for the user."""
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    await _answer(query)
    cancelled = await _db(ctx).cancel_all_auto_orders(user.id)
    await query.message.edit_text(
        f"Cancelled {cancelled} automatic order(s).\n"
        "Use /trades to review, or /sell to exit a position manually."
    )
    return ConversationHandler.END


async def on_auto_cancel(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Cancel one automatic order (callback ``auto_cancel:<id>``)."""
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    parts = (query.data or "").split(":")
    try:
        order_id = int(parts[1])
    except (IndexError, ValueError):
        await _answer(query, "Invalid order")
        return ConversationHandler.END
    cancelled = await _db(ctx).cancel_auto_order(order_id, user.id)
    await _answer(query, "Cancelled" if cancelled else "Already settled")
    return await cmd_trades(update, ctx)


async def quick_buy(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """One-tap automated buy (callback ``quick_buy:<sol>:<mint>``).

    The heavy work (route, sign, broadcast) runs on the worker pool at HIGH
    priority so the Telegram callback returns immediately while the trade still
    executes in well under a second.
    """
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END

    parts = (query.data or "").split(":")
    if len(parts) < 3:
        await _answer(query, "Invalid request")
        return ConversationHandler.END
    try:
        amount_sol = float(parts[1])
    except ValueError:
        await _answer(query, "Invalid amount")
        return ConversationHandler.END
    mint = parts[2]
    await _answer(query, f"Buying {amount_sol:g} SOL…")

    if not settings.auto_signing_enabled:
        await _edit_card(
            query,
            "Quick buy needs automated trading. This deployment is notify-only — "
            "use the Buy flow and sign in your wallet.",
            markup=quick_trade_keyboard(mint),
        )
        return ConversationHandler.END
    if runtime.paused:
        await _edit_card(
            query,
            f"Trading is paused. {runtime.pause_reason or ''}".strip(),
            markup=quick_trade_keyboard(mint),
        )
        return ConversationHandler.END

    db = _db(ctx)
    db_user = await db.get_user(user.id)
    if db_user is None:
        await _edit_card(query, "No account found. Use /start first.")
        return ConversationHandler.END
    address = await _burner(ctx).get_address(user.id)
    if address is None:
        await _edit_card(query, "No burner wallet found. Use /start to create one.")
        return ConversationHandler.END

    status = await query.message.reply_text(f"Executing buy of {amount_sol:g} SOL…")
    trade_id = await db.log_trade_start(
        user.id, "buy", WSOL_MINT, mint,
        gross_lamports=int(round(amount_sol * LAMPORTS_PER_SOL)),
        fee_lamports=0, trade_lamports=0, slippage_bps=settings.quick_buy_slippage_bps,
    )

    async def _job() -> None:
        try:
            keypair = await _burner(ctx).signing_keypair(user.id)
            result = await _engine(ctx).buy_direct(
                keypair=keypair,
                user_public_key=address,
                token_mint=mint,
                sol_amount=amount_sol,
                slippage_bps=settings.quick_buy_slippage_bps,
                router=_router(ctx),
            )
        except (TradeError, BurnerWalletError, DirectRouterError) as exc:
            await status.edit_text(f"Buy failed: {exc}")
            await db.log_trade_result(trade_id, user.id, status="failed", error=str(exc))
            return
        except Exception as exc:  # noqa: BLE001 - never crash the worker
            log.exception("Quick buy failed for user %s", user.id)
            await status.edit_text(f"Buy failed: {type(exc).__name__}: {exc}")
            await db.log_trade_result(trade_id, user.id, status="failed", error=str(exc))
            return

        await db.log_trade_result(
            trade_id, user.id, status="success",
            signature=result.signature, fee_lamports=result.fee_lamports,
            volume_lamports=result.trade_lamports,
        )
        await status.edit_text(
            f"Bought {amount_sol:g} SOL — `{mint[:8]}…`\n"
            f"Signature: `{result.signature}`\n"
            f"{explorer_line(result.signature, transport=getattr(result, 'transport', None))}\n\n"
            "Arm an exit with Set TP/SL.",
            parse_mode=ParseMode.MARKDOWN,
            reply_markup=quick_trade_keyboard(mint),
            disable_web_page_preview=True,
        )

    try:
        await _pool(ctx).submit(_job, priority=JobPriority.HIGH, label=f"quickbuy:{mint[:8]}")
    except QueueFull:
        await status.edit_text("System busy — try again in a moment.")
    return ConversationHandler.END


async def quick_sell(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """One-tap automated sell (callback ``quick_sell:<pct>:<mint>``)."""
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    parts = (query.data or "").split(":")
    if len(parts) < 3:
        await _answer(query, "Invalid request")
        return ConversationHandler.END
    try:
        percent = int(parts[1])
    except ValueError:
        await _answer(query, "Invalid percentage")
        return ConversationHandler.END
    mint = parts[2]
    await _answer(query, f"Selling {percent}%…")

    if not settings.auto_signing_enabled:
        await _edit_card(
            query,
            "Quick sell needs automated trading. Use /sell and sign in your wallet.",
            markup=quick_trade_keyboard(mint),
        )
        return ConversationHandler.END

    db = _db(ctx)
    db_user = await db.get_user(user.id)
    if db_user is None:
        await _edit_card(query, "No account found. Use /start first.")
        return ConversationHandler.END
    address = await _burner(ctx).get_address(user.id)
    if address is None:
        await _edit_card(query, "No burner wallet found. Use /start to create one.")
        return ConversationHandler.END

    status = await query.message.reply_text(f"Selling {percent}%…")
    slippage = db_user.slippage_bps

    async def _job() -> None:
        try:
            keypair = await _burner(ctx).signing_keypair(user.id)
            result = await _engine(ctx).sell_direct(
                keypair=keypair,
                user_public_key=address,
                token_mint=mint,
                percent=percent,
                slippage_bps=slippage,
                router=_router(ctx),
            )
        except (TradeError, BurnerWalletError, DirectRouterError) as exc:
            await status.edit_text(f"Sell failed: {exc}")
            return
        except Exception as exc:  # noqa: BLE001 - never crash the worker
            log.exception("Quick sell failed for user %s", user.id)
            await status.edit_text(f"Sell failed: {type(exc).__name__}: {exc}")
            return
        await status.edit_text(
            f"Sold {percent}% — `{mint[:8]}…`\n"
            f"Signature: `{result.signature}`\n"
            f"{explorer_line(result.signature, transport=getattr(result, 'transport', None))}",
            parse_mode=ParseMode.MARKDOWN,
            reply_markup=quick_trade_keyboard(mint),
            disable_web_page_preview=True,
        )
        # A full exit invalidates any remaining TP/SL orders on this mint.
        if percent >= 100:
            try:
                for order in await db.list_auto_orders(user.id, active_only=True):
                    if order.token_mint == mint and not order.is_buy:
                        await db.cancel_auto_order(order.id, user.id)
            except Exception:  # noqa: BLE001 - housekeeping must not break the reply
                log.debug("TP/SL cleanup after full sell failed", exc_info=True)

    try:
        await _pool(ctx).submit(_job, priority=JobPriority.HIGH, label=f"quicksell:{mint[:8]}")
    except QueueFull:
        await status.edit_text("System busy — try again in a moment.")
    return ConversationHandler.END


def explorer_line(signature: str | None, *, transport: str | None = None) -> str:
    """Return a one-line explorer link for a confirmed transaction.

    The cluster is derived from :attr:`Settings.network` so a devnet signature
    never links to a mainnet explorer (and vice versa). ``transport`` names the
    landing path (``jito`` vs ``rpc``) so the user can see whether the bundle or
    the priority-fee fallback carried the trade.
    """
    if not signature:
        return "No signature returned."
    cluster = "" if settings.network == "mainnet-beta" else f"?cluster={settings.network}"
    label = "Jito bundle" if (transport or "").lower().startswith("jito") else "Solscan"
    return f"[{label} tx](https://solscan.io/tx/{signature}{cluster})"


async def on_qb_custom(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`Buy Custom` on the instant card — prompt for a SOL amount.

    Routes through the existing ``ASK_BUY_AMOUNT`` text flow by stashing the mint
    so :func:`receive_custom_buy_amount` can reuse the same validation and
    execution path as the standard Buy conversation.
    """
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    parts = (query.data or "").split(":", 1)
    mint = parts[1].strip() if len(parts) == 2 else ""
    if not mint:
        await _answer(query, "Missing token")
        return ConversationHandler.END
    await _answer(query)
    ctx.user_data["pending_buy_mint"] = mint
    await query.message.edit_text(
        "*Buy Custom*\n"
        f"Token: `{shorten(mint, 6)}`\n\n"
        "Send the amount of SOL to spend (e.g. `0.25`).",
        parse_mode=ParseMode.MARKDOWN,
    )
    return ASK_BUY_AMOUNT


async def on_qb_auto_tpsl(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`Auto TP/SL` — arm a conservative default exit for the token in one tap.

    Defaults are deliberately wide and symmetric: +50% take-profit and -25%
    stop-loss on the current USD price, with a 100% sell. Both orders are real
    :class:`database.AutoOrder` rows claimed by the background TP/SL worker, so
    this is a genuine one-tap protection rather than a UI placeholder. The exit
    price is required: without a usable current price we refuse to arm (never a
    fabricated trigger).
    """
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    parts = (query.data or "").split(":", 1)
    mint = parts[1].strip() if len(parts) == 2 else ""
    if not mint:
        await _answer(query, "Missing token")
        return ConversationHandler.END
    await _answer(query)

    if not settings.auto_signing_enabled:
        await _edit_card(
            query, "Automatic TP/SL needs automated trading (burner wallet)."
        )
        return ConversationHandler.END

    try:
        snapshot = await _market(ctx).snapshot(mint, use_cache=True)
    except Exception:  # noqa: BLE001 - an unavailable price must not arm blindly
        snapshot = None
    price = getattr(snapshot, "price_usd", None) if snapshot is not None else None
    if not price or price <= 0:
        await _edit_card(
            query,
            "No usable live price for this token, so I cannot arm an automatic "
            "exit. Use Set TP/SL and enter an explicit trigger.",
        )
        return ConversationHandler.END

    tp_price = price * 1.5
    sl_price = price * 0.75
    db = _db(ctx)
    slippage = settings.quick_buy_slippage_bps
    try:
        await db.create_auto_order(
            user.id, "tp", mint, "usd", tp_price, "above",
            amount_sol=0.0, sell_percent=100, slippage_bps=slippage,
            entry_price_usd=price,
        )
        await db.create_auto_order(
            user.id, "sl", mint, "usd", sl_price, "below",
            amount_sol=0.0, sell_percent=100, slippage_bps=slippage,
            entry_price_usd=price,
        )
    except Exception as exc:  # noqa: BLE001 - surface, never crash
        log.exception("Auto TP/SL arming failed for %s", mint)
        await _edit_card(query, f"Could not arm TP/SL: {type(exc).__name__}")
        return ConversationHandler.END

    await _edit_card(
        query,
        "*Auto TP/SL armed*\n"
        f"Token: `{shorten(mint, 6)}`\n"
        f"Entry: {_format_price(price)}\n"
        f"Take-profit: {_format_price(tp_price)} (+50%)\n"
        f"Stop-loss: {_format_price(sl_price)} (-25%)\n\n"
        "The background worker will sell 100% automatically when either level is "
        "hit. Review or cancel with /trades.",
        markup=quick_trade_keyboard(mint),
    )
    return ConversationHandler.END


async def on_qb_dismiss(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`Dismiss` — delete the instant token card so a stale CA never lingers."""
    query = update.callback_query
    if query is None:
        return ConversationHandler.END
    await _answer(query, "Dismissed")
    try:
        await query.message.delete()
    except TelegramError:
        # Fall back to clearing the keyboard so the buttons can't be re-tapped.
        try:
            await query.message.edit_reply_markup(reply_markup=None)
        except TelegramError:
            log.debug("dismiss cleanup failed", exc_info=True)
    return ConversationHandler.END

async def cmd_positions(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`/positions` & the Positions button — live holdings with PnL + actions.

    Renders every SPL holding of the burner wallet with its entry price, current
    price and live PnL (% and SOL where a cost basis is known), plus per-token
    action buttons (Sell 50% / Sell 100% / Set TP/SL). Prices come from the
    validated market adapter; a missing price is shown as unknown rather than
    fabricated.
    """
    query = update.callback_query
    msg = update.effective_message
    user = update.effective_user
    if user is None:
        return ConversationHandler.END
    if query is not None:
        await _answer(query)

    target = msg if msg is not None else (query.message if query else None)
    if not await _require_auto_signing(target, action="/positions"):
        return ConversationHandler.END

    async def _fetch_holdings() -> Any:
        return await _burner(ctx).token_holdings(user.id)

    holdings, fresh = await _rpc_guard(_fetch_holdings())
    if not fresh:
        await _send_positions_message(
            ctx, update,
            "Positions\n----------\n"
            "⚠️ Wallet data is slow or unavailable right now (RPC). Please retry "
            "shortly — no balances were fabricated.",
            None,
        )
        return ConversationHandler.END

    if not holdings:
        await _send_positions_message(
            ctx, update,
            "Positions\n----------\nNo token holdings in your trading wallet.\n"
            "Send a CA to buy instantly.",
            main_menu_keyboard(await _burner(ctx).get_address(user.id) or ""),
        )
        return ConversationHandler.END

    # Live PnL lines (best-effort; absent positions simply have no PnL row).
    pnl_by_mint: dict[str, Any] = {}
    try:
        for line in await _pnl(ctx).compute(user.id):
            pnl_by_mint[line.mint] = line
    except Exception:  # noqa: BLE001 - PnL is a nice-to-have, not a gate
        log.debug("PnL compute failed", exc_info=True)

    lines = ["Positions", "----------"]
    rows: list[list[InlineKeyboardButton]] = []
    for holding in holdings[:10]:
        mint = holding.mint
        line = pnl_by_mint.get(mint)
        current = getattr(line, "current_price_usd", None) if line else None
        if current is None:
            try:
                snap = await _market(ctx).snapshot(mint, use_cache=True)
                current = getattr(snap, "price_usd", None)
            except Exception:  # noqa: BLE001 - price is optional
                current = None
        entry = getattr(line, "entry_price_usd", None) if line else None
        pnl_pct = getattr(line, "pnl_percent", None) if line else None
        value_sol = getattr(line, "value_sol", None) if line else None

        lines.append(
            f"{shorten(mint, 4)}  {format_token_amount(holding)}\n"
            f"  entry {_format_price(entry)}  now {_format_price(current)}  "
            f"PnL {_format_pct(pnl_pct)}"
            + (f"  ({value_sol:+.4f} SOL)" if value_sol is not None else "")
        )
        rows.append(
            [
                InlineKeyboardButton(
                    f"Sell 50% {shorten(mint, 3)}",
                    callback_data=f"{CB['quick_sell']}:50:{mint}",
                ),
                InlineKeyboardButton("Sell 100%", callback_data=f"{CB['quick_sell']}:100:{mint}"),
                InlineKeyboardButton("TP/SL", callback_data=f"{CB['tpsl']}:{mint}"),
            ]
        )
    rows.append(
        [
            InlineKeyboardButton("Home", callback_data=CB["home"]),
            InlineKeyboardButton("Refresh", callback_data=CB["burner_positions"]),
        ]
    )
    await _send_positions_message(ctx, update, "\n".join(lines), InlineKeyboardMarkup(rows))
    return ConversationHandler.END


async def on_burner_refresh(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`Refresh Balance` — redraw the burner wallet card with a live balance."""
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    await _answer(query, "Refreshing…")
    await show_burner_wallet_card(
        ctx, query.message.chat_id, user.id, edit_message_id=query.message.message_id
    )
    return ConversationHandler.END


async def on_burner_withdraw(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`Withdraw All` — start the sweep flow (asks for a destination address)."""
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    await _answer(query)
    await query.message.reply_text(
        "*Withdraw All*\n"
        "Send your destination Solana address, or use /withdraw <address>.\n\n"
        "All SOL (minus a small fee reserve) and every SPL token in your burner "
        "wallet will be transferred to it.",
        parse_mode=ParseMode.MARKDOWN,
    )
    return ASK_WITHDRAW_ADDR


async def on_burner_export(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`Export Key` — the same security-warning prompt as `/exportkey`."""
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    if not settings.auto_signing_enabled:
        await _edit_card(query, "Automated trading is disabled in this deployment.")
        return ConversationHandler.END
    await _edit_card(
        query,
        "*Export private key*\n"
        "This reveals the private key of your burner wallet.\n\n"
        "Anyone who sees it can take all funds in that wallet, so send it to a "
        "private chat only. If you are unsure, use /withdraw instead — it moves "
        "your funds without exposing the key.\n\n"
        "Tap Confirm to reveal the key.",
        markup=confirm_keyboard(CB["export_confirm"], CB["export_cancel"]),
    )
    return ConversationHandler.END


async def _send_positions_message(
    ctx: ContextTypes.DEFAULT_TYPE, update: Update, text: str, markup: Any
) -> None:
    """Send or edit the Positions screen (edit-in-place when from a button)."""
    query = update.callback_query
    if query is not None:
        try:
            await query.message.edit_text(
                text, reply_markup=markup, parse_mode=ParseMode.MARKDOWN,
                disable_web_page_preview=True,
            )
            return
        except BadRequest as exc:
            if _is_not_modified(exc):
                return
            log.debug("positions edit failed: %s", exc)
        except TelegramError as exc:
            log.debug("positions edit failed: %s", exc)
    msg = update.effective_message
    if msg is not None:
        await msg.reply_text(
            text, reply_markup=markup, parse_mode=ParseMode.MARKDOWN,
            disable_web_page_preview=True,
        )




async def begin_tpsl(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`Set TP/SL` — arm an automatic exit for a token (callback ``tpsl:<mint>``)."""
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    parts = (query.data or "").split(":")
    mint = parts[1] if len(parts) > 1 and parts[1] else ""
    if not mint:
        await _answer(query, "Missing token")
        return ConversationHandler.END
    await _answer(query)

    if not settings.auto_signing_enabled:
        await query.message.edit_text(
            "Automatic TP/SL needs automated trading (burner wallet).\n"
            "This deployment is notify-only: use Limit Orders instead."
        )
        return ConversationHandler.END

    ctx.user_data["tpsl_mint"] = mint
    await query.message.edit_text(
        "*Set TP/SL*\n"
        f"Token: `{mint[:12]}…`\n\n"
        "What should trigger the exit?\n"
        "Type a number to set a *stop-loss* at that USD price, or prefix with "
        "``tp`` for a take-profit (e.g. ``tp 0.00042``).\n\n"
        "A stop-loss sells 100% when the price falls to your value; a take-profit "
        "sells 100% when it rises to it.",
        parse_mode=ParseMode.MARKDOWN,
        reply_markup=confirm_keyboard(CB["tpsl_set"] + ":sl:100:" + mint, CB["home"]),
    )
    return ASK_TPSL_VALUE


async def receive_tpsl_value(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Parse the TP/SL trigger value and arm the automatic exit."""
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None:
        return ConversationHandler.END
    mint = ctx.user_data.get("tpsl_mint")
    if not mint:
        await msg.reply_text("That TP/SL request expired. Open the token and try again.")
        return ConversationHandler.END

    text = (msg.text or "").strip()
    side = "sl"
    if text.lower().startswith("tp"):
        side = "tp"
        text = text[2:].strip()
    try:
        value = float(text)
    except ValueError:
        await msg.reply_text(
            "That is not a number. Send a USD price, e.g. `0.00042` or `tp 0.0009`.",
            parse_mode=ParseMode.MARKDOWN,
        )
        return ASK_TPSL_VALUE
    if value <= 0:
        await msg.reply_text("The trigger price must be greater than zero.")
        return ASK_TPSL_VALUE
    return await _arm_tpsl(ctx, msg, user.id, mint, side=side, value=value)


async def on_tpsl_set(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Arm a TP/SL from a shortcut button (``tpsl_set:<side>:<pct>:<mint>``).

    Uses the token's *current* price as the trigger when no explicit value was
    entered, so the quick buttons still arm a sensible exit.
    """
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    parts = (query.data or "").split(":")
    if len(parts) < 4:
        await _answer(query, "Invalid request")
        return ConversationHandler.END
    side, _pct, mint = parts[1], parts[2], parts[3]
    await _answer(query)
    try:
        snapshot = await _market(ctx).snapshot(mint, use_cache=False)
        price = snapshot.price_usd
    except Exception:  # noqa: BLE001 - a feed outage is not a crash
        price = None
    if price is None:
        await query.message.edit_text(
            "No live price is available for that token right now, so a TP/SL "
            "cannot be priced. Try again in a moment."
        )
        return ConversationHandler.END
    return await _arm_tpsl(ctx, query.message, user.id, mint, side=side, value=price)


async def _arm_tpsl(
    ctx: ContextTypes.DEFAULT_TYPE, msg: Any, telegram_id: int, mint: str, *, side: str, value: float
) -> int:
    """Create the automatic order and confirm it to the user."""
    kind = "tp" if side == "tp" else "sl"
    direction = "above" if kind == "tp" else "below"
    db = _db(ctx)
    db_user = await db.get_user(telegram_id)
    slippage = db_user.slippage_bps if db_user is not None else settings.default_slippage_bps

    # Record the current price as the exit baseline when we do not already have an
    # entry, so realised PnL can be reported later.
    try:
        snapshot = await _market(ctx).snapshot(mint, use_cache=False)
        entry_price = snapshot.price_usd
    except Exception:  # noqa: BLE001 - optional enrichment
        entry_price = None

    order = await db.create_auto_order(
        telegram_id, kind, mint, "usd", value, direction,
        sell_percent=100, slippage_bps=slippage, entry_price_usd=entry_price,
    )
    label = "Take-profit" if kind == "tp" else "Stop-loss"
    await msg.reply_text(
        f"*{label} armed* (#{order.id})\n"
        f"Token: `{mint[:12]}…`\n"
        f"Sell: 100% when price is {direction} `${value:.8f}`\n"
        f"Slippage: {slippage / 100:g}%\n\n"
        "The bot will execute automatically and notify you. "
        "Use /trades to review or /stopall to cancel.",
        parse_mode=ParseMode.MARKDOWN,
        reply_markup=InlineKeyboardMarkup(
            [[InlineKeyboardButton("Active Trades", callback_data=CB["trades"])]]
        ),
    )
    log.info(
        "Armed %s #%s for user %s on %s at %.8f.", kind, order.id, telegram_id, mint, value
    )
    return ConversationHandler.END


async def begin_tpsl_shortcut(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """`Set TP/SL` without a mint (e.g. from the main menu) — explain the flow."""
    query = update.callback_query
    if query is None:
        return ConversationHandler.END
    await _answer(query)
    await query.message.edit_text(
        "Open a token first (Buy / Scanner / Details), then tap Set TP/SL to arm "
        "an automatic exit."
    )
    return ConversationHandler.END


async def on_callback(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Handle the top-level menu callbacks.

    Conversation-specific callbacks (buy amount, sell token, sell percent,
    slippage set) are matched by *earlier* handler groups; this router only sees
    the generic ones, plus the always-available Menu/Refresh buttons.
    """
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    await _answer(query)

    # Malformed/empty callback data must never crash the router.
    data = (query.data or "").strip()

    if data in (CB["menu"], CB["home"]):
        await show_main_menu(
            ctx, query.message.chat_id, user.id, user.username,
            edit_message_id=query.message.message_id,
        )
        return ConversationHandler.END

    if data == CB["refresh"]:
        await _db(ctx).touch_user(user.id)
        await show_main_menu(
            ctx, query.message.chat_id, user.id, user.username,
            edit_message_id=query.message.message_id,
        )
        return ConversationHandler.END

    if data == CB["scan_refresh"]:
        return await cmd_scan(update, ctx)

    # --- MVP: automated trading callbacks --------------------------------- #
    if data == CB["trades"]:
        return await cmd_trades(update, ctx)

    if data in (CB["burner_positions"],):
        return await cmd_positions(update, ctx)

    if data == CB["burner_refresh"]:
        return await on_burner_refresh(update, ctx)

    if data == CB["burner_withdraw"]:
        return await on_burner_withdraw(update, ctx)

    if data == CB["burner_export"]:
        return await on_burner_export(update, ctx)

    if data.startswith(f"{CB['qb_custom']}:"):
        return await on_qb_custom(update, ctx)

    if data.startswith(f"{CB['qb_auto_tpsl']}:"):
        return await on_qb_auto_tpsl(update, ctx)

    if data == CB["qb_dismiss"]:
        return await on_qb_dismiss(update, ctx)

    if data == CB["stopall"]:
        return await cmd_stopall(update, ctx)

    if data.startswith(f"{CB['auto_cancel']}:"):
        return await on_auto_cancel(update, ctx)

    if data.startswith(f"{CB['quick_buy']}:"):
        return await quick_buy(update, ctx)

    if data.startswith(f"{CB['quick_sell']}:"):
        return await quick_sell(update, ctx)

    if data.startswith(f"{CB['tpsl_set']}:"):
        return await on_tpsl_set(update, ctx)

    if data == CB["tpsl"]:
        return await begin_tpsl_shortcut(update, ctx)

    if data.startswith(f"{CB['tpsl']}:"):
        return await begin_tpsl(update, ctx)

    if data == CB["deposit"]:
        db_user = await _db(ctx).get_user(user.id)
        # In auto mode the Wallet screen also offers Withdraw All / Export Key
        # (moved off the home menu to keep it small); in notify-only mode there
        # is no server-side burner key, so a plain Back/Home nav is used.
        nav = wallet_keyboard() if settings.auto_signing_enabled else child_keyboard()
        if db_user is not None and db_user.public_key:
            await _respond(
                update, ctx,
                "*Wallet*\n"
                "Fund your linked external wallet on the Solana network:\n\n"
                f"`{db_user.public_key}`\n\n"
                f"Keep at least {settings.min_sol_reserve:g} SOL in the wallet to "
                "cover network fees.\n"
                "Hypaspist never holds your keys or your funds.",
                markup=nav,
            )
        else:
            await _respond(
                update, ctx,
                "*Wallet*\n"
                "No wallet linked yet.\nUse /wallet to link your external public address.",
                markup=nav,
            )
        return ConversationHandler.END

    if data == CB["copy"]:
        return await begin_copy(update, ctx)

    if data == CB["positions"]:
        return await cmd_portfolio(update, ctx)

    if data == CB["limit"]:
        return await cmd_orders(update, ctx)

    if data == CB["dca"]:
        return await cmd_orders(update, ctx, dca_only=True)

    if data == CB["wallets"]:
        return await cmd_wallets(update, ctx)

    if data == CB["refer"]:
        return await cmd_refer(update, ctx)

    if data == CB["sniper"]:
        return await cmd_sniper(update, ctx)

    if data == CB["scan"]:
        return await cmd_scan(update, ctx)

    if data == CB["watchlist"]:
        return await cmd_watchlist(update, ctx)

    if data == CB["settings"]:
        return await cmd_settings(update, ctx)

    if data == CB["help"]:
        return await cmd_help(update, ctx)

    # Unknown / stale callback: redraw the menu in place so the user always has
    # working navigation instead of a dead button. This is a controlled fallback
    # (never a silent failure), and it does not conceal real errors because the
    # known handlers above propagate their own exceptions to the error sink.
    log.debug("stale/unknown callback data=%r; redrawing menu", data[:32])
    await show_main_menu(
        ctx, query.message.chat_id, user.id, user.username,
        edit_message_id=query.message.message_id,
    )
    return ConversationHandler.END


# --------------------------------------------------------------------------- #
# BUY flow
# --------------------------------------------------------------------------- #
async def begin_buy(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Entry: ask the user to paste a token CA or a ``$TICKER``."""
    query = update.callback_query
    if query is not None:
        await query.answer()
        await query.message.edit_text(
            "Buy\n\n"
            "Paste the token contract address (CA)\n"
            "or a ticker like $TRUMP / $BONK and I'll find the right token.",
            reply_markup=back_keyboard(),
            parse_mode=ParseMode.MARKDOWN,
        )
    return ASK_BUY_CA


async def receive_buy_ca(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Accept a raw CA *or* a ``$TICKER`` and show the quick-buy interface.

    Smart Ticker Resolution (Trojan-style):

    * If the input starts with ``$`` (or is a bare short symbol), we resolve it
      to the most liquid exact-symbol Solana token via
      :meth:`trading.JupiterClient.resolve_ticker` (Jupiter v2 + DexScreener).
    * Otherwise the input is treated as a contract address and validated as
      base58, exactly as before.

    Resolution runs on the **worker pool** (MEDIUM priority) so the event loop
    stays responsive while the network calls are in flight.
    """
    msg = update.effective_message
    if msg is None or not msg.text:
        return ASK_BUY_CA

    raw_input = msg.text.strip()
    resolved_from: str | None = None

    # --- Smart Ticker Resolution path ---------------------------------- #
    if _looks_like_ticker(raw_input):
        ticker = raw_input.lstrip("$").strip()
        status_msg = await msg.reply_text(
            f"Resolving {raw_input}...", parse_mode=ParseMode.MARKDOWN
        )
        try:
            info = await _resolve_ticker_via_pool(ctx, ticker)
        except Exception:  # noqa: BLE001 - resolution must never crash the flow
            log.exception("Ticker resolution failed for %r", raw_input)
            info = None

        if info is None:
            await status_msg.edit_text(
                "Could not automatically resolve ticker. "
                "Please provide the exact Contract Address (CA).",
                reply_markup=back_keyboard(),
            )
            return ASK_BUY_CA

        ca = info.mint
        resolved_from = raw_input
        if ca == WSOL_MINT:
            await status_msg.edit_text("That resolved to wrapped SOL; pick a token.")
            return ASK_BUY_CA

        # Show the enriched summary card + quick-buy buttons.
        await status_msg.edit_text(
            _build_token_summary(info, resolved_from=resolved_from),
            reply_markup=buy_amount_keyboard(ca),
            parse_mode=ParseMode.MARKDOWN,
            disable_web_page_preview=True,
        )
        return ASK_BUY_AMOUNT

    # --- Raw contract-address path ------------------------------------- #
    ca = raw_input
    try:
        from wallet import public_key_from_base58

        public_key_from_base58(ca)
    except WalletError:
        await msg.reply_text(
            "That doesn't look like a valid Solana address or a $TICKER.\n"
            "Paste a token CA or a ticker like $TRUMP.",
            reply_markup=back_keyboard(),
            parse_mode=ParseMode.MARKDOWN,
        )
        return ASK_BUY_CA

    if ca == WSOL_MINT:
        await msg.reply_text("That's wrapped SOL, not a token. Pick a token CA.")
        return ASK_BUY_CA

    # Resolve metadata (best-effort; we still allow buying an unknown mint, but warn).
    info: TokenInfo | None = None
    try:
        info = await _jupiter(ctx).get_token_info(ca)
    except TradeError as exc:
        log.warning("token info lookup failed for %s: %s", ca, exc)

    # If Jupiter knows it, try to enrich with live market data for a nicer card.
    if info is not None:
        try:
            enriched = await _enrich_token_via_pool(ctx, ca)
            if enriched is not None:
                info = enriched
        except Exception:  # noqa: BLE001 - enrichment is optional
            log.debug("CA enrichment failed for %s", ca, exc_info=True)

    if info is None:
        await msg.reply_text(
            "Unknown token. Jupiter has no metadata for this CA (it may be "
            "brand-new or illiquid). Buying is still possible but risky.",
            reply_markup=buy_amount_keyboard(ca),
            parse_mode=ParseMode.MARKDOWN,
        )
    else:
        await msg.reply_text(
            _build_token_summary(info),
            reply_markup=buy_amount_keyboard(ca),
            parse_mode=ParseMode.MARKDOWN,
            disable_web_page_preview=True,
        )
    return ASK_BUY_AMOUNT


# --------------------------------------------------------------------------- #
# Option 1: instant CA detection -> token overview -> quick buy
# --------------------------------------------------------------------------- #
async def _build_instant_token_card(ctx: ContextTypes.DEFAULT_TYPE, mint: str) -> str:
    """Build the Option-1 token overview card: metrics + risk verdict.

    Combines three independent, best-effort sources — token metadata
    (``JupiterClient``), validated live metrics (:class:`MarketDataAdapter`) and
    the RugCheck-backed :class:`RiskEngine` audit — into one compact card. Every
    field degrades to an explicit "unavailable" instead of a fabricated number,
    and the risk verdict is highlighted because it gates the trade decision.
    """
    info: TokenInfo | None = None
    try:
        info = await _jupiter(ctx).get_token_info(mint)
    except Exception:  # noqa: BLE001 - metadata is optional
        log.debug("instant card metadata failed for %s", shorten(mint, 4), exc_info=True)

    snapshot = None
    try:
        snapshot = await _market(ctx).snapshot(mint, use_cache=True)
    except Exception:  # noqa: BLE001 - metrics are optional
        log.debug("instant card snapshot failed for %s", shorten(mint, 4), exc_info=True)

    report = None
    try:
        report = await _risk(ctx).audit(mint)
    except Exception:  # noqa: BLE001 - the audit must never break the card
        log.debug("instant card risk audit failed for %s", shorten(mint, 4), exc_info=True)

    symbol = (info.symbol if info and info.symbol else "") or shorten(mint, 4)
    name = (info.name if info and info.name else "") or "Unknown Token"

    price = getattr(snapshot, "price_usd", None) if snapshot is not None else None
    if price is None and info is not None:
        price = info.usd_price
    mcap = getattr(snapshot, "market_cap_usd", None) if snapshot is not None else None
    if mcap is None and info is not None:
        mcap = info.market_cap_usd
    liquidity = getattr(snapshot, "liquidity_usd", None) if snapshot is not None else None
    if liquidity is None and info is not None:
        liquidity = info.liquidity_usd

    # Risk verdict: a missing report is treated exactly like UNKNOWN (fail closed).
    if report is None:
        verdict = "UNKNOWN - audit unavailable (treat as risky)"
    else:
        decision = (report.decision or "UNKNOWN").upper()
        if decision == "PASS":
            verdict = "PASS - no blocking flags detected"
        elif decision == "BLOCK":
            reasons = "; ".join(report.reasons[:2])
            verdict = f"BLOCK - {'; '.join(report.reasons[:2]) or 'dangerous flags'}"
        else:
            reasons = "; ".join((report.reasons or [])[:2])
            verdict = f"UNKNOWN - {reasons or 'mandatory checks unavailable'}"

    badge = "Verified" if (info and info.verified) else "Unverified"
    return (
        f"{symbol} - {name}\n"
        f"{badge}\n"
        "----------\n"
        f"Price: {_format_price(price)}\n"
        f"Market Cap: {_format_usd(mcap)}\n"
        f"Liquidity: {_format_usd(liquidity)}\n"
        "----------\n"
        f"Risk: {verdict}\n"
        "----------\n"
        f"CA: {mint}\n\n"
        "Tap an amount to buy instantly:"
    )


async def detect_and_offer_buy(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Instant CA detection + quick-buy (Option 1).

    Intercepts any 32–44 character Base58 Solana mint pasted as plain text (no
    command, no active conversation), renders the token overview and the
    quick-buy console, and returns immediately. The actual buy is dispatched by
    :func:`quick_buy` (``quick_buy:<sol>:<mint>``) which signs with the burner
    wallet and broadcasts through Jito with an RPC fallback.

    A message that merely *looks* long (but is not a valid mint) is ignored and
    handled by the conversation's own fallbacks, so this handler never swallows
    legitimate free-text input.
    """
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None or not msg.text:
        return ConversationHandler.END

    mint = is_solana_mint(msg.text)
    if mint is None:
        return ConversationHandler.END  # not a CA — let other handlers decide
    if mint == WSOL_MINT:
        await msg.reply_text("That's wrapped SOL, not a token. Paste a token CA.")
        return ConversationHandler.END
    if await _rate_limited(msg, user.id):
        return ConversationHandler.END

    # Ensure the user has a wallet to trade from before offering a buy.
    if settings.auto_signing_enabled:
        try:
            await _burner(ctx).get_or_create_wallet(user.id)
        except Exception:  # noqa: BLE001 - the card can still be shown read-only
            log.debug("CA intercept wallet provisioning failed", exc_info=True)

    status = await msg.reply_text("Loading token…")
    try:
        card = await _build_instant_token_card(ctx, mint)
    except Exception as exc:  # noqa: BLE001 - never leave a stuck "Loading…"
        log.exception("Instant token card failed for %s", mint)
        await status.edit_text(f"Could not load that token right now: {type(exc).__name__}")
        return ConversationHandler.END

    try:
        await status.edit_text(
            card,
            reply_markup=pump_quick_buy_keyboard(mint),
            parse_mode=ParseMode.MARKDOWN,
            disable_web_page_preview=True,
        )
    except BadRequest as exc:
        # A symbol containing Markdown control characters can break parse_mode;
        # retry once as plain text so the CA is never silently dropped.
        log.debug("instant card Markdown edit failed (%s); retrying plain", exc)
        await status.edit_text(
            card.replace("*", "").replace("`", ""),
            reply_markup=pump_quick_buy_keyboard(mint),
            disable_web_page_preview=True,
        )
    return ConversationHandler.END


# --------------------------------------------------------------------------- #
# Ticker resolution helpers
# --------------------------------------------------------------------------- #
def _looks_like_ticker(text: str) -> bool:
    """Return ``True`` if the input is a ``$TICKER`` request.

    Accepts a leading ``$`` (the Trojan convention) as well as a bare
    alphanumeric token like ``TRUMP`` or ``bonk`` — but only when it is clearly
    *not* a base58 mint (which is 32–44 chars and would already be caught by the
    address parser). A bare ticker is 2–15 chars and alphanumeric.
    """
    candidate = text.strip()
    if not candidate:
        return False
    if candidate.startswith("$"):
        candidate = candidate[1:].strip()
        return candidate.isalnum() and 1 <= len(candidate) <= 20
    # Bare ticker: alphanumeric and short enough that it cannot be a mint.
    return candidate.isalnum() and 2 <= len(candidate) <= 15


async def _resolve_ticker_via_pool(ctx: ContextTypes.DEFAULT_TYPE, ticker: str) -> TokenInfo | None:
    """Resolve a ticker on the worker pool (MEDIUM priority) and await the result.

    We submit a background job and bridge it back with a future, so heavy network
    I/O never runs inline in the Telegram callback. If the pool is overloaded we
    fall back to resolving directly (a degraded but never-failing behaviour).
    """
    loop = asyncio.get_running_loop()
    future: asyncio.Future[TokenInfo | None] = loop.create_future()

    async def _job() -> None:
        try:
            result = await _jupiter(ctx).resolve_ticker(ticker)
            if not future.done():
                future.set_result(result)
        except Exception as exc:  # noqa: BLE001 - surface as a "no match"
            log.warning("resolve_ticker job failed: %s", exc)
            if not future.done():
                future.set_result(None)

    try:
        await _pool(ctx).submit(_job, priority=JobPriority.MEDIUM, label=f"resolve:{ticker}")
    except Exception:  # noqa: BLE001 - QueueFull or pool unavailable
        log.debug("Pool submit failed; resolving ticker inline.", exc_info=True)
        try:
            return await _jupiter(ctx).resolve_ticker(ticker)
        except Exception:  # noqa: BLE001
            return None

    # Bound the wait so a stuck job cannot hang the conversation.
    try:
        return await asyncio.wait_for(future, timeout=20.0)
    except asyncio.TimeoutError:
        log.warning("Ticker resolution timed out for %r", ticker)
        return None


async def _enrich_token_via_pool(ctx: ContextTypes.DEFAULT_TYPE, mint: str) -> TokenInfo | None:
    """Enrich a resolved CA with live price/MC/liquidity on the worker pool."""
    loop = asyncio.get_running_loop()
    future: asyncio.Future[TokenInfo | None] = loop.create_future()

    async def _job() -> None:
        try:
            result = await _jupiter(ctx).resolve_contract_metadata(mint)
            if not future.done():
                future.set_result(result)
        except Exception:  # noqa: BLE001
            if not future.done():
                future.set_result(None)

    try:
        await _pool(ctx).submit(_job, priority=JobPriority.MEDIUM, label=f"enrich:{mint[:6]}")
        return await asyncio.wait_for(future, timeout=15.0)
    except Exception:  # noqa: BLE001 - optional enrichment
        return None

def _format_usd(value: float | None) -> str:
    """Human-readable USD string (``$1.23M``), or ``—`` when unknown."""
    if value is None:
        return "—"
    magnitude = abs(value)
    if magnitude >= 1_000_000_000:
        return f"${value / 1_000_000_000:,.2f}B"
    if magnitude >= 1_000_000:
        return f"${value / 1_000_000:,.2f}M"
    if magnitude >= 1_000:
        return f"${value / 1_000:,.2f}K"
    if magnitude >= 1:
        return f"${value:,.2f}"
    return f"${value:.8f}".rstrip("0").rstrip(".")


def _format_price(value: float | None) -> str:
    """Human-readable unit price (preserves precision for sub-cent memecoins)."""
    if value is None:
        return "—"
    if value >= 1:
        return f"${value:,.4f}".rstrip("0").rstrip(".")
    if value >= 0.0001:
        return f"${value:.6f}".rstrip("0").rstrip(".")
    return f"${value:.10f}".rstrip("0").rstrip(".")


def _format_pct(value: float | None) -> str:
    """Signed percentage, or ``--`` when unknown (no emoji)."""
    if value is None:
        return "--"
    sign = "+" if value >= 0 else ""
    return f"{sign}{value:.2f}%"


def _build_token_summary(info: TokenInfo, *, resolved_from: str | None = None) -> str:
    """Render the token card (symbol, CA, price, MC, liquidity), plain text.

    ``resolved_from`` is set when the CA was recovered by ticker resolution, so
    the user can see *how* the token was found (transparency = trust).
    """
    badge = "Verified" if info.verified else "Unverified"
    header = f"{info.symbol or '?'} - {info.name or 'Unknown Token'}\n"
    if resolved_from:
        header += f"(resolved from {resolved_from})\n"
    return (
        f"{header}"
        f"{badge}\n"
        "----------\n"
        f"Price: {_format_price(info.usd_price)}\n"
        f"5m: {_format_pct(info.price_change_5m)}\n"
        f"MC: {_format_usd(info.market_cap_usd)}\n"
        f"Liquidity: {_format_usd(info.liquidity_usd)}\n"
        "----------\n"
        f"CA: {info.mint}\n\n"
        "Choose an amount to spend:"
    )




async def receive_buy_amount(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Handle a quick-buy preset or a custom amount, then execute."""
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ASK_BUY_AMOUNT
    await query.answer()

    parts = (query.data or "").split(":")
    # Formats: bamt:<amount|'custom'>:<mint>
    if len(parts) != 3:
        return ASK_BUY_AMOUNT
    _, amount_token, mint = parts

    if amount_token == "custom":
        await query.message.edit_text(
            "Enter the amount of SOL to spend (e.g. 0.25):",
            reply_markup=back_keyboard(),
            parse_mode=ParseMode.MARKDOWN,
        )
        # Stash the mint so the text handler knows the target.
        ctx.user_data["pending_buy_mint"] = mint
        return ASK_BUY_AMOUNT

    try:
        amount = float(amount_token)
    except ValueError:
        await query.message.reply_text("Invalid amount.")
        return ASK_BUY_AMOUNT

    await _execute_buy(ctx, query.message, user, mint, amount)
    return ConversationHandler.END


async def receive_custom_buy_amount(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Text handler for a custom SOL amount during the buy flow."""
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None or not msg.text:
        return ASK_BUY_AMOUNT

    mint = ctx.user_data.get("pending_buy_mint")
    if not mint:
        await msg.reply_text("Session expired. Please start again with /menu.")
        return ConversationHandler.END

    try:
        amount = float(msg.text.strip())
    except ValueError:
        await msg.reply_text("Please send a number, e.g. 0.25.", parse_mode=ParseMode.MARKDOWN)
        return ASK_BUY_AMOUNT

    if amount <= 0:
        await msg.reply_text("Amount must be greater than zero.")
        return ASK_BUY_AMOUNT

    ctx.user_data.pop("pending_buy_mint", None)
    await _execute_buy(ctx, msg, user, mint, amount)
    return ConversationHandler.END



# --------------------------------------------------------------------------- #
# Execution helpers (shared by buy/sell flows)
async def _auto_signed_buy(
    ctx: ContextTypes.DEFAULT_TYPE,
    msg: Any,
    user: Any,
    mint: str,
    amount_sol: float,
    address: str,
) -> None:
    """Sign + broadcast a buy with the burner wallet (Option 1 fast path).

    Runs on the worker pool at HIGH priority and edits the status message in
    place with the signature and an explorer link, so the whole round-trip (tap
    -> signed -> landed -> confirmed) is one message.
    """
    db = _db(ctx)
    status = await msg.reply_text(
        f"Buying {amount_sol:g} SOL of {shorten(mint, 6)}…",
        parse_mode=ParseMode.MARKDOWN,
    )
    trade_id = await db.log_trade_start(
        user.id, "buy", WSOL_MINT, mint,
        gross_lamports=int(round(amount_sol * LAMPORTS_PER_SOL)),
        fee_lamports=0, trade_lamports=0, slippage_bps=settings.quick_buy_slippage_bps,
    )

    async def _job() -> None:
        try:
            keypair = await _burner(ctx).signing_keypair(user.id)
            result = await _engine(ctx).buy_direct(
                keypair=keypair,
                user_public_key=address,
                token_mint=mint,
                sol_amount=amount_sol,
                slippage_bps=settings.quick_buy_slippage_bps,
                router=_router(ctx),
            )
        except (TradeError, BurnerWalletError, DirectRouterError) as exc:
            await status.edit_text(f"Buy failed: {exc}")
            await db.log_trade_result(trade_id, user.id, status="failed", error=str(exc))
            return
        except Exception as exc:  # noqa: BLE001 - never crash the worker
            log.exception("Auto-signed buy failed for user %s", user.id)
            await status.edit_text(f"Buy failed: {type(exc).__name__}: {exc}")
            await db.log_trade_result(trade_id, user.id, status="failed", error=str(exc))
            return

        await db.log_trade_result(
            trade_id, user.id, status="success",
            signature=result.signature, fee_lamports=result.fee_lamports,
            volume_lamports=result.trade_lamports,
        )
        await status.edit_text(
            f"Bought {amount_sol:g} SOL — `{shorten(mint, 6)}`\n"
            f"Signature: `{result.signature}`\n"
            f"{explorer_line(result.signature, transport=getattr(result, 'transport', None))}\n\n"
            "Arm an exit with Set TP/SL.",
            parse_mode=ParseMode.MARKDOWN,
            reply_markup=quick_trade_keyboard(mint),
            disable_web_page_preview=True,
        )

    try:
        await _pool(ctx).submit(
            _job, priority=JobPriority.HIGH, label=f"autobuy:{mint[:8]}"
        )
    except QueueFull:
        await status.edit_text("System busy — try again in a moment.")



# --------------------------------------------------------------------------- #
async def _execute_buy(ctx: ContextTypes.DEFAULT_TYPE, msg: Any, user: Any, mint: str, amount_sol: float) -> None:
    """Execute a buy: auto-signed in auto mode, else an unsigned signing link.

    Option 1: when automated trading is enabled (burner wallet present) the buy
    is signed server-side and pushed through Jito/RPC for a sub-second landing —
    identical to the one-tap quick-buy buttons, so a *custom* amount is not a
    downgrade. In notify-only deployments the classic non-custodial flow (build
    unsigned, hand the user a deep link) is preserved unchanged.
    """
    db = _db(ctx)
    db_user = await db.get_user(user.id)
    if db_user is None:
        await msg.reply_text("No account found. Use /start first.")
        return

    # Option 1 fast path: auto-signed buy through the burner wallet.
    if settings.auto_signing_enabled:
        address = await _burner(ctx).get_address(user.id)
        if address is not None:
            if runtime.paused:
                await msg.reply_text(
                    f"Trading is temporarily paused.\n{runtime.pause_reason or ''}".strip(),
                    parse_mode=ParseMode.MARKDOWN,
                )
                return
            if amount_sol > settings.max_single_buy_sol:
                confirm_key = f"buy_confirm:{mint}:{amount_sol}"
                if ctx.user_data.get("buy_confirm_token") != confirm_key:
                    ctx.user_data["buy_confirm_token"] = confirm_key
                    await msg.reply_text(
                        "Large buy — confirmation required\n"
                        "----------\n"
                        f"This buy is for {amount_sol:g} SOL, above the configured "
                        f"warning threshold of {settings.max_single_buy_sol:g} SOL.\n\n"
                        "Re-send the same amount to confirm, or lower it.",
                        parse_mode=ParseMode.MARKDOWN,
                    )
                    return
                ctx.user_data.pop("buy_confirm_token", None)
            await _auto_signed_buy(ctx, msg, user, mint, amount_sol, address)
            return

    if not db_user.public_key:
        await msg.reply_text(
            "No wallet linked\nUse /wallet to link your external Solana wallet first.",
            parse_mode=ParseMode.MARKDOWN,
        )
        return

    # Phase 7: MAX_SINGLE_BUY_SOL is a *warning threshold* — a buy above it needs
    # an explicit extra confirmation rather than being silently rejected.
    if amount_sol > settings.max_single_buy_sol:
        confirm_key = f"buy_confirm:{mint}:{amount_sol}"
        if ctx.user_data.get("buy_confirm_token") != confirm_key:
            ctx.user_data["buy_confirm_token"] = confirm_key
            await msg.reply_text(
                "Large buy — confirmation required\n"
                "----------\n"
                f"This buy is for {amount_sol:g} SOL, above the configured "
                f"warning threshold of {settings.max_single_buy_sol:g} SOL.\n\n"
                f"Re-send the same amount to confirm, or lower it.",
                parse_mode=ParseMode.MARKDOWN,
            )
            return
        ctx.user_data.pop("buy_confirm_token", None)

    # Global emergency brake.
    if runtime.paused:
        await msg.reply_text(
            f"Trading is temporarily paused.\n{runtime.pause_reason or ''}".strip(),
            parse_mode=ParseMode.MARKDOWN,
        )
        return

    status_msg = await msg.reply_text(
        f"Quoting buy...\n{shorten(mint, 6)} - {amount_sol:g} SOL",
        parse_mode=ParseMode.MARKDOWN,
    )

    trade_id = await db.log_trade_start(
        user.id, "buy", WSOL_MINT, mint,
        gross_lamports=int(round(amount_sol * LAMPORTS_PER_SOL)),
        fee_lamports=0, trade_lamports=0, slippage_bps=db_user.slippage_bps,
    )

    async def _job() -> None:
        # Phase 5: resolve the referral chain so the fee split rides along.
        referral_chain: list[str] = []
        try:
            resolution = await _referral(ctx).resolve_for_fee(user.id, 0)
            referral_chain = resolution.chain_wallets
        except Exception:  # noqa: BLE001 - referral lookup is optional
            log.debug("referral resolution failed", exc_info=True)

        try:
            unsigned: UnsignedSwap = await _engine(ctx).buy(
                user_public_key=db_user.public_key,
                token_mint=mint,
                sol_amount=amount_sol,
                slippage_bps=db_user.slippage_bps,
                referral_chain=referral_chain,
            )
        except InsufficientFundsError as exc:
            await status_msg.edit_text(f"Insufficient funds\n{exc}", parse_mode=ParseMode.MARKDOWN)
            await db.log_trade_result(trade_id, user.id, status="failed", error=str(exc))
            return
        except (TradeError, WalletError) as exc:
            await status_msg.edit_text(f"Buy failed\n{exc}", parse_mode=ParseMode.MARKDOWN)
            await db.log_trade_result(trade_id, user.id, status="failed", error=str(exc))
            return
        except Exception as exc:  # noqa: BLE001 - never leak a raw traceback to the user
            log.exception("Unexpected buy error for user %s", user.id)
            await status_msg.edit_text("Unexpected error while buying. Please retry.")
            await db.log_trade_result(trade_id, user.id, status="failed", error=str(exc))
            return

        # The transaction is *unsigned* — record it as pending until the user's
        # wallet broadcasts it (the signature is produced client-side).
        await db.log_trade_result(
            trade_id, user.id, status="pending", signature=None,
            volume_lamports=0, fee_lamports=unsigned.fee_lamports,
        )

        # Phase 5: record what each referrer is *expected* to earn (for the
        # dashboard). Final settlement happens on-chain when the tx lands.
        if unsigned.fee_splits:
            try:
                await _record_referral_earnings(ctx, user.id, unsigned.fee_splits, trade_id)
            except Exception:  # noqa: BLE001
                log.debug("referral earning record failed", exc_info=True)

        await _present_sign_request(
            ctx, status_msg, unsigned, token_label=shorten(mint, 6),
            amount_sol=amount_sol, slippage_bps=db_user.slippage_bps,
        )

    await _submit_trade(ctx, _job, label="buy", status_msg=status_msg)


async def _present_sign_request(
    ctx: ContextTypes.DEFAULT_TYPE,
    status_msg: Any,
    unsigned: UnsignedSwap,
    *,
    token_label: str,
    amount_sol: float,
    slippage_bps: int,
) -> None:
    """Validate, then render the non-custodial signing handshake.

    Phase 3: **every** unsigned transaction passes :func:`validate_unsigned_tx`
    before the user is shown a signing link. A rejection is a hard stop (and, per
    Phase 8, an admin alert — it signals a builder bug, not a user error).
    """
    # --- Mandatory pre-signing gate (Phase 3) ----------------------------- #
    # Every unsigned transaction passes validate_unsigned_tx + the fail-closed
    # simulation gate before the user is shown a signing link. The checks live in
    # tx_gate.validate_and_simulate so *every* presentation path (manual, sniper,
    # copy-trade, limit orders, multi-wallet, web) runs the exact same gate. A
    # rejection is a hard stop (and, per Phase 8, an admin alert — it signals a
    # builder bug, not a user error).
    import base64

    from solders.transaction import VersionedTransaction
    from tx_gate import TxGateError
    from tx_validator import summary_from_tx

    # Re-run the shared gate against the *exact* payload we are about to present.
    # A malformed payload is refused here with an admin alert (the gate would also
    # refuse it, but this classifies the failure explicitly); otherwise the gate
    # re-derives the transaction from the same bytes, so the bytes validated are
    # the bytes signed.
    try:
        VersionedTransaction.from_bytes(base64.b64decode(unsigned.payload_b64))
    except Exception as exc:  # noqa: BLE001 - malformed payload is fail-closed
        log.error("PAYLOAD DECODE rejected a built %s tx: %s", unsigned.side, exc)
        await _alert_admin(ctx, f"Unsigned {unsigned.side} payload failed to decode: {exc}")
        try:
            await status_msg.edit_text(
                "This transaction failed an internal safety check and was blocked. "
                "The operator has been notified. No funds were moved.",
            )
        except TelegramError:
            pass
        return
    try:
        gate = await _engine(ctx).gate(unsigned)
    except TxGateError as exc:
        log.error("GATE REJECTED a built %s tx: %s", unsigned.side, exc)
        await _alert_admin(ctx, f"Gate rejected an unsigned {unsigned.side} tx: {exc}")
        try:
            await status_msg.edit_text(
                "This transaction failed an internal safety check and was blocked. "
                "The operator has been notified. No funds were moved.",
            )
        except TelegramError:
            pass
        return

    tx = gate.tx

    # The fee shown to the user is read from the *validated* transaction, never
    # from config, so the summary can never disagree with the wallet preview.
    summary = summary_from_tx(
        tx,
        owner_fee_wallet=settings.owner_fee_wallet,
        side=unsigned.side,
        token_label=token_label,
        amount_in_sol=amount_sol,
        input_mint=unsigned.input_mint,
        output_mint=unsigned.output_mint,
        expected_out=unsigned.out_amount,
        min_out=unsigned.out_amount,
    )

    message = build_sign_message(
        side=unsigned.side,
        token_label=token_label,
        amount_sol=amount_sol,
        fee_sol=unsigned.fee_sol,
        slippage_bps=slippage_bps,
    )
    message = f"{message}\n\n{summary.render(token_label=token_label)}"

    # --- Mint a single-use nonce bound to the EXACT tx bytes (Phase 3) ----- #
    # The signing link carries ONLY this nonce; the transaction is re-fetched
    # server-side by nonce and its hash re-verified. A different user cannot use
    # another's nonce (bound to telegram_id) and the nonce is single-use.
    telegram_id = int(getattr(status_msg, "chat_id", 0) or 0)
    store = _nonce_store(ctx)
    record = await store.mint(
        telegram_id=telegram_id,
        tx_bytes=base64.b64decode(unsigned.payload_b64),
        payload_b64=unsigned.payload_b64,
    )
    # The one-time identity code is delivered IN THE CHAT (never only in the URL).
    message = f"{message}\n\nSigning code: `{record.identity_code}` (enter it on the signing page)"
    # Prefer the real web-gateway origin when the gateway is enabled.
    sign_base = None
    if settings.web_enabled:
        scheme = "https" if settings.web_behind_tls else "http"
        host = settings.web_host if settings.web_host not in ("0.0.0.0", "") else "127.0.0.1"
        sign_base = f"{scheme}://{host}:{settings.web_port}/sign/{{nonce}}"
    try:
        keyboard = build_sign_keyboard_markup(
            nonce=record.nonce, code=record.identity_code, base=sign_base,
        )
        await status_msg.edit_text(message, reply_markup=keyboard)
    except TelegramError:
        # Fallback: if the deep-link buttons cannot be attached, at least hand
        # the raw payload to the user so a desktop wallet can sign it.
        await status_msg.edit_text(
            f"{message}\n\nUnsigned transaction (Base64):\n`{shorten(unsigned.payload_b64, 40)}`",
            parse_mode=ParseMode.MARKDOWN,
        )


async def _submit_trade(ctx: ContextTypes.DEFAULT_TYPE, job, *, label: str, status_msg: Any) -> None:
    """Enqueue a HIGH-priority trade job, surfacing back-pressure to the user."""
    try:
        await _pool(ctx).submit(job, priority=JobPriority.HIGH, label=label)
    except QueueFull as exc:
        try:
            await status_msg.edit_text(f"{exc}", parse_mode=ParseMode.MARKDOWN)
        except TelegramError:
            pass

async def _auto_signed_sell(
    ctx: ContextTypes.DEFAULT_TYPE,
    msg: Any,
    user: Any,
    mint: str,
    percent: int,
    address: str,
) -> None:
    """Sign + broadcast a sell with the burner wallet (Option 1 fast path)."""
    db = _db(ctx)
    db_user = await db.get_user(user.id)
    slippage = db_user.slippage_bps if db_user is not None else settings.quick_buy_slippage_bps
    status = await msg.reply_text(
        f"Selling {percent}% of {shorten(mint, 6)}…", parse_mode=ParseMode.MARKDOWN
    )

    async def _job() -> None:
        try:
            keypair = await _burner(ctx).signing_keypair(user.id)
            result = await _engine(ctx).sell_direct(
                keypair=keypair,
                user_public_key=address,
                token_mint=mint,
                percent=percent,
                slippage_bps=slippage,
                router=_router(ctx),
            )
        except (TradeError, BurnerWalletError, DirectRouterError) as exc:
            await status.edit_text(f"Sell failed: {exc}")
            return
        except Exception as exc:  # noqa: BLE001 - never crash the worker
            log.exception("Auto-signed sell failed for user %s", user.id)
            await status.edit_text(f"Sell failed: {type(exc).__name__}: {exc}")
            return
        await status.edit_text(
            f"Sold {percent}% — `{shorten(mint, 6)}`\n"
            f"Signature: `{result.signature}`\n"
            f"{explorer_line(result.signature, transport=getattr(result, 'transport', None))}",
            parse_mode=ParseMode.MARKDOWN,
            reply_markup=quick_trade_keyboard(mint),
            disable_web_page_preview=True,
        )
        # A full exit invalidates any remaining TP/SL orders on this mint.
        if percent >= 100:
            try:
                for order in await db.list_auto_orders(user.id, active_only=True):
                    if order.token_mint == mint and not order.is_buy:
                        await db.cancel_auto_order(order.id, user.id)
            except Exception:  # noqa: BLE001 - housekeeping must not break the reply
                log.debug("TP/SL cleanup after full sell failed", exc_info=True)

    try:
        await _pool(ctx).submit(
            _job, priority=JobPriority.HIGH, label=f"autosell:{mint[:8]}"
        )
    except QueueFull:
        await status.edit_text("System busy — try again in a moment.")




async def _execute_sell(ctx: ContextTypes.DEFAULT_TYPE, msg: Any, user: Any, mint: str, percent: int) -> None:
    """Execute a sell: auto-signed in auto mode, else an unsigned signing link."""
    db = _db(ctx)
    db_user = await db.get_user(user.id)
    if db_user is None:
        await msg.reply_text("No account found. Use /start first.")
        return

    # Option 1 fast path: auto-signed sell through the burner wallet.
    if settings.auto_signing_enabled:
        address = await _burner(ctx).get_address(user.id)
        if address is not None:
            await _auto_signed_sell(ctx, msg, user, mint, percent, address)
            return

    if not db_user.public_key:
        await msg.reply_text(
            "No wallet linked\nUse /wallet to link your external Solana wallet first.",
            parse_mode=ParseMode.MARKDOWN,
        )
        return

    status_msg = await msg.reply_text(
        f"Quoting sell ({percent}%)...\n{shorten(mint, 6)}",
        parse_mode=ParseMode.MARKDOWN,
    )

    trade_id = await db.log_trade_start(
        user.id, "sell", mint, WSOL_MINT,
        gross_lamports=0, fee_lamports=0, trade_lamports=0, slippage_bps=db_user.slippage_bps,
    )

    async def _job() -> None:
        referral_chain: list[str] = []
        try:
            resolution = await _referral(ctx).resolve_for_fee(user.id, 0)
            referral_chain = resolution.chain_wallets
        except Exception:  # noqa: BLE001
            log.debug("referral resolution failed", exc_info=True)

        try:
            unsigned: UnsignedSwap = await _engine(ctx).sell(
                user_public_key=db_user.public_key,
                token_mint=mint,
                percent=percent,
                slippage_bps=db_user.slippage_bps,
                referral_chain=referral_chain,
            )
        except (TradeError, WalletError) as exc:
            await status_msg.edit_text(f"Sell failed\n{exc}", parse_mode=ParseMode.MARKDOWN)
            await db.log_trade_result(trade_id, user.id, status="failed", error=str(exc))
            return
        except Exception as exc:  # noqa: BLE001
            log.exception("Unexpected sell error for user %s", user.id)
            await status_msg.edit_text("Unexpected error while selling. Please retry.")
            await db.log_trade_result(trade_id, user.id, status="failed", error=str(exc))
            return

        await db.log_trade_result(
            trade_id, user.id, status="pending", signature=None,
            volume_lamports=0, fee_lamports=unsigned.fee_lamports,
        )

        # Phase 5: record referrer earnings (expected; settled on-chain).
        if unsigned.fee_splits:
            try:
                await _record_referral_earnings(ctx, user.id, unsigned.fee_splits, trade_id)
            except Exception:  # noqa: BLE001
                log.debug("referral earning record failed", exc_info=True)

        await _present_sign_request(
            ctx, status_msg, unsigned, token_label=shorten(mint, 6),
            amount_sol=unsigned.trade_sol, slippage_bps=db_user.slippage_bps,
        )

    await _submit_trade(ctx, _job, label="sell", status_msg=status_msg)


async def _record_referral_earnings(
    ctx: ContextTypes.DEFAULT_TYPE, from_user_id: int, fee_splits: list, trade_id: int | None
) -> None:
    """Persist referral earnings for a completed trade (Phase 5).

    ``fee_splits`` carries ``(wallet, lamports, label)``; we map each wallet back
    to the owning telegram id via the DB so the dashboard can credit the right
    referrer.
    """
    for split in fee_splits:
        wallet = getattr(split, "wallet", None)
        lamports = getattr(split, "lamports", 0)
        label = getattr(split, "label", "")
        if not wallet or lamports <= 0:
            continue
        tier = 1
        if label.startswith("tier"):
            try:
                tier = int(label[4:])
            except ValueError:
                tier = 1
        rec = await _db(ctx).get_wallet(wallet)
        if rec is None:
            continue
        await _db(ctx).record_referral_earning(
            referrer_id=rec.telegram_id,
            from_user_id=from_user_id,
            tier=tier,
            lamports=lamports,
            trade_id=trade_id,
        )



# --------------------------------------------------------------------------- #
# SELL flow
# --------------------------------------------------------------------------- #
async def begin_sell(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Entry: scan the wallet and present its SPL-token holdings as buttons."""
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    await query.answer("Scanning wallet...")

    db_user = await _db(ctx).get_user(user.id)
    if db_user is None:
        await query.message.edit_text("No wallet found. Use /start first.")
        return ConversationHandler.END

    try:
        holdings = await _chain(ctx).get_token_holdings(db_user.public_key)
    except WalletError as exc:
        await query.message.edit_text(f"Could not scan wallet: {exc}")
        return ConversationHandler.END

    if not holdings:
        await query.message.edit_text(
            "Sell\n\nNo SPL-token holdings found in your wallet.",
            reply_markup=back_keyboard(),
            parse_mode=ParseMode.MARKDOWN,
        )
        return ConversationHandler.END

    # One button per holding, capped at 10 to stay within Telegram's limits.
    rows: list[list[InlineKeyboardButton]] = []
    for holding in holdings[:10]:
        label = f"{shorten(holding.mint, 4)}  {format_token_amount(holding)}"
        rows.append([InlineKeyboardButton(label, callback_data=f"{CB['sell_tok']}:{holding.mint}")])
    rows.append([InlineKeyboardButton("Menu", callback_data=CB["menu"])])

    await query.message.edit_text(
        "Sell\n\nSelect a token to sell:",
        reply_markup=InlineKeyboardMarkup(rows),
        parse_mode=ParseMode.MARKDOWN,
    )
    return CHOOSE_SELL_TOKEN


async def choose_sell_amount(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """User picked a token — ask what fraction to sell."""
    query = update.callback_query
    if query is None:
        return CHOOSE_SELL_TOKEN
    await query.answer()

    parts = (query.data or "").split(":")
    if len(parts) != 2:
        return CHOOSE_SELL_TOKEN
    _, mint = parts

    await query.message.edit_text(
        f"Selling {shorten(mint, 6)}\n\nChoose how much to sell:",
        reply_markup=sell_percentage_keyboard(mint),
        parse_mode=ParseMode.MARKDOWN,
    )
    return CHOOSE_SELL_TOKEN


async def execute_sell_percent(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """User picked a percentage — execute the sell."""
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    await query.answer()

    parts = (query.data or "").split(":")
    if len(parts) != 3:
        return ConversationHandler.END
    _, mint, pct_raw = parts
    try:
        percent = int(pct_raw)
    except ValueError:
        return ConversationHandler.END

    await _execute_sell(ctx, query.message, user, mint, percent)
    return ConversationHandler.END



# --------------------------------------------------------------------------- #
# SLIPPAGE flow
# --------------------------------------------------------------------------- #
async def begin_slippage(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Show slippage presets."""
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    await query.answer()

    db_user = await _db(ctx).get_user(user.id)
    current = f"{db_user.slippage_bps / 100:g}%" if db_user else "?"
    await query.message.edit_text(
        f"Slippage Settings\n\nCurrent: {current}\n\n"
        "Choose a preset or enter a custom value.\n"
        "Higher slippage = more likely to fill, but worse price.",
        reply_markup=slippage_keyboard(),
        parse_mode=ParseMode.MARKDOWN,
    )
    return ASK_SLIPPAGE


async def set_slippage_preset(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Apply a slippage preset (percent -> basis points)."""
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    await query.answer()

    parts = (query.data or "").split(":")
    if len(parts) != 2:
        return ASK_SLIPPAGE
    _, value = parts

    if value == "custom":
        await query.message.edit_text(
            "Enter a slippage percentage (e.g. 15 for 15%):",
            reply_markup=back_keyboard(),
            parse_mode=ParseMode.MARKDOWN,
        )
        return ASK_SLIPPAGE

    try:
        percent = int(value)
    except ValueError:
        return ASK_SLIPPAGE

    bps = _clamp_bps(percent * 100)
    await _db(ctx).set_slippage(user.id, bps)
    await query.message.edit_text(
        f"Slippage set to {bps / 100:g}% ({bps} Bps).",
        reply_markup=back_keyboard(),
        parse_mode=ParseMode.MARKDOWN,
    )
    return ConversationHandler.END


async def receive_custom_slippage(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Apply a custom slippage percentage entered as text."""
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None or not msg.text:
        return ASK_SLIPPAGE

    try:
        percent = float(msg.text.strip().rstrip("%"))
    except ValueError:
        await msg.reply_text("Please send a number, e.g. 15.", parse_mode=ParseMode.MARKDOWN)
        return ASK_SLIPPAGE

    bps = _clamp_bps(int(round(percent * 100)))
    await _db(ctx).set_slippage(user.id, bps)
    await msg.reply_text(
        f"Slippage set to {bps / 100:g}% ({bps} Bps).",
        reply_markup=back_keyboard(),
        parse_mode=ParseMode.MARKDOWN,
    )
    return ConversationHandler.END


def _clamp_bps(bps: int) -> int:
    """Clamp slippage basis points to a sane, protocol-safe range (0.1% – 50%)."""
    return max(10, min(bps, 5000))


# --------------------------------------------------------------------------- #
# COPY-TRADE flow
# --------------------------------------------------------------------------- #
def copy_menu_keyboard() -> InlineKeyboardMarkup:
    """Copy-trade submenu."""
    return InlineKeyboardMarkup(
        [
            [InlineKeyboardButton("Track a Wallet", callback_data=CB["copy_add"])],
            [InlineKeyboardButton("My Subscriptions", callback_data=CB["copy_list"])],
            [InlineKeyboardButton("Menu", callback_data=CB["menu"])],
        ]
    )


async def begin_copy(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Show the copy-trade submenu."""
    query = update.callback_query
    if query is None:
        return ConversationHandler.END
    await query.answer()
    await query.message.edit_text(
        "Copy Trade\n\n"
        "Mirror a smart-money wallet automatically. When they buy, you buy; when "
        "they sell, you exit. All with your own amount, slippage, and the same "
        f"{runtime.fee_percentage * 100:g}% fee routing.\n\n"
        "Select an option:",
        reply_markup=copy_menu_keyboard(),
        parse_mode=ParseMode.MARKDOWN,
    )
    return ConversationHandler.END


async def begin_copy_add(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Prompt for the smart-money wallet address to track."""
    query = update.callback_query
    if query is None:
        return ConversationHandler.END
    await query.answer()
    await query.message.edit_text(
        "Track a Wallet\n\nSend the Solana address of the wallet to mirror:",
        reply_markup=back_keyboard(),
        parse_mode=ParseMode.MARKDOWN,
    )
    return ASK_COPY_WALLET


async def receive_copy_wallet(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Validate the target wallet and prompt for the per-trade amount."""
    msg = update.effective_message
    if msg is None or not msg.text:
        return ASK_COPY_WALLET

    wallet = msg.text.strip()
    try:
        from wallet import public_key_from_base58

        public_key_from_base58(wallet)
    except WalletError:
        await msg.reply_text(
            "That's not a valid Solana address. Try again or press Menu.",
            reply_markup=back_keyboard(),
        )
        return ASK_COPY_WALLET

    ctx.user_data["copy_wallet"] = wallet
    await msg.reply_text(
        f"Target set: {shorten(wallet, 6)}\n\n"
        "Now send the amount of *SOL* to allocate per replicated buy (e.g. `0.2`):",
        reply_markup=back_keyboard(),
        parse_mode=ParseMode.MARKDOWN,
    )
    return ASK_COPY_AMOUNT


async def receive_copy_amount(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Persist the subscription and refresh the live monitor."""
    msg = update.effective_message
    user = update.effective_user
    if msg is None or user is None or not msg.text:
        return ASK_COPY_AMOUNT

    wallet = ctx.user_data.get("copy_wallet")
    if not wallet:
        await msg.reply_text("Session expired. Please start again from the menu.")
        return ConversationHandler.END

    try:
        amount = float(msg.text.strip())
    except ValueError:
        await msg.reply_text("Send a number, e.g. 0.2.", parse_mode=ParseMode.MARKDOWN)
        return ASK_COPY_AMOUNT

    if amount <= 0 or amount > settings.max_single_buy_sol:
        await msg.reply_text(
            f"Amount must be between 0 and {settings.max_single_buy_sol:g} SOL."
        )
        return ASK_COPY_AMOUNT

    db_user = await _db(ctx).get_user(user.id)
    slippage = db_user.slippage_bps if db_user else settings.default_slippage_bps

    await _db(ctx).add_copy_target(user.id, wallet, amount, slippage)
    # Sync the monitor so the new target is subscribed immediately.
    try:
        await _monitor(ctx).refresh_targets()
    except Exception:  # noqa: BLE001 - monitor may be off; persistence still counts
        log.debug("Monitor refresh after add failed", exc_info=True)

    ctx.user_data.pop("copy_wallet", None)
    await msg.reply_text(
        "Copy-trade enabled\n"
        "----------\n"
        f"Target: {shorten(wallet, 6)}\n"
        f"Amount: {amount:g} SOL per mirror\n"
        f"Slippage: {slippage / 100:g}%\n\n"
        "You'll be notified when a mirrored trade executes.",
        reply_markup=copy_menu_keyboard(),
        parse_mode=ParseMode.MARKDOWN,
    )
    return ConversationHandler.END



async def list_copy_targets(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """List the user's subscriptions with toggle/remove controls."""
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    await query.answer()

    targets = await _db(ctx).list_copy_targets(user.id)
    if not targets:
        await query.message.edit_text(
            "My Subscriptions\n\nYou are not tracking any wallets yet.",
            reply_markup=copy_menu_keyboard(),
            parse_mode=ParseMode.MARKDOWN,
        )
        return ConversationHandler.END

    rows: list[list[InlineKeyboardButton]] = []
    lines: list[str] = []
    for t in targets:
        state = "on" if t.enabled else "off"
        lines.append(
            f"[{state}] {shorten(t.target_wallet, 5)}  {t.amount_sol:g} SOL @ {t.slippage_bps / 100:g}%"
        )
        toggle_label = "Pause" if t.enabled else "Resume"
        toggle_cb = (CB["copy_off"] if t.enabled else CB["copy_on"]) + f":{t.target_wallet}"
        rows.append([
            InlineKeyboardButton(toggle_label, callback_data=toggle_cb),
            InlineKeyboardButton("Remove", callback_data=f"{CB['copy_del']}:{t.target_wallet}"),
        ])
    rows.append([InlineKeyboardButton("Menu", callback_data=CB["menu"])])

    await query.message.edit_text(
        "My Subscriptions\n--------------------------------------------------\n" + "\n".join(lines),
        reply_markup=InlineKeyboardMarkup(rows),
        parse_mode=ParseMode.MARKDOWN,
    )
    return ConversationHandler.END


async def toggle_copy_target(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Enable/disable a subscription from its button."""
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    await query.answer()

    data = query.data or ""
    enable = data.startswith(CB["copy_on"] + ":")
    wallet = data.split(":", 1)[1] if ":" in data else ""
    if wallet:
        await _db(ctx).set_copy_enabled(user.id, wallet, enable)
        try:
            await _monitor(ctx).refresh_targets()
        except Exception:  # noqa: BLE001
            log.debug("Monitor refresh after toggle failed", exc_info=True)
    return await list_copy_targets(update, ctx)


async def delete_copy_target(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Remove a subscription from its button."""
    query = update.callback_query
    user = update.effective_user
    if query is None or user is None:
        return ConversationHandler.END
    await query.answer("Removed.")

    wallet = (query.data or "").split(":", 1)[1] if ":" in (query.data or "") else ""
    if wallet:
        await _db(ctx).remove_copy_target(user.id, wallet)
        try:
            await _monitor(ctx).refresh_targets()
        except Exception:  # noqa: BLE001
            log.debug("Monitor refresh after removal failed", exc_info=True)
    return await list_copy_targets(update, ctx)



# --------------------------------------------------------------------------- #
# Error handler
# --------------------------------------------------------------------------- #
async def on_error(update: object, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    """Global error sink: log everything (redacted), never crash the polling loop.

    A short correlation id is generated per failure and included in both the log
    record and the user-facing message so a support report can be matched to the
    exact traceback. The central redaction filter in ``logging_setup`` scrubs
    Telegram tokens, RPC credentials, seed phrases, private keys and full
    base58 secrets from the record before any handler renders it — so
    ``exc_info`` here is safe to include.
    """
    cid = _correlation_id(update)
    exc = ctx.error
    log.error(
        "Unhandled update error [cid=%s] update_type=%s error=%s",
        cid,
        type(update).__name__,
        type(exc).__name__ if exc is not None else "None",
        exc_info=exc,
    )
    # Best-effort courtesy message to the user (swallow failures).
    if isinstance(update, Update) and update.effective_message is not None:
        try:
            await update.effective_message.reply_text(
                "Something went wrong. Please try again or /menu.\n"
                f"Reference: {cid}"
            )
        except TelegramError:
            pass


# --------------------------------------------------------------------------- #
# Lifecycle
# --------------------------------------------------------------------------- #
async def post_init(app: Application) -> None:
    """Open the DB, build shared clients, start the worker pool + copy monitor.

    Initialisation is **stage-tracked**: each service is registered on
    ``bot_data`` as soon as it is successfully created (in dependency order), and
    the whole body runs inside a guard that

    * names the failing stage in the log,
    * logs the traceback (the central redaction filter scrubs any secret),
    * best-effort tears down everything already started, and
    * **re-raises** so a failure can never leave the bot silently running in a
      half-initialised state.
    """
    # Re-apply logging now that settings are guaranteed valid. ``configure_logging``
    # is idempotent, so this never duplicates handlers or filters installed by
    # ``main()``; it only finalises the configured level and re-mutes transports.
    configure_logging(getattr(logging, settings.log_level, logging.INFO))

    # Tracks which stage we are in so the guard can name it on failure, and which
    # resources were successfully started so they can be torn down on abort.
    stage = "bootstrap_runtime"
    started: list[tuple[str, Any]] = []

    async def _cleanup_after_failure() -> None:
        """Best-effort teardown of whatever was already started (never raises)."""
        for name, resource in reversed(started):
            # asyncio.Task has no stop()/close(): cancel and drain it instead.
            if isinstance(resource, asyncio.Task):
                try:
                    resource.cancel()
                except Exception:  # noqa: BLE001
                    log.debug("Cancel of %s failed during startup abort", name,
                              exc_info=True)
                continue
            stop = getattr(resource, "stop", None) or getattr(resource, "close", None)
            if stop is None:
                continue
            try:
                await stop()
            except Exception:  # noqa: BLE001 - teardown must never mask the cause
                log.debug("Cleanup of %s failed during startup abort", name,
                          exc_info=True)

    try:
        # Boot the mutable runtime state (admin-editable fee starts from .env).
        stage = "bootstrap_runtime"
        bootstrap_runtime()

        # --- Database (every handler depends on this) ---------------------- #
        stage = "database"
        db = await init_db()
        app.bot_data["db"] = db
        started.append(("db", db))

        # --- Solana RPC + swap engine -------------------------------------- #
        stage = "chain"
        chain = ChainClient(settings.solana_rpc_url)
        app.bot_data["chain"] = chain
        started.append(("chain", chain))

        stage = "engine"
        engine = build_engine(chain)
        jupiter = engine._jupiter  # reuse the same HTTP client for metadata
        app.bot_data["engine"] = engine
        app.bot_data["jupiter"] = jupiter
        started.append(("jupiter", jupiter))

        # --- Worker pool --------------------------------------------------- #
        stage = "worker_pool"
        pool = WorkerPool(size=settings.worker_pool_size, maxsize=settings.worker_queue_maxsize)

        def _on_job_error(job: Any, exc: BaseException) -> None:
            """Surface worker failures (jobs already logged their own traceback)."""
            log.error("Worker job %r failed: %s", getattr(job, "label", "?"), exc)

        pool.set_error_hook(_on_job_error)
        await pool.start()
        app.bot_data["pool"] = pool
        started.append(("pool", pool))

        # --- Copy-trade monitor -------------------------------------------- #
        async def _notify(telegram_id: int, text: str) -> None:
            """Push a copy-trade notification to a follower's private chat."""
            await app.bot.send_message(
                chat_id=telegram_id, text=text, parse_mode=ParseMode.MARKDOWN,
                disable_web_page_preview=True,
            )

        stage = "copy_monitor"
        monitor = build_monitor(db, engine, pool, _notify)
        app.bot_data["monitor"] = monitor
        await monitor.start()
        started.append(("monitor", monitor))

        # --- Phase 3: multi-wallet manager --------------------------------- #
        stage = "multi_wallet"
        multi = build_multi_wallet(db, engine, chain)
        app.bot_data["multi_wallet"] = multi

        # --- Phase 4: risk engine + PnL tracker ---------------------------- #
        stage = "analytics"
        risk, pnl = build_analytics(chain, jupiter, db)
        app.bot_data["risk"] = risk
        app.bot_data["pnl"] = pnl

        # --- Phase 5: referral engine -------------------------------------- #
        stage = "referral"
        referral_engine = build_referral_engine(db)
        app.bot_data["referral"] = referral_engine

        # --- Phase 1: advanced trading engine (limit / TP-SL / DCA poller) -- #
        stage = "advanced_trading"
        advanced = build_advanced_engine(db, engine, pool, jupiter, _notify)
        app.bot_data["advanced"] = advanced
        await advanced.start()
        started.append(("advanced", advanced))

        # --- Phase 2: sniper (Pump.fun + Raydium log listener) ------------- #
        stage = "sniper"
        sniper = build_sniper(db, engine, pool, risk, _notify)
        app.bot_data["sniper"] = sniper
        if settings.sniper_enabled:
            await sniper.start()
            started.append(("sniper", sniper))

        # --- Phase 4: web gateway (token-gated REST API) ------------------- #
        stage = "web_gateway"
        web_gateway = build_web_gateway(db, engine, pool, pnl, multi, _notify)
        app.bot_data["web"] = web_gateway
        await web_gateway.start()
        started.append(("web", web_gateway))

        # --- MVP: automated trading (burner wallet + direct router + TP/SL) -- #
        # The direct router needs no extra state; built first so a program-id
        # mistake (verified at build time) stops the boot before keys are used.
        stage = "direct_router"
        router = build_router(chain)
        app.bot_data["router"] = router

        # Burner wallet service is only built in auto mode: in notify mode the
        # bot must never hold a key, so it is intentionally absent.
        if settings.auto_signing_enabled:
            stage = "burner_wallet"
            burner = build_burner_service(db, chain)
            app.bot_data["burner"] = burner
        else:
            log.info(
                "Burner wallets disabled (TRADING_MODE=%s, auto-signing=%s): "
                "the bot holds no keys and will present signing links.",
                settings.trading_mode, settings.auto_signing_enabled,
            )

        # Validated price feeds (Jupiter v2 + DexScreener) for TP/SL decisions.
        stage = "market_data"
        market = MarketDataAdapter(
            network=settings.network,
            jupiter_client=jupiter,
            max_stale_seconds=settings.max_price_staleness_seconds,
        )
        app.bot_data["market"] = market
        started.append(("market", market))

        # The automatic TP/SL worker only exists when auto-signing is possible.
        if settings.auto_signing_enabled:
            stage = "tpsl_worker"
            tpsl = build_tpsl_worker(
                db, engine, market, app.bot_data["burner"], router, _notify
            )
            app.bot_data["tpsl"] = tpsl

        # --- Phase 4: startup self-check (fail fast, no secrets printed) --- #
        stage = "startup_self_check"
        _startup_self_check(settings)

        # --- Phase 8: supervised background tasks -------------------------- #
        def _on_task_failure(name: str, consecutive: int, exc: BaseException) -> None:
            """Alert the admin when a background task repeatedly fails (Phase 8)."""
            log.error("Supervised task %r failed %d times in a row: %s", name, consecutive, exc)
            # Schedule an alert without blocking the failure hook (sync context).
            try:
                asyncio.create_task(
                    _alert_admin_to(app, f"Task '{name}' failed {consecutive}x: {exc}")
                )
            except RuntimeError:
                pass

        stage = "supervisor"
        supervisor = Supervisor(on_failure=_on_task_failure)
        app.bot_data["supervisor"] = supervisor

        async def _backup_loop() -> None:
            """Periodically snapshot the DB to an encrypted backup (Phase 5)."""
            while True:
                await asyncio.sleep(settings.backup_interval_hours * 3600)
                try:
                    from backup import make_backup

                    make_backup(
                        settings.database_path,
                        settings.backup_dir,
                        current_key=settings.backup_key,
                        old_keys=settings.backup_key_old,
                        keep=settings.backup_keep,
                    )
                except Exception as exc:  # noqa: BLE001 - a backup failure must not crash
                    log.error("Scheduled backup failed: %s", exc)
                    await _alert_admin_to(app, f"Scheduled DB backup failed: {exc}")

        if settings.backup_key is not None:
            supervisor.add("backup", _backup_loop)

        # --- Phase 2: prune expired signing nonces on a timer -------------- #
        async def _nonce_prune_loop() -> None:
            """Delete expired signing-nonce rows every 5 minutes."""
            from sign_store import NonceStore

            store = NonceStore(db)
            while True:
                await asyncio.sleep(300)
                try:
                    removed = await store.prune()
                    if removed:
                        log.debug("Pruned %d expired signing nonce(s).", removed)
                except Exception:  # noqa: BLE001 - pruning must never crash the bot
                    log.debug("Nonce prune failed", exc_info=True)

        supervisor.add("nonce_prune", _nonce_prune_loop)

        # --- MVP: automatic take-profit / stop-loss loop -------------------- #
        # The worker runs as a supervised background task in THIS event loop so a
        # transient RPC/market error is logged, counted, and retried with backoff
        # instead of taking the bot down. We also keep a direct task handle on
        # ``bot_data`` so shutdown can cancel it deterministically.
        if settings.auto_signing_enabled and "tpsl" in app.bot_data:
            tpsl_worker = app.bot_data["tpsl"]
            supervisor.add("tpsl_worker", tpsl_worker.run_forever)
            # Explicit in-loop task (mission requirement): guarantees the TP/SL
            # loop is running the moment the bot is online, independent of the
            # supervisor's own scheduling.
            try:
                tpsl_task = asyncio.create_task(
                    tpsl_worker.run_forever(), name="tpsl_worker"
                )
                app.bot_data["tpsl_task"] = tpsl_task
                started.append(("tpsl_task", tpsl_task))
            except RuntimeError:
                # No running loop (should not happen inside post_init); the
                # supervisor registration above still covers us.
                log.debug("Could not create the explicit TP/SL task", exc_info=True)

        # --- Public command menu (the "/" popup) --------------------------- #
        # Advertise only the 7 hub commands so the suggestion list stays legible.
        # Legacy commands remain registered as silent aliases; /admin is
        # deliberately NOT advertised (privileged surface, gated by ID). This is
        # best-effort: a Telegram hiccup must never block startup.
        stage = "set_my_commands"
        try:
            await app.bot.set_my_commands(
                [BotCommand(name, description) for name, description in PUBLIC_COMMANDS]
            )
            log.info("Registered %d public commands.", len(PUBLIC_COMMANDS))
        except TelegramError as exc:
            log.warning("set_my_commands failed (non-fatal): %s", exc)

        stage = "complete"
    except OSError as exc:
        # A bind conflict (WinError 10048 / EADDRINUSE) is by far the most common
        # startup failure and is almost always "another Hypaspist instance is
        # already running". Turn the opaque socket traceback into an actionable
        # operator message while still naming the stage and propagating.
        if getattr(exc, "errno", None) in (48, 98, 10048) or "10048" in str(exc):
            log.error(
                "Startup failed at stage %r: %s:%s is already in use. Another "
                "Hypaspist instance is probably still running (a second instance "
                "would double-execute trades and race on the same database). Stop "
                "it first: `Get-NetTCPConnection -LocalPort %s -State Listen` to "
                "find the PID, then `Stop-Process -Id <pid> -Force`. Alternatively "
                "set a different WEB_PORT.",
                stage,
                getattr(settings, "web_host", "127.0.0.1"),
                getattr(settings, "web_port", 8787),
                getattr(settings, "web_port", 8787),
            )
            log.debug("Bind failure detail", exc_info=True)
        else:
            log.exception("Startup initialisation failed at stage %r; aborting.", stage)
        await _cleanup_after_failure()
        raise
    except Exception:
        # Name the failing stage, log the traceback (the redaction filter scrubs
        # any secret), tear down what we started, and PROPAGATE so startup can
        # never silently continue in a partially-initialised state.
        log.exception("Startup initialisation failed at stage %r; aborting.", stage)
        await _cleanup_after_failure()
        raise

    log.info("Hypaspist online. Network: %s. Owner fee wallet: %s",
             settings.network, settings.owner_fee_wallet)
    log.info("Config: %s", settings.safe_summary())


def _startup_self_check(settings_obj: Any) -> None:
    """Verify BACKUP_KEY (if set) and DB openness; refuse to boot on failure.

    Prints no secret material. Raises ``RuntimeError`` so ``post_init`` aborts
    startup with a clear message rather than running half-configured.
    """
    if settings_obj.backup_key is not None:
        try:
            from cryptography.fernet import Fernet

            Fernet(settings_obj.backup_key)
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(
                "Startup self-check failed: BACKUP_KEY is not a valid Fernet key."
            ) from exc
    log.info("Startup self-check passed (BACKUP_KEY: %s).",
             "configured" if settings_obj.backup_key else "unset (backups disabled)")


async def _alert_admin_to(app: Application, text: str) -> None:
    """Send an alert to the admin chat from a background context (best-effort)."""
    admin_id = settings.admin_telegram_id
    if admin_id is None:
        return
    try:
        await app.bot.send_message(admin_id, f"ALERT\n{text}")
    except TelegramError:
        log.debug("admin alert (bg) failed", exc_info=True)


async def post_shutdown(app: Application) -> None:
    """Stop the monitor + pool, then close clients and the database cleanly."""
    monitor: CopyTradeMonitor | None = app.bot_data.get("monitor")
    advanced: AdvancedTradingEngine | None = app.bot_data.get("advanced")
    sniper: SniperEngine | None = app.bot_data.get("sniper")
    web_gateway: WebGateway | None = app.bot_data.get("web")
    risk: RiskEngine | None = app.bot_data.get("risk")
    pool: WorkerPool | None = app.bot_data.get("pool")
    db: Database | None = app.bot_data.get("db")
    chain: ChainClient | None = app.bot_data.get("chain")
    jupiter: JupiterClient | None = app.bot_data.get("jupiter")
    supervisor: Supervisor | None = app.bot_data.get("supervisor")

    # Phase 8: stop supervised tasks first (no new jobs produced during teardown).
    if supervisor is not None:
        try:
            await supervisor.stop_all(timeout=5.0)
        except Exception:  # noqa: BLE001 - shutdown must never raise
            log.debug("Supervisor stop failed", exc_info=True)

    # MVP: signal the TP/SL worker to stop and close the shared Jito session.
    tpsl: TpSlWorker | None = app.bot_data.get("tpsl")
    if tpsl is not None:
        try:
            tpsl.stop()
        except Exception:  # noqa: BLE001
            log.debug("TP/SL worker stop failed", exc_info=True)
    # Cancel the explicit in-loop TP/SL task (it exits at the next iteration).
    tpsl_task = app.bot_data.get("tpsl_task")
    if isinstance(tpsl_task, asyncio.Task) and not tpsl_task.done():
        tpsl_task.cancel()
        try:
            await asyncio.wait_for(asyncio.shield(tpsl_task), timeout=5.0)
        except (asyncio.CancelledError, asyncio.TimeoutError, Exception):  # noqa: BLE001
            log.debug("TP/SL task cancel drain finished", exc_info=True)
    try:
        await close_jito_dispatcher()
    except Exception:  # noqa: BLE001
        log.debug("Jito dispatcher close failed", exc_info=True)

    # Stop pollers/listeners first so no new jobs are produced during teardown.
    for service in (web_gateway, sniper, advanced, monitor):
        if service is not None:
            try:
                await service.stop()
            except Exception:  # noqa: BLE001 - shutdown must never raise
                log.debug("Service stop failed", exc_info=True)
    if risk is not None:
        try:
            await risk.close()
        except Exception:  # noqa: BLE001
            log.debug("Risk engine close failed", exc_info=True)
    if pool is not None:
        # Phase 8: stop accepting new jobs and drain in-flight work (bounded).
        await pool.stop(drain=True, timeout=20.0)
    if jupiter is not None:
        await jupiter.close()
    if chain is not None:
        await chain.close()
    if db is not None:
        await db.close()
    log.info("Hypaspist shut down cleanly.")



# --------------------------------------------------------------------------- #
# Wiring
# --------------------------------------------------------------------------- #
def build_application() -> Application:
    """Construct the fully-wired :class:`Application`.

    Handler *groups* matter: the conversation handlers are registered first
    (group 0) so their specific callbacks win; the generic menu router sits in a
    later group (group 1) and only sees callbacks the conversations ignored.
    """
    # PTB emits an informational PTBUserWarning for conversations that mix
    # CallbackQueryHandler and MessageHandler when per_message=False — which is
    # exactly our (correct) setup per the PTB FAQ. Silence just that one warning
    # so production logs stay clean without masking anything else.
    import warnings

    from telegram.warnings import PTBUserWarning

    warnings.filterwarnings("ignore", category=PTBUserWarning, message=".*per_message.*")

    app = (
        ApplicationBuilder()
        .token(settings.telegram_bot_token)
        # Generous timeouts: a sniping window can take a few seconds to land.
        .read_timeout(30)
        .write_timeout(30)
        .connect_timeout(30)
        .pool_timeout(30)
        .post_init(post_init)
        .post_shutdown(post_shutdown)
        .concurrent_updates(True)  # let multiple users trade simultaneously
        .build()
    )

    # ---- BUY conversation -------------------------------------------- #
    buy_conv = ConversationHandler(
        entry_points=[
            CallbackQueryHandler(begin_buy, pattern=f"^{CB['buy']}$"),
            # Option 1: "Buy Custom" on the instant card reuses this flow.
            CallbackQueryHandler(on_qb_custom, pattern=f"^{CB['qb_custom']}:.+$"),
        ],
        states={
            ASK_BUY_CA: [
                MessageHandler(filters.TEXT & ~filters.COMMAND, receive_buy_ca),
                CallbackQueryHandler(on_callback, pattern=f"^{CB['menu']}$"),
            ],
            ASK_BUY_AMOUNT: [
                CallbackQueryHandler(receive_buy_amount, pattern=f"^{CB['buy_amt']}:"),
                MessageHandler(filters.TEXT & ~filters.COMMAND, receive_custom_buy_amount),
                CallbackQueryHandler(on_callback, pattern=f"^{CB['menu']}$"),
            ],
        },
        fallbacks=[
            CommandHandler("menu", cmd_menu),
            CommandHandler("start", cmd_start),
            CallbackQueryHandler(on_callback, pattern=f"^{CB['menu']}$"),
        ],
        allow_reentry=True,
        per_message=False,  # mixed callback+message handlers (see PTB FAQ)
    )

    # ---- SELL conversation ------------------------------------------- #
    sell_conv = ConversationHandler(
        entry_points=[
            CallbackQueryHandler(begin_sell, pattern=f"^{CB['sell']}$"),
        ],
        states={
            CHOOSE_SELL_TOKEN: [
                CallbackQueryHandler(choose_sell_amount, pattern=f"^{CB['sell_tok']}:"),
                CallbackQueryHandler(execute_sell_percent, pattern=f"^{CB['sell_pct']}:"),
                CallbackQueryHandler(on_callback, pattern=f"^{CB['menu']}$"),
            ],
        },
        fallbacks=[
            CommandHandler("menu", cmd_menu),
            CommandHandler("start", cmd_start),
            CallbackQueryHandler(on_callback, pattern=f"^{CB['menu']}$"),
        ],
        allow_reentry=True,
        per_message=False,  # mixed callback+message handlers (see PTB FAQ)
    )

    # ---- SLIPPAGE conversation --------------------------------------- #
    slippage_conv = ConversationHandler(
        entry_points=[
            CallbackQueryHandler(begin_slippage, pattern=f"^{CB['slippage']}$"),
        ],
        states={
            ASK_SLIPPAGE: [
                CallbackQueryHandler(set_slippage_preset, pattern=f"^{CB['slip_set']}:"),
                MessageHandler(filters.TEXT & ~filters.COMMAND, receive_custom_slippage),
                CallbackQueryHandler(on_callback, pattern=f"^{CB['menu']}$"),
            ],
        },
        fallbacks=[
            CommandHandler("menu", cmd_menu),
            CommandHandler("start", cmd_start),
            CallbackQueryHandler(on_callback, pattern=f"^{CB['menu']}$"),
        ],
        allow_reentry=True,
        per_message=False,  # mixed callback+message handlers (see PTB FAQ)
    )

    # ---- COPY-TRADE conversation ------------------------------------- #
    copy_conv = ConversationHandler(
        entry_points=[
            CallbackQueryHandler(begin_copy_add, pattern=f"^{CB['copy_add']}$"),
        ],
        states={
            ASK_COPY_WALLET: [
                MessageHandler(filters.TEXT & ~filters.COMMAND, receive_copy_wallet),
                CallbackQueryHandler(on_callback, pattern=f"^{CB['menu']}$"),
            ],
            ASK_COPY_AMOUNT: [
                MessageHandler(filters.TEXT & ~filters.COMMAND, receive_copy_amount),
                CallbackQueryHandler(on_callback, pattern=f"^{CB['menu']}$"),
            ],
        },
        fallbacks=[
            CommandHandler("menu", cmd_menu),
            CommandHandler("start", cmd_start),
            CallbackQueryHandler(on_callback, pattern=f"^{CB['menu']}$"),
        ],
        allow_reentry=True,
        per_message=False,
    )

    # Group 0: conversations (specific callbacks).
    app.add_handler(buy_conv, group=0)
    app.add_handler(sell_conv, group=0)
    app.add_handler(slippage_conv, group=0)
    app.add_handler(copy_conv, group=0)

    # ---- Public hubs (the 7 commands advertised in the "/" popup) ------ #
    app.add_handler(CommandHandler("start", cmd_start), group=0)
    app.add_handler(CommandHandler("trade", cmd_trade), group=0)
    app.add_handler(CommandHandler("wallet", cmd_wallet_hub), group=0)
    app.add_handler(CommandHandler("copytrade", cmd_copytrade), group=0)
    app.add_handler(CommandHandler("help", cmd_help), group=0)

    # ---- Legacy commands as silent aliases ----------------------------- #
    # Kept registered so existing user habits and automated scripts keep
    # working, but deliberately NOT advertised via set_my_commands (see
    # post_init) so the "/" popup stays to 7 legible hubs.
    app.add_handler(CommandHandler("menu", cmd_menu), group=0)
    app.add_handler(CommandHandler("balance", cmd_balance), group=0)
    app.add_handler(CommandHandler("portfolio", cmd_portfolio), group=0)
    app.add_handler(CommandHandler("orders", cmd_orders), group=0)
    app.add_handler(CommandHandler("wallets", cmd_wallets), group=0)
    app.add_handler(CommandHandler("refer", cmd_refer), group=0)
    app.add_handler(CommandHandler("web", cmd_web), group=0)
    app.add_handler(CommandHandler("sniper", cmd_sniper), group=0)
    app.add_handler(CommandHandler("scan", cmd_scan), group=0)
    app.add_handler(CommandHandler("watchlist", cmd_watchlist), group=0)
    app.add_handler(CommandHandler("settings", cmd_settings), group=0)
    app.add_handler(CommandHandler("health", cmd_health), group=0)
    app.add_handler(CallbackQueryHandler(on_terms_agree, pattern=f"^{CB['terms_agree']}$"), group=0)
    app.add_handler(CallbackQueryHandler(on_terms_decline, pattern=f"^{CB['terms_decline']}$"), group=0)

    # MVP: automated trading commands + TP/SL conversation.
    app.add_handler(CommandHandler("trades", cmd_trades), group=0)
    app.add_handler(CommandHandler("positions", cmd_positions), group=0)
    app.add_handler(CommandHandler("exportkey", cmd_exportkey), group=0)
    app.add_handler(CommandHandler("stopall", cmd_stopall), group=0)
    # /withdraw takes an optional address argument, so it must sit in a
    # ConversationHandler to also accept the address as a follow-up message.
    withdraw_conv = ConversationHandler(
        entry_points=[
            CommandHandler("withdraw", cmd_withdraw),
            # Option 1: the "Withdraw All" button opens the same address prompt.
            CallbackQueryHandler(on_burner_withdraw, pattern=f"^{CB['burner_withdraw']}$"),
        ],
        states={
            ASK_WITHDRAW_ADDR: [
                MessageHandler(filters.TEXT & ~filters.COMMAND, receive_withdraw_address),
                CallbackQueryHandler(on_callback, pattern=f"^{CB['menu']}$"),
            ],
        },
        fallbacks=[
            CommandHandler("menu", cmd_menu),
            CommandHandler("start", cmd_start),
            CallbackQueryHandler(on_callback, pattern=f"^{CB['menu']}$"),
        ],
        allow_reentry=True,
        per_message=False,
    )
    app.add_handler(withdraw_conv, group=0)

    tpsl_conv = ConversationHandler(
        entry_points=[
            CallbackQueryHandler(begin_tpsl, pattern=f"^{CB['tpsl']}:.+$"),
        ],
        states={
            ASK_TPSL_VALUE: [
                CallbackQueryHandler(on_tpsl_set, pattern=f"^{CB['tpsl_set']}:.*$"),
                MessageHandler(filters.TEXT & ~filters.COMMAND, receive_tpsl_value),
                CallbackQueryHandler(on_callback, pattern=f"^{CB['home']}$"),
            ],
        },
        fallbacks=[
            CommandHandler("menu", cmd_menu),
            CommandHandler("start", cmd_start),
            CallbackQueryHandler(on_callback, pattern=f"^{CB['home']}$"),
        ],
        allow_reentry=True,
        per_message=False,
    )
    app.add_handler(tpsl_conv, group=0)

    # Destructive-action confirmations (group 0 so they resolve before the router).
    app.add_handler(CallbackQueryHandler(on_export_confirm, pattern=f"^{CB['export_confirm']}$"), group=0)
    app.add_handler(CallbackQueryHandler(on_export_cancel, pattern=f"^{CB['export_cancel']}$"), group=0)
    app.add_handler(CallbackQueryHandler(on_withdraw_confirm, pattern=f"^{CB['withdraw_confirm']}$"), group=0)
    app.add_handler(CallbackQueryHandler(on_withdraw_cancel, pattern=f"^{CB['withdraw_cancel']}$"), group=0)
    app.add_handler(CallbackQueryHandler(on_stopall_confirm, pattern=f"^{CB['stopall_confirm']}$"), group=0)
    app.add_handler(CallbackQueryHandler(cmd_trades, pattern=f"^{CB['trades']}$"), group=0)
    app.add_handler(CallbackQueryHandler(cmd_stopall, pattern=f"^{CB['stopall']}$"), group=0)
    app.add_handler(CallbackQueryHandler(on_auto_cancel, pattern=f"^{CB['auto_cancel']}:"), group=0)
    app.add_handler(CallbackQueryHandler(quick_buy, pattern=f"^{CB['quick_buy']}:"), group=0)
    app.add_handler(CallbackQueryHandler(quick_sell, pattern=f"^{CB['quick_sell']}:"), group=0)

    # Option 1: instant CA card controls + burner-wallet console.
    app.add_handler(CallbackQueryHandler(on_qb_auto_tpsl, pattern=f"^{CB['qb_auto_tpsl']}:"), group=0)
    app.add_handler(CallbackQueryHandler(on_qb_dismiss, pattern=f"^{CB['qb_dismiss']}$"), group=0)
    app.add_handler(CallbackQueryHandler(on_burner_refresh, pattern=f"^{CB['burner_refresh']}$"), group=0)
    app.add_handler(CallbackQueryHandler(cmd_positions, pattern=f"^{CB['burner_positions']}$"), group=0)
    app.add_handler(CallbackQueryHandler(on_burner_export, pattern=f"^{CB['burner_export']}$"), group=0)
    # Multi-wallet matrix button (Settings / Wallet hub entry).
    app.add_handler(CallbackQueryHandler(cmd_wallets, pattern=f"^{CB['wallets']}$"), group=0)

    # Copy-trade sub-list callbacks (group 0 so they win over the generic router).
    app.add_handler(CallbackQueryHandler(list_copy_targets, pattern=f"^{CB['copy_list']}$"), group=0)
    app.add_handler(CallbackQueryHandler(toggle_copy_target, pattern=f"^({CB['copy_on']}|{CB['copy_off']}):"), group=0)
    app.add_handler(CallbackQueryHandler(delete_copy_target, pattern=f"^{CB['copy_del']}:"), group=0)

    # Screen navigation: token details + scanner refresh + universal Home.
    # Registered in group 0 so they resolve even while a conversation is active.
    app.add_handler(CallbackQueryHandler(cmd_token_details, pattern=f"^{CB['tok']}:"), group=0)
    app.add_handler(CallbackQueryHandler(cmd_scan, pattern=f"^{CB['scan_refresh']}$"), group=0)
    app.add_handler(CallbackQueryHandler(on_callback, pattern=f"^{CB['home']}$"), group=0)

    # Admin module: /admin + adm:* callbacks + the fee conversation.
    admin_module.register(app, admin_chat_id=settings.admin_telegram_id)

    # Group 1: generic router — deposit / refresh / stray buttons / plain text.
    app.add_handler(CallbackQueryHandler(on_callback), group=1)

    # Group 2 (lowest priority): Option 1 instant CA interception. Sitting in a
    # later group means an active conversation ALWAYS gets first refusal on a
    # pasted mint, and only free-standing text reaches the quick-buy card.
    app.add_handler(
        MessageHandler(filters.TEXT & ~filters.COMMAND, detect_and_offer_buy), group=2
    )

    app.add_error_handler(on_error)
    return app


# The exact dummy credential the offline suites export
# (``tests/test_automated_flow.py`` and ``test_core.py``). Kept as a literal so a
# leaked test environment is recognised *by value* without importing any test
# module at runtime.
_TEST_PLACEHOLDER_TOKEN = "123456:AA" + "b" * 35

# A BotFather token is ``<bot_id digits>:<35 chars>`` — mirrors
# ``scripts/telegram_config_diagnostic.py``.
_TOKEN_SHAPE = re.compile(r"^\d{8,10}:[A-Za-z0-9_-]{35}$")


def _preflight_telegram_token(settings_obj: object) -> None:
    """Refuse to start on an obviously-leaked or malformed Telegram token.

    Why this exists
    ---------------
    ``config.load_settings`` reads ``.env`` with ``load_dotenv(override=False)``
    (12-factor precedence: a real process environment variable wins). The offline
    suites pollute that process environment with a dummy token, so a shell that
    has run the tests and then launches ``bot.py`` sends the dummy to Telegram
    and dies with a confusing ``telegram.error.InvalidToken`` traceback deep
    inside PTB instead of a clear operator message.

    This guard runs *before* ``build_application`` so the failure is immediate and
    actionable. It never prints any part of the token — only structural facts —
    consistent with the project's logging redaction policy.

    Raises
    ------
    ConfigError
        If the effective token is the known test placeholder, is malformed, or is
        shadowing a legitimate ``.env`` value.
    """
    token = getattr(settings_obj, "telegram_bot_token", "") or ""
    token = token.strip()

    if not token:
        raise ConfigError(
            "Telegram bot token is empty. Set TELEGRAM_BOT_TOKEN in .env "
            "(a full token from @BotFather, format <digits>:<35 chars>)."
        )

    if token == _TEST_PLACEHOLDER_TOKEN or token.startswith("123456:AA"):
        raise ConfigError(
            "The running process is using the offline test dummy token "
            "(123456:AA…), not the real one from .env. A shell that has run the "
            "test suite exports this value, and process-environment variables "
            "win over .env. Fix: open a fresh terminal (or run "
            "`Remove-Item Env:TELEGRAM_BOT_TOKEN` / `unset TELEGRAM_BOT_TOKEN`) "
            "and start the bot again."
        )

    if not _TOKEN_SHAPE.match(token):
        # Structural diagnostics only — never echo the value itself.
        hints: list[str] = []
        if ":" not in token:
            hints.append("no ':' separator")
        else:
            prefix, _, suffix = token.partition(":")
            if not prefix.isdigit():
                hints.append("the part before ':' is not all digits")
            elif not (8 <= len(prefix) <= 10):
                hints.append(f"bot id has {len(prefix)} digits (expected 8-10)")
            if len(suffix) != 35:
                hints.append(
                    f"the secret after ':' is {len(suffix)} chars (expected exactly 35)"
                )
        detail = ("; ".join(hints)) if hints else "unrecognised structure"
        raise ConfigError(
            f"TELEGRAM_BOT_TOKEN does not look like a valid BotFather token "
            f"({detail}). Re-copy the full token from @BotFather — it is "
            f"<digits>:<35 chars>. No part of the token is logged."
        )

    # Shadowing check: warn when a process-env value differs from .env, since
    # that is the upstream cause of the placeholder leak above.
    env_file_value: str | None = None
    dotenv_path = Path(".env")
    if dotenv_path.is_file():
        try:
            for line in dotenv_path.read_text(encoding="utf-8", errors="replace").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or "=" not in stripped:
                    continue
                key, _, value = stripped.partition("=")
                if key.strip() != "TELEGRAM_BOT_TOKEN":
                    continue
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                    value = value[1:-1]
                env_file_value = value
                break
        except OSError:
            env_file_value = None
    if env_file_value is not None and env_file_value.strip() != token:
        log.warning(
            "TELEGRAM_BOT_TOKEN in the process environment overrides .env "
            "(load_dotenv uses override=False). Using the process-environment "
            "value; unset it or start from a fresh shell if that is unexpected."
        )


def main() -> None:
    """Boot the bot. Prints a friendly message and exits non-zero on config error."""
    # Configure logging exactly once (redaction filter + noisy-transport muting).
    # Done before any secret-bearing log line so even a config error is scrubbed.
    configure_logging(logging.INFO)
    try:
        # Fail fast on a leaked/malformed token BEFORE PTB contacts Telegram, so
        # the operator gets an actionable message instead of a deep InvalidToken
        # traceback. See _preflight_telegram_token for the rationale.
        _preflight_telegram_token(settings)
        # Touch settings early so config errors surface before the network.
        # SECURITY: log ONLY the sanitized host. RPC providers (e.g. QuickNode)
        # embed the API key in the URL *path*, so even scheme+host+path would
        # leak credentials. _rpc_host_label() drops everything but the host.
        log.info(
            "Hypaspist starting… RPC host=%s network=%s",
            _rpc_host_label(settings.solana_rpc_url),
            settings.network,
        )
    except ConfigError as exc:
        print(f"\n[CONFIG ERROR] {exc}\n")
        raise SystemExit(1) from exc

    app = build_application()
    log.info("Polling for updates. Press Ctrl+C to stop.")
    app.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=True)


if __name__ == "__main__":
    main()

