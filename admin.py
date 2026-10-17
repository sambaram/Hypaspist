"""
admin.py
========
Secure, isolated admin command suite & live dashboard.

Security model
--------------
* **Hard gate.** Every admin entry point checks ``update.effective_user.id``
  against the ``ADMIN_USER_IDS`` allow-list (plus the legacy single
  ``ADMIN_TELEGRAM_ID``) from ``.env`` *before* doing anything. An empty
  allow-list disables the surface entirely. A non-admin receives a flat "not
  authorised" and the attempt is logged. The check is centralised in
  :func:`_is_admin` so it cannot be forgotten in a new handler.
* **No secrets in the UI.** The dashboard shows money and system health only.
  The database export is **encrypted with ``BACKUP_KEY`` only** — a dedicated
  Fernet key that never protects (or shares material with) anything else, so a
  leaked backup file is useless without it. The bot itself holds no user keys.
* **Independent module.** Admin handlers live here, not in ``bot.py``, so the
  blast radius of the privileged surface is one file that is easy to audit.

Capabilities
------------
* ``/admin`` — revenue, volume, active users, top tokens, pool health.
* Emergency **pause/resume** (halts the worker queue's execution path).
* Live **fee adjustment** (writes to the shared :class:`config.RuntimeState`).
* **Encrypted DB export** pushed straight to the admin chat as a document.
"""

from __future__ import annotations

import logging
import time

from telegram import (
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    InputFile,
    Update,
)
from telegram.constants import ParseMode
from telegram.error import TelegramError
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    ConversationHandler,
    MessageHandler,
    filters,
)

from config import LAMPORTS_PER_SOL, runtime, settings
from database import Database
from backup import BackupError, make_backup

log = logging.getLogger(__name__)

#: Conversation state for the "set fee" text prompt.
ASK_FEE_VALUE = 700

#: Callback-data prefixes.
ADMIN_CB = {
    "refresh": "adm:refresh",
    "pause": "adm:pause",
    "resume": "adm:resume",
    "fee": "adm:fee",
    "export": "adm:export",
}


# --------------------------------------------------------------------------- #
# Guard
# --------------------------------------------------------------------------- #
def _is_admin(update: Update) -> bool:
    """Return ``True`` iff the acting user is an authorised operator.

    The allow-list is ``ADMIN_USER_IDS`` (the authoritative list, which may hold
    several operators). ``ADMIN_TELEGRAM_ID`` is still honoured as the legacy
    single-admin value so an existing deployment keeps working, but it is treated
    as one more entry rather than the only one.

    **Fails closed.** When neither variable is set, or the allow-list is empty,
    the whole privileged surface is disabled — we never silently allow everyone
    because an operator forgot a config value.
    """
    user = update.effective_user
    if user is None:
        return False

    # ``getattr`` with a falsy default: this is a security gate, so a settings
    # object that predates ``ADMIN_USER_IDS`` (or a test stub) must DENY rather
    # than raise.
    allowed = set(getattr(settings, "admin_user_ids", ()) or ())
    legacy = getattr(settings, "admin_telegram_id", None)
    if legacy is not None:
        allowed.add(legacy)
    if not allowed:
        return False
    return user.id in allowed


async def _reject(update: Update) -> None:
    """Log and politely refuse a non-admin caller."""
    user = update.effective_user
    log.warning(
        "Unauthorised admin attempt by user_id=%s username=%s",
        getattr(user, "id", "?"), getattr(user, "username", "?"),
    )
    msg = update.effective_message
    if msg is not None:
        try:
            await msg.reply_text("Not authorised.")
        except TelegramError:
            pass


def admin_only(handler):
    """Decorator that enforces :func:`_is_admin` before running a handler.

    Applied to every admin command/callback so the check can never be skipped.
    """
    async def _wrapped(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
        if not _is_admin(update):
            # For callbacks we must still acknowledge, or the client spins.
            if update.callback_query is not None:
                try:
                    await update.callback_query.answer("Not authorised.", show_alert=True)
                except TelegramError:
                    pass
            else:
                await _reject(update)
            return ConversationHandler.END
        return await handler(update, ctx)

    _wrapped.__name__ = getattr(handler, "__name__", "admin_handler")
    return _wrapped


# --------------------------------------------------------------------------- #
# Service accessors
# --------------------------------------------------------------------------- #
def _db(ctx: ContextTypes.DEFAULT_TYPE) -> Database:
    return ctx.application.bot_data["db"]


def _format_sol(lamports: int) -> str:
    value = lamports / LAMPORTS_PER_SOL
    return f"{value:,.6f}".rstrip("0").rstrip(".") or "0"


# --------------------------------------------------------------------------- #
# Dashboard rendering
# --------------------------------------------------------------------------- #
async def _dashboard_text(ctx: ContextTypes.DEFAULT_TYPE, window_hours: int = 24) -> str:
    """Compose the admin dashboard body (revenue, users, tokens, pool health)."""
    db = _db(ctx)
    since = int(time.time()) - window_hours * 3600

    summary = await db.revenue_summary(since)
    active = await db.active_user_count(since)
    total_users = await db.total_user_count()
    top = await db.top_traded_tokens(limit=10, since_ts=since)
    copy_stats = await db.copy_trade_stats()

    pool = ctx.application.bot_data.get("pool")
    pool_line = "n/a"
    if pool is not None:
        s = pool.stats()
        pool_line = (
            f"{s.state} · {s.active}/{s.workers} busy · {s.queued} queued · "
            f"{s.completed} ok / {s.failed} err"
        )

    pause_banner = (
        f"\nEMERGENCY PAUSE ACTIVE\nReason: {runtime.pause_reason or 'n/a'}\n"
        if runtime.paused else ""
    )

    top_lines = "\n".join(
        f"  `{i+1:>2}.` `{row['mint'][:10]}…` — {int(row['trades'])} trades"
        for i, row in enumerate(top)
    ) or "  _no trades yet_"

    # Phase 8: supervised background-task health + error counters.
    sup_line = "n/a"
    supervisor = ctx.application.bot_data.get("supervisor")
    if supervisor is not None:
        parts = [
            f"{s.name}={'up' if s.running else 'DOWN'}(r{s.restarts}/e{s.errors})"
            for s in supervisor.stats()
        ]
        sup_line = " ".join(parts) if parts else "none"



    return (
        "HYPASPIST ADMIN DASHBOARD\n"
        "--------------------------------------------------\n"
        f"Window: last {window_hours}h{pause_banner}\n"
        "Revenue\n"
        f"  Volume executed : {_format_sol(summary['volume'])} SOL\n"
        f"  Fees collected  : {_format_sol(summary['fees'])} SOL\n"
        f"  Trades          : {summary['trades']}\n\n"
        "Users\n"
        f"  Active ({window_hours}h) : {active}\n"
        f"  Registered total  : {total_users}\n\n"
        "Copy-trading\n"
        f"  Followers {copy_stats['followers']} · targets {copy_stats['targets']} · "
        f"subscriptions {copy_stats['subscriptions']}\n\n"
        "Top 10 Traded Tokens\n"
        f"{top_lines}\n\n"
        "System\n"
        f"  Fee rate   : {runtime.fee_percentage * 100:g}%\n"
        f"  Worker pool: {pool_line}\n"
        f"  Tasks      : {sup_line}"
    )


def _dashboard_keyboard() -> InlineKeyboardMarkup:
    """Admin inline controls: pause/resume, fee, export, refresh."""
    if runtime.paused:
        toggle = InlineKeyboardButton("Resume Trading", callback_data=ADMIN_CB["resume"])
    else:
        toggle = InlineKeyboardButton("Emergency Pause", callback_data=ADMIN_CB["pause"])
    return InlineKeyboardMarkup(
        [
            [toggle],
            [
                InlineKeyboardButton("Set Fee %", callback_data=ADMIN_CB["fee"]),
                InlineKeyboardButton("Refresh", callback_data=ADMIN_CB["refresh"]),
            ],
            [InlineKeyboardButton("Export Encrypted DB", callback_data=ADMIN_CB["export"])],
        ]
    )



# --------------------------------------------------------------------------- #
# /admin
# --------------------------------------------------------------------------- #
@admin_only
async def cmd_admin(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Show the admin dashboard. Admin-only (enforced by the decorator)."""
    msg = update.effective_message
    if msg is None:
        return ConversationHandler.END
    try:
        text = await _dashboard_text(ctx)
    except Exception as exc:  # noqa: BLE001 - dashboard must never crash the bot
        log.exception("Admin dashboard render failed")
        await msg.reply_text(f"Dashboard error: {exc}")
        return ConversationHandler.END
    await msg.reply_text(
        text, reply_markup=_dashboard_keyboard(), parse_mode=ParseMode.MARKDOWN,
        disable_web_page_preview=True,
    )
    return ConversationHandler.END


@admin_only
async def cb_admin_router(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Handle the admin inline buttons (refresh / pause / resume / fee / export)."""
    query = update.callback_query
    if query is None:
        return ConversationHandler.END
    data = query.data or ""

    if data == ADMIN_CB["refresh"]:
        await query.answer("Refreshing…")
        text = await _dashboard_text(ctx)
        await query.message.edit_text(
            text, reply_markup=_dashboard_keyboard(), parse_mode=ParseMode.MARKDOWN,
            disable_web_page_preview=True,
        )
        return ConversationHandler.END

    if data == ADMIN_CB["pause"]:
        await runtime.set_paused(True, reason="Manual admin pause")
        await query.answer("Trading PAUSED.", show_alert=True)
        log.warning("Admin engaged EMERGENCY PAUSE.")
        await query.message.edit_text(
            await _dashboard_text(ctx), reply_markup=_dashboard_keyboard(),
            parse_mode=ParseMode.MARKDOWN, disable_web_page_preview=True,
        )
        return ConversationHandler.END

    if data == ADMIN_CB["resume"]:
        await runtime.set_paused(False)
        await query.answer("Trading RESUMED.", show_alert=True)
        log.warning("Admin lifted EMERGENCY PAUSE.")
        await query.message.edit_text(
            await _dashboard_text(ctx), reply_markup=_dashboard_keyboard(),
            parse_mode=ParseMode.MARKDOWN, disable_web_page_preview=True,
        )
        return ConversationHandler.END

    if data == ADMIN_CB["fee"]:
        await query.answer()
        await query.message.edit_text(
            f"Set global fee\n\nCurrent: {runtime.fee_percentage * 100:g}%\n\n"
            "Send the new fee as a *percentage* (e.g. `1.5` for 1.5%):",
            reply_markup=InlineKeyboardMarkup(
                [[InlineKeyboardButton("Cancel", callback_data=ADMIN_CB["refresh"])]]
            ),
            parse_mode=ParseMode.MARKDOWN,
        )
        return ASK_FEE_VALUE

    if data == ADMIN_CB["export"]:
        await query.answer("Preparing backup…")
        await _export_database(ctx)
        return ConversationHandler.END

    await query.answer()
    return ConversationHandler.END


# --------------------------------------------------------------------------- #
# Fee setter (ConversationHandler state)
# --------------------------------------------------------------------------- #
@admin_only
async def receive_fee_value(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    """Parse a percentage, clamp it, and apply it to the live runtime state."""
    msg = update.effective_message
    if msg is None or not msg.text:
        return ASK_FEE_VALUE
    try:
        percent = float(msg.text.strip().rstrip("%"))
    except ValueError:
        await msg.reply_text("Send a number, e.g. `1.5`.", parse_mode=ParseMode.MARKDOWN)
        return ASK_FEE_VALUE

    # Clamp to a sane, protocol-safe range: 0% – 50%.
    if not (0.0 <= percent <= 50.0):
        await msg.reply_text("Fee must be between 0 and 50 (%).")
        return ASK_FEE_VALUE

    new_fee = round(percent / 100.0, 6)
    try:
        await runtime.set_fee_percentage(new_fee)
    except ValueError as exc:
        await msg.reply_text(f"{exc}")
        return ASK_FEE_VALUE

    log.warning("Admin changed global fee to %.4f%%.", percent)
    await msg.reply_text(
        f"Global fee set to *{runtime.fee_percentage * 100:g}%* (live).",
        reply_markup=_dashboard_keyboard(),
        parse_mode=ParseMode.MARKDOWN,
    )
    return ConversationHandler.END



# --------------------------------------------------------------------------- #
# Encrypted database export
# --------------------------------------------------------------------------- #
async def _export_database(ctx: ContextTypes.DEFAULT_TYPE) -> None:
    """Snapshot the SQLite DB, encrypt it with BACKUP_KEY, and send it to the admin.

    Refuses to export when ``BACKUP_KEY`` is unset (Phase 4) — the backup must
    never share a key with anything else, and a plaintext database must never be
    emitted to a chat. The snapshot uses the native SQLite backup API for a
    consistent copy of a live database.
    """
    import os

    db: Database = _db(ctx)
    chat_id = ctx.application.bot_data.get("admin_chat_id")
    if chat_id is None:
        chat_id = settings.admin_telegram_id
    if chat_id is None:
        return

    if settings.backup_key is None:
        await ctx.bot.send_message(
            chat_id,
            "Refusing to export: BACKUP_KEY is not set. Generate a Fernet key and set "
            "BACKUP_KEY in the environment before exporting.",
        )
        return

    try:
        # Flush WAL so the on-disk file is self-consistent before snapshotting.
        await db.conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        await db.conn.commit()

        if not os.path.exists(settings.database_path):
            await ctx.bot.send_message(chat_id, "Database file not found.")
            return

        enc_path = make_backup(
            settings.database_path,
            settings.backup_dir,
            current_key=settings.backup_key,
            old_keys=settings.backup_key_old,
            keep=settings.backup_keep,
        )
        raw = enc_path.read_bytes()
        await ctx.bot.send_document(
            chat_id=chat_id,
            document=InputFile(io_bytes(raw), filename=enc_path.name),
            caption=(
                "Encrypted DB backup\n"
                f"Size: {len(raw):,} bytes (encrypted)\n"
                "Decrypt with BACKUP_KEY (Fernet). See scripts/ for restore."
            ),
            parse_mode=ParseMode.MARKDOWN,
        )
        log.warning("Admin exported an encrypted DB backup (%s).", enc_path.name)
    except BackupError as exc:
        log.exception("DB export failed")
        try:
            await ctx.bot.send_message(chat_id, f"Export failed: {exc}")
        except TelegramError:
            pass
    except Exception as exc:  # noqa: BLE001 - export failure must not crash
        log.exception("DB export failed")
        try:
            await ctx.bot.send_message(chat_id, f"Export failed: {exc}")
        except TelegramError:
            pass


def io_bytes(data: bytes):
    """Wrap bytes in an in-memory file object for :class:`InputFile`.

    Telegram's ``InputFile`` accepts a file-like object; returning a fresh
    ``BytesIO`` each call avoids any shared-buffer surprises.
    """
    import io

    return io.BytesIO(data)


# --------------------------------------------------------------------------- #
# Wiring
# --------------------------------------------------------------------------- #
def register(application: Application, *, admin_chat_id: int | None = None) -> None:
    """Attach every admin handler to the application.

    Called from ``bot.py`` during wiring. Registers:
      * ``/admin`` command,
      * the fee-entry conversation,
      * a dedicated callback handler for ``adm:*`` data.
    """
    application.bot_data["admin_chat_id"] = admin_chat_id

    fee_conv = ConversationHandler(
        entry_points=[CallbackQueryHandler(cb_admin_router, pattern=r"^adm:fee$")],
        states={
            ASK_FEE_VALUE: [
                MessageHandler(filters.TEXT & ~filters.COMMAND, receive_fee_value),
                CallbackQueryHandler(cb_admin_router, pattern=r"^adm:"),
            ],
        },
        fallbacks=[
            CommandHandler("admin", cmd_admin),
            CallbackQueryHandler(cb_admin_router, pattern=r"^adm:"),
        ],
        allow_reentry=True,
        per_message=False,
    )

    application.add_handler(CommandHandler("admin", cmd_admin), group=0)
    application.add_handler(fee_conv, group=0)
    application.add_handler(CallbackQueryHandler(cb_admin_router, pattern=r"^adm:"), group=1)

