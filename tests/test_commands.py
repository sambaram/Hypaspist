"""
tests/test_commands.py
======================
Offline tests for the streamlined slash-command architecture and the
zero-lag command UX:

* **Public command set** — only the 7 hubs are advertised via
  ``set_my_commands`` (``PUBLIC_COMMANDS``); ``/admin`` and the legacy
  commands are intentionally absent from the popup but still functional.
* **Hubs** — ``/trade``, ``/wallet`` (hub), ``/copytrade`` render a card with
  the expected in-place navigation buttons, and ``/wallet <address>`` still
  links an external wallet (delegates to the tested ``cmd_wallet``).
* **Legacy aliases** — ``/balance`` / ``/positions`` / ``/orders`` / etc. stay
  registered and answer, so existing habits and scripts do not break.
* **Zero-lag UX** — ``_loading_card`` announces work before a slow await, and
  ``_edit_card`` edits in place (answering the tap) with a clean
  ``MessageNotModified`` no-op and a controlled fallback.
* **RPC safety** — ``_rpc_guard`` bounds an interactive RPC call and degrades
  to ``(None, False)`` on timeout/error instead of hanging or fabricating data.

Run standalone (like ``test_core.py``)::

    python tests/test_commands.py

Exits ``0`` on success, ``1`` on the first assertion failure. Fully offline:
no RPC, no network, no keys.
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

# Make the repo root importable when run as ``python tests/test_commands.py``.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))


# --------------------------------------------------------------------------- #
# Test environment (must precede the config import: settings are read lazily but
# the command handlers touch them during the tests).
# --------------------------------------------------------------------------- #
def _install_test_env() -> None:
    os.environ.setdefault("TELEGRAM_BOT_TOKEN", "123456:AA" + "b" * 35)
    os.environ.setdefault("SOLANA_RPC_URL", "https://rpc.example.com")
    os.environ.setdefault("SOLANA_WSS_URL", "wss://rpc.example.com")
    os.environ.setdefault("OWNER_FEE_WALLET", "11111111111111111111111111111111")
    os.environ.setdefault("NETWORK", "devnet")
    os.environ.setdefault("NETWORK_MISMATCH_ACK", "yes")


_install_test_env()


def _fakes():
    """Return (Msg, User, Bot, Query) fake classes (mirrors test_core._nav_fakes)."""
    from types import SimpleNamespace

    class Msg:
        def __init__(self, text=""):
            self.text = text
            self.chat_id = 1
            self.message_id = 55
            self.edits: list[tuple[str, object]] = []
            self.replies: list[tuple[str, object]] = []
            self.edit_error: Exception | None = None

        async def reply_text(self, text, **kw):
            self.replies.append((text, kw.get("reply_markup")))
            # Telegram returns the sent Message (which supports edit_text); the
            # fake mirrors that by returning itself.
            return self

        async def edit_text(self, text, **kw):
            if self.edit_error is not None:
                raise self.edit_error
            self.edits.append((text, kw.get("reply_markup")))
            return self

    class User:
        def __init__(self, uid=101):
            self.id = uid
            self.username = f"u{uid}"

    class Query:
        def __init__(self, data, msg=None):
            self.data = data
            self.message = msg or Msg()
            self.answers = 0

        async def answer(self, *a, **k):
            self.answers += 1

    class Bot:
        username = "hypaspist_bot"

        async def send_message(self, chat_id, text, **kw):
            return SimpleNamespace(message_id=99, chat_id=chat_id)

        async def edit_message_text(self, chat_id, message_id, text, **kw):
            return SimpleNamespace(message_id=message_id, chat_id=chat_id)

    return Msg, User, Bot, Query


def _flat(markup):
    return [b for row in markup.inline_keyboard for b in row]


# --------------------------------------------------------------------------- #
# 1. Public command set
# --------------------------------------------------------------------------- #
def test_public_command_set_is_streamlined() -> None:
    """Exactly the 7 hubs are advertised; admin + legacy are not."""
    import bot

    from telegram import BotCommand  # noqa: F401  (constructor smoke check)

    names = [name for name, _desc in bot.PUBLIC_COMMANDS]
    assert 6 <= len(names) <= 8, names
    assert names == [
        "start", "trade", "wallet", "sniper", "copytrade", "settings", "help",
    ], names
    # The privileged surface must never be advertised in the public popup.
    assert "admin" not in names
    # Descriptions are non-empty (Telegram rejects empty ones).
    assert all(desc.strip() for _name, desc in bot.PUBLIC_COMMANDS)
    print("  [OK] public command set: 7 hubs, admin not advertised")


def test_botcommand_objects_construct() -> None:
    """PUBLIC_COMMANDS maps cleanly onto BotCommand objects (name/desc limits)."""
    import bot

    from telegram import BotCommand

    cmds = [BotCommand(n, d) for n, d in bot.PUBLIC_COMMANDS]
    assert len(cmds) == len(bot.PUBLIC_COMMANDS)
    for c in cmds:
        assert c.command and len(c.command) <= 32
        assert c.description and len(c.description) <= 256
    print("  [OK] BotCommand objects construct within Telegram limits")


# --------------------------------------------------------------------------- #
# 2. Hubs
# --------------------------------------------------------------------------- #
def test_trade_hub_renders_and_navigates() -> None:
    """`/trade` renders the trading hub with buy/sell/positions/orders buttons."""
    import bot

    Msg, User, Bot, Query = _fakes()

    async def _run():
        from types import SimpleNamespace

        ctx = SimpleNamespace(application=SimpleNamespace(bot_data={}), user_data={})

        # Command entry: replies with a new card.
        cmd = Msg("/trade")
        upd = SimpleNamespace(callback_query=None, effective_user=User(101),
                              effective_message=cmd)
        rc = await bot.cmd_trade(upd, ctx)
        assert rc == bot.ConversationHandler.END, rc
        assert cmd.replies, "command should reply with a new message"
        text, markup = cmd.replies[-1]
        assert "Trading Hub" in text, text
        cbs = {b.callback_data for b in _flat(markup)}
        assert {bot.CB["buy"], bot.CB["sell"], bot.CB["burner_positions"],
                bot.CB["limit"]} <= cbs, cbs

        # Button entry: edits in place (no stacked duplicate).
        q = Query("x", Msg("menu"))
        upd2 = SimpleNamespace(callback_query=q, effective_user=User(101),
                               effective_message=q.message)
        rc2 = await bot.cmd_trade(upd2, ctx)
        assert rc2 == bot.ConversationHandler.END, rc2
        assert q.answers >= 1, "callback must be acknowledged"
        assert q.message.edits, "button should edit the current message in place"
        assert not q.message.replies, "button should not stack a new message"

    asyncio.run(_run())
    print("  [OK] /trade hub: renders + edits in place with correct buttons")


def test_copytrade_hub_renders() -> None:
    """`/copytrade` renders the copy-trading hub (needs only the DB)."""
    import bot
    from database import Database

    Msg, User, Bot, Query = _fakes()

    async def _run():
        from types import SimpleNamespace

        db = Database(":memory:")
        await db.connect()
        try:
            await db.get_or_create_user(101, "u101", default_slippage_bps=1000)
            ctx = SimpleNamespace(application=SimpleNamespace(bot_data={"db": db}),
                                  user_data={})
            cmd = Msg("/copytrade")
            upd = SimpleNamespace(callback_query=None, effective_user=User(101),
                                  effective_message=cmd)
            rc = await bot.cmd_copytrade(upd, ctx)
            assert rc == bot.ConversationHandler.END, rc
            text, markup = cmd.replies[-1]
            assert "Copy Trading Hub" in text, text
            cbs = {b.callback_data for b in _flat(markup)}
            assert {bot.CB["copy_add"], bot.CB["copy_list"], bot.CB["watchlist"]} <= cbs, cbs
        finally:
            await db.close()

    asyncio.run(_run())
    print("  [OK] /copytrade hub: renders with track/subscriptions/watchlist")


def test_wallet_hub_no_wallet_and_links() -> None:
    """`/wallet` (hub) prompts to link; `/wallet <addr>` links (delegates)."""
    import bot
    from database import Database

    Msg, User, Bot, Query = _fakes()

    async def _run():
        from types import SimpleNamespace

        db = Database(":memory:")
        await db.connect()
        try:
            await db.get_or_create_user(101, "u101", default_slippage_bps=1000)
            ctx = SimpleNamespace(application=SimpleNamespace(bot_data={"db": db}),
                                  user_data={})

            # Bare /wallet with no linked address: hub card, no RPC needed.
            cmd = Msg("/wallet")
            upd = SimpleNamespace(callback_query=None, effective_user=User(101),
                                  effective_message=cmd)
            rc = await bot.cmd_wallet_hub(upd, ctx)
            assert rc == bot.ConversationHandler.END, rc
            joined = "\n".join(t for t, _m in cmd.replies + cmd.edits)
            assert "Wallet Hub" in joined, joined
            assert "No wallet linked" in joined, joined

            # /wallet <address> links the wallet (delegates to cmd_wallet).
            addr = "11111111111111111111111111111111"
            cmd2 = Msg(f"/wallet {addr}")
            upd2 = SimpleNamespace(callback_query=None, effective_user=User(101),
                                   effective_message=cmd2)
            rc2 = await bot.cmd_wallet_hub(upd2, ctx)
            assert rc2 == bot.ConversationHandler.END, rc2
            assert any("Wallet linked" in t for t, _m in cmd2.replies), cmd2.replies
            rec = await db.get_user(101)
            assert rec is not None and rec.public_key == addr, rec
        finally:
            await db.close()

    asyncio.run(_run())
    print("  [OK] /wallet hub: prompts to link, and links via /wallet <addr>")


def test_wallet_hub_degrades_on_slow_rpc() -> None:
    """A slow RPC in the wallet hub degrades to the link line (never hangs)."""
    import bot
    from database import Database
    from wallet import RpcUnavailableError

    Msg, User, Bot, Query = _fakes()

    class SlowChain:
        async def get_sol_balance(self, address):
            raise RpcUnavailableError("RPC temporarily unavailable")

    async def _run():
        from types import SimpleNamespace

        db = Database(":memory:")
        await db.connect()
        try:
            await db.get_or_create_user(101, "u101", default_slippage_bps=1000)
            await db.link_wallet(101, "11111111111111111111111111111111")
            ctx = SimpleNamespace(
                application=SimpleNamespace(bot_data={"db": db, "chain": SlowChain()}),
                user_data={},
            )
            cmd = Msg("/wallet")
            upd = SimpleNamespace(callback_query=None, effective_user=User(101),
                                  effective_message=cmd)
            rc = await bot.cmd_wallet_hub(upd, ctx)
            assert rc == bot.ConversationHandler.END, rc
            joined = "\n".join(t for t, _m in cmd.replies + cmd.edits)
            assert "Wallet Hub" in joined, joined
            assert "unavailable" in joined.lower(), joined
        finally:
            await db.close()

    asyncio.run(_run())
    print("  [OK] /wallet hub: degrades gracefully on slow/unavailable RPC")


# --------------------------------------------------------------------------- #
# 3. Legacy aliases
# --------------------------------------------------------------------------- #
def _registered_commands(app):
    """Collect every command registered on the app (recursing into conversations)."""
    def _collect(handlers):
        out: set[str] = set()
        for h in handlers:
            if hasattr(h, "entry_points"):
                out |= _collect(h.entry_points)
                for st in h.states.values():
                    out |= _collect(st)
                out |= _collect(h.fallbacks)
            cmds = getattr(h, "commands", None)
            if cmds:
                out |= {c for c in cmds}
        return out

    registered: set[str] = set()
    for group in app.handlers.values():
        registered |= _collect(group)
    return registered


def test_legacy_aliases_are_registered() -> None:
    """Legacy commands stay registered as silent aliases (habits keep working)."""
    import bot

    app = bot.build_application()
    registered = _registered_commands(app)

    for legacy in (
        "balance", "withdraw", "positions", "orders", "trades", "portfolio",
        "wallets", "refer", "web", "scan", "watchlist", "menu", "exportkey",
        "stopall", "health",
    ):
        assert legacy in registered, f"legacy alias /{legacy} is missing"

    for hub in ("start", "trade", "wallet", "copytrade", "settings", "help", "sniper"):
        assert hub in registered, f"hub /{hub} is missing"
    print("  [OK] legacy aliases + hubs are all registered as handlers")


# --------------------------------------------------------------------------- #
# 4. Zero-lag UX: _loading_card / _edit_card / _rpc_guard
# --------------------------------------------------------------------------- #
def test_edit_card_in_place_and_noop() -> None:
    """_edit_card answers the tap, edits in place, and treats no-op as success."""
    import bot
    from telegram.error import BadRequest

    Msg, User, Bot, Query = _fakes()

    async def _run():
        # Happy path: answer + edit, no new message.
        q = Query("x", Msg("card"))
        ok = await bot._edit_card(q, "hello", markup=bot.back_keyboard())
        assert ok is True
        assert q.answers == 1, q.answers
        assert len(q.message.edits) == 1, q.message.edits
        assert not q.message.replies, q.message.replies

        # MessageNotModified (BadRequest) is a clean success, no duplicate.
        q2 = Query("x", Msg("card"))
        q2.message.edit_error = BadRequest("Message is not modified")
        ok2 = await bot._edit_card(q2, "same")
        assert ok2 is True
        assert not q2.message.replies, "a no-op edit must not send a duplicate"

        # A real Telegram failure falls back to a fresh send (controlled).
        q3 = Query("x", Msg("card"))
        q3.message.edit_error = BadRequest("bad request")
        ok3 = await bot._edit_card(q3, "fallback")
        assert ok3 is True
        assert len(q3.message.replies) == 1, q3.message.replies

    asyncio.run(_run())
    print("  [OK] _edit_card: in-place, no-op tolerant, controlled fallback")


def test_loading_card_from_command_and_button() -> None:
    """_loading_card replies for a command and edits in place for a button."""
    import bot

    Msg, User, Bot, Query = _fakes()

    async def _run():
        from types import SimpleNamespace

        # Command entry: a fresh message is sent as the placeholder.
        msg = Msg("/trade")
        upd = SimpleNamespace(callback_query=None, effective_user=User(101),
                              effective_message=msg)
        placeholder = await bot._loading_card(upd, SimpleNamespace(user_data={}))
        assert msg.replies, "command should get a fresh loading message"
        assert placeholder is not None

        # Button entry: the current card is edited in place and acknowledged.
        q = Query("x", Msg("card"))
        upd2 = SimpleNamespace(callback_query=q, effective_user=User(101),
                               effective_message=q.message)
        placeholder2 = await bot._loading_card(upd2, SimpleNamespace(user_data={}))
        assert q.answers == 1, q.answers
        assert q.message.edits, "button should edit the card in place"
        assert placeholder2 is q.message

    asyncio.run(_run())
    print("  [OK] _loading_card: replies (command) / edits (button), answers tap")


def test_rpc_guard_timeout_and_error() -> None:
    """_rpc_guard bounds a slow call and degrades on error (never hangs)."""
    import asyncio as aio

    import bot
    from wallet import RpcUnavailableError

    async def _run():
        # Fresh call resolves within the timeout.
        async def _fast():
            return 42

        value, fresh = await bot._rpc_guard(_fast(), timeout=0.5)
        assert (value, fresh) == (42, True), (value, fresh)

        # A slow call is cut off and degrades to (None, False).
        async def _slow():
            await aio.sleep(2.0)
            return 1

        value2, fresh2 = await bot._rpc_guard(_slow(), timeout=0.05)
        assert (value2, fresh2) == (None, False), (value2, fresh2)

        # An RPC error degrades cleanly (no raise).
        async def _boom():
            raise RpcUnavailableError("down")

        value3, fresh3 = await bot._rpc_guard(_boom(), timeout=0.5)
        assert (value3, fresh3) == (None, False), (value3, fresh3)

    asyncio.run(_run())
    print("  [OK] _rpc_guard: fresh in time, degrades on timeout/error")


def test_interactive_rpc_timeout_is_bounded() -> None:
    """The interactive RPC ceiling is within the required 3–5s window."""
    import bot

    assert 3.0 <= bot.RPC_UI_TIMEOUT_SECONDS <= 5.0, bot.RPC_UI_TIMEOUT_SECONDS
    print("  [OK] interactive RPC timeout is within 3–5 seconds")


def test_freshness_warning_is_non_intrusive() -> None:
    """An RPC-degraded screen carries the shared ⚠️ footnote, never a fake zero.

    Renders the wallet hub against a dead RPC twice: once with a linked address
    (degraded path) and asserts the warning text is the single shared constant —
    so every degraded screen says the same thing and no caller can invent its own
    wording or omit the warning entirely.
    """
    import bot
    from database import Database
    from wallet import RpcUnavailableError

    assert bot.FRESHNESS_WARNING_PREFIX.startswith("⚠️"), bot.FRESHNESS_WARNING_PREFIX
    assert "cached" in bot.FRESHNESS_WARNING_PREFIX.lower()
    # The footnote is non-intrusive: a suffix, not a replacement for the data.
    assert bot._freshness_warning().startswith("\n\n")

    Msg, User, Bot, Query = _fakes()

    class DeadChain:
        async def get_sol_balance(self, address):
            raise RpcUnavailableError("RPC down")

    async def _run():
        from types import SimpleNamespace

        db = Database(":memory:")
        await db.connect()
        try:
            await db.get_or_create_user(202, "u202", default_slippage_bps=1000)
            await db.link_wallet(202, "11111111111111111111111111111111")
            ctx = SimpleNamespace(
                application=SimpleNamespace(bot_data={"db": db, "chain": DeadChain()}),
                user_data={},
            )
            cmd = Msg("/wallet")
            upd = SimpleNamespace(callback_query=None, effective_user=User(202),
                                  effective_message=cmd)
            await bot.cmd_wallet_hub(upd, ctx)
            rendered = "\n".join(t for t, _m in cmd.replies + cmd.edits)
            assert bot.FRESHNESS_WARNING_PREFIX in rendered, rendered
            # The card is still rendered (the warning annotates, it does not
            # blank the screen) and no balance is fabricated.
            assert "Wallet Hub" in rendered, rendered
            assert "Address:" in rendered, rendered
            assert "0 SOL" not in rendered, "a degraded read must never fabricate a zero"
            assert "Freshness warning" in rendered, rendered
        finally:
            await db.close()

    asyncio.run(_run())
    print("  [OK] freshness warning: shared footnote, card preserved, no fake zero")


# --------------------------------------------------------------------------- #
# Runner
# --------------------------------------------------------------------------- #
def main() -> int:
    tests = [
        test_public_command_set_is_streamlined,
        test_botcommand_objects_construct,
        test_trade_hub_renders_and_navigates,
        test_copytrade_hub_renders,
        test_wallet_hub_no_wallet_and_links,
        test_wallet_hub_degrades_on_slow_rpc,
        test_legacy_aliases_are_registered,
        test_edit_card_in_place_and_noop,
        test_loading_card_from_command_and_button,
        test_rpc_guard_timeout_and_error,
        test_interactive_rpc_timeout_is_bounded,
        test_freshness_warning_is_non_intrusive,
    ]
    print("Running Hypaspist command-architecture tests...")
    for test in tests:
        test()
    print("\nALL COMMAND-ARCHITECTURE TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())


