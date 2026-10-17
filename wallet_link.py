"""
wallet_link.py
==============
Non-custodial signing handshake helpers for Hypaspist.

Given an **unsigned** Base64 ``VersionedTransaction`` produced by
:mod:`trading`, this module builds the artifacts the UI needs to hand that
transaction to the user's own wallet:

* :func:`phantom_deep_link` / :func:`solflare_deep_link` — mobile deep links
  that open Phantom / Solflare on the user's device and prompt a biometric
  signature + broadcast. The unsigned transaction travels inside the URL; the
  server never sees or holds a private key.
* :func:`signing_page_url` — the **nonce-only** signing link handed to the user.
  It carries *no* transaction and *no* secret: only an opaque, single-use nonce.
  The signing page re-fetches the transaction server-side by nonce and verifies
  its SHA-256 against the record before deep-linking into the wallet.
* :func:`build_sign_message` / :func:`build_sign_keyboard_markup` — the Telegram
  confirmation card and its inline keyboard (signing-page buttons + a copy button).

Everything here is pure/offline (string construction only), so it is trivially
unit-testable and safe to import without a network or a populated ``.env``.
"""

from __future__ import annotations

import logging
from typing import Final
from urllib.parse import urlencode

log = logging.getLogger(__name__)

#: Phantom's mobile universal-link endpoint. ``/ul/v1/`` is the documented
#: "open the app and do something" scheme used by the Phantom SDK.
PHANTOM_DEEPLINK_BASE: Final[str] = "https://phantom.app/ul/v1"

#: Solflare's mobile deep-link endpoint (same ``/ul/v1`` convention).
SOLFLARE_DEEPLINK_BASE: Final[str] = "https://solflare.com/ul/v1"

#: Base URL of the server-side signing page. It accepts ``?nonce=<opaque>`` and
#: resolves the bound unsigned transaction. Overridable via the ``SIGN_BASE``
#: environment variable at call sites that need a hosted origin.
SIGN_BASE: Final[str] = "https://hypaspist.local/sign"

#: Maximum length (bytes) of a Base64 payload we are willing to embed in a URL.
#: Deep links are opaque to us, but keeping the query sane avoids edge cases in
#: very old Telegram clients and leaves room for the redirect params.
MAX_DEEPLINK_PAYLOAD: Final[int] = 4000


def signing_page_url(nonce: str, *, base: str | None = None, code: str | None = None) -> str:
    """Return the **nonce-only** signing page URL.

    The URL carries only an opaque, single-use nonce (plus, optionally, the
    one-time identity code the bot also delivers in the Telegram chat). It never
    carries a transaction and never a secret. The page resolves the bound
    transaction server-side and re-verifies its hash.

    ``base`` may be a path template containing ``{nonce}`` (e.g.
    ``https://host/sign/{nonce}``), in which case the nonce is substituted into
    the path; otherwise the nonce is a query parameter.
    """
    if not nonce or not isinstance(nonce, str):
        raise ValueError("A signing nonce is required.")
    root = (base or SIGN_BASE).rstrip("/")
    params = {}
    if code:
        params["code"] = code
    if "{nonce}" in root:
        url = root.replace("{nonce}", nonce)
        return f"{url}?{urlencode(params)}" if params else url
    params = {"nonce": nonce, **params}
    return f"{root}?{urlencode(params)}"


def _build_deep_link(base: str, payload_b64: str, *, redirect_url: str | None) -> str:
    """Assemble a ``{base}/signAndSendTransaction`` wallet universal link.

    The unsigned transaction (Base64) and an optional redirect are carried as
    query parameters. We URL-encode via :func:`urllib.parse.urlencode`, so a
    Base64 payload (which contains ``+``, ``/`` and ``=``) is safely escaped.
    """
    if not payload_b64:
        raise ValueError("An unsigned transaction payload is required.")
    if len(payload_b64) > MAX_DEEPLINK_PAYLOAD:
        raise ValueError("Unsigned transaction payload is too large for a deep link.")
    params: dict[str, str] = {
        "transaction": payload_b64,
        "dapp_encryption_public_key": "",  # unused by the simple flow, kept for schema
    }
    if redirect_url:
        params["redirect_link"] = redirect_url
    query = urlencode({k: v for k, v in params.items() if v})
    return f"{base}/signAndSendTransaction?{query}"


def phantom_deep_link(payload_b64: str, *, redirect_url: str | None = None) -> str:
    """Return a Phantom mobile deep link that signs + sends ``payload_b64``."""
    return _build_deep_link(PHANTOM_DEEPLINK_BASE, payload_b64, redirect_url=redirect_url)


def solflare_deep_link(payload_b64: str, *, redirect_url: str | None = None) -> str:
    """Return a Solflare mobile deep link that signs + sends ``payload_b64``."""
    return _build_deep_link(SOLFLARE_DEEPLINK_BASE, payload_b64, redirect_url=redirect_url)


def build_sign_message(
    *,
    side: str,
    token_label: str,
    amount_sol: float,
    fee_sol: float,
    slippage_bps: int,
) -> str:
    """Render the plain-text confirmation card shown before handing off to sign."""
    verb = "Buy" if side == "buy" else "Sell"
    return (
        f"{verb} ready to sign\n"
        "----------\n"
        f"Token: {token_label}\n"
        f"Amount: {amount_sol:g} SOL\n"
        f"Fee ({fee_sol / amount_sol * 100:g}%): {fee_sol:g} SOL\n"
        f"Slippage: {slippage_bps / 100:g}%\n\n"
        "Tap a wallet below to sign and broadcast securely.\n"
        "Hypaspist never holds your keys or signs for you."
    )


def build_sign_keyboard_markup(
    *,
    nonce: str,
    code: str | None = None,
    base: str | None = None,
    payload_b64: str | None = None,
):
    """Return an ``InlineKeyboardMarkup`` for the signing handshake.

    The buttons point at the **nonce-only** signing page (:func:`signing_page_url`)
    — no transaction and no secret travel in the URL. When ``payload_b64`` is
    supplied (desktop fallback / tests) an extra deep-link button is added so a
    wallet can sign the raw payload directly.

    Imported lazily so this module stays import-light for tests that only need
    the pure URL builders.
    """
    from telegram import CopyTextButton, InlineKeyboardButton, InlineKeyboardMarkup

    page = signing_page_url(nonce, base=base, code=code)
    buttons = [
        InlineKeyboardButton("Sign with Phantom", url=page),
        InlineKeyboardButton("Sign with Solflare", url=page),
    ]
    rows = [buttons]
    if payload_b64:
        rows.append([
            InlineKeyboardButton(
                "Copy transaction",
                copy_text=CopyTextButton(text=payload_b64[:253]),
            )
        ])
    return InlineKeyboardMarkup(rows)