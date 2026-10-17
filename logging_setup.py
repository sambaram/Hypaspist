"""
logging_setup.py
================
Centralised, security-first logging configuration for Hypaspist.

Security posture
----------------
* **Redaction on the record itself** — :class:`LoggingFilter` rewrites every
  :class:`logging.LogRecord` *before* it reaches any handler, so an accidental
  ``log.info("...token %s", url)`` can never leak the secret to a file, a
  stream, Sentry, or a third-party handler.
* **Noise muting** — the low-level HTTP transports used by
  ``python-telegram-bot`` (``httpx``/``httpcore``) and the web gateway
  (``aiohttp.access``) log the fully-qualified request URL, which embeds the
  Telegram bot token. Those loggers are pinned to ``WARNING`` so URLs are never
  emitted in the first place.

The module is import-safe (it only touches the stdlib) so ``bot.py`` and the
offline test-suite can both import it without a populated ``.env``.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Final, Pattern

# --------------------------------------------------------------------------- #
# Redaction canaries
# --------------------------------------------------------------------------- #
#: Telegram bot tokens: ``<bot_id>:<35 url-safe chars>``.
TELEGRAM_TOKEN_RE: Final[Pattern[str]] = re.compile(r"\d{8,10}:[A-Za-z0-9_-]{35}")

#: Query-string auth material — ``?api-key=...`` / ``&token=...`` / ``key=...``.
QUERY_AUTH_RE: Final[Pattern[str]] = re.compile(
    r"(?i)([?&](?:api[-_]?key|token|access[-_]?token|auth|key)=)([^&\s\"']+)"
)

#: Inline HTTP Authorization headers — ``Authorization: Bearer <token>``.
BEARER_RE: Final[Pattern[str]] = re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9._\-]+)")

#: url-safe base64 Fernet key (44 chars, trailing ``=`` padding).
#: Placed *before* the greedy Base58 rule so a Fernet key is tagged as such.
FERNET_RE: Final[Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_\-])([A-Za-z0-9_\-]{43}=)(?![A-Za-z0-9_\-=])"
)

#: Base58 blob (Solana/XRP alphabet, no ``0OIl``) of 64+ characters. This
#: deliberately does NOT overlap the Fernet alphabet above.
BASE58_RE: Final[Pattern[str]] = re.compile(
    r"(?<![1-9A-HJ-NP-Za-km-z])([1-9A-HJ-NP-Za-km-z]{64,})(?![1-9A-HJ-NP-Za-km-z])"
)

#: The literal placeholder the redactor writes in place of a matched secret.
REDACTED: Final[str] = "[REDACTED]"

#: Canonical substitution order. Telegram tokens are consumed first so their
#: ``:`` delimiter can never be swallowed by the Base58 rule.
_REDACTIONS: Final[tuple[tuple[Pattern[str], str], ...]] = (
    (TELEGRAM_TOKEN_RE, REDACTED),
    (QUERY_AUTH_RE, rf"\1{REDACTED}"),
    (BEARER_RE, rf"\1{REDACTED}"),
    (FERNET_RE, REDACTED),
    (BASE58_RE, REDACTED),
)


def scrub(text: str) -> str:
    """Return ``text`` with every recognised secret class replaced by a marker.

    Pure and idempotent: applying it twice yields the same string because the
    :data:`REDACTED` marker cannot re-match any pattern.
    """
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


class LoggingFilter(logging.Filter):
    """A :class:`logging.Filter` that rewrites secrets out of every record.

    Installed on the **root logger** so it runs exactly once per record,
    regardless of which handler ultimately renders it.
    """

    def filter(self, record: logging.LogRecord) -> bool:  # noqa: A003 - stdlib API
        # 1) Scrub the message template (always a string). We must NOT coerce
        #    ``record.args`` to ``str``: doing so turns an ``int`` destined for
        #    ``%d`` into a str and makes the later ``record.msg % record.args``
        #    raise ``TypeError`` (e.g. "Worker pool started with %d workers.").
        record.msg = scrub(str(record.msg))
        if record.args:
            record.args = self._scrub_args(record.args)

        # 2) Scrub any already-rendered text a formatter may have cached. We do
        #    NOT call ``record.getMessage()`` here: it eagerly applies ``%``
        #    formatting and would both defeat lazy formatting and risk raising on
        #    a caller's own format mismatch. The handler's formatter renders the
        #    (now redacted) template + args normally.
        rendered = getattr(record, "message", None)
        if isinstance(rendered, str) and rendered:
            record.message = scrub(rendered)

        # 3) Defence-in-depth: redact the fully-rendered exception traceback too.
        if record.exc_info and record.exc_text is None:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        if record.exc_text:
            record.exc_text = scrub(record.exc_text)

        # 4) Never drop a record — we only mutate it.
        return True

    @classmethod
    def _scrub_args(cls, args: Any) -> Any:
        """Redact secrets in log args **without changing their types**.

        Strings are scrubbed in place (still ``str``); non-string scalars
        (``int``/``float``/``bool``/``None``) are returned untouched so ``%d`` /
        ``%f`` / ``%.2f`` formatting keeps working. Mappings cover
        ``log.info("%(x)s", {"x": ...})`` and sequences/tuples cover ``*args``.
        """
        if isinstance(args, dict):
            return {k: cls._scrub_args(v) for k, v in args.items()}
        if isinstance(args, (tuple, list)):
            return args.__class__(cls._scrub_args(a) for a in args)
        if isinstance(args, str):
            return scrub(args)
        # int / float / bool / None / other objects: leave the value AND its type
        # exactly as the caller supplied them.
        return args


#: Low-level loggers that emit raw request URLs (and therefore the bot token).
NOISY_LOGGERS: Final[tuple[str, ...]] = (
    "httpx",
    "httpcore",
    "telegram",
    "aiohttp.access",
)


def mute_noisy_loggers(level: int = logging.WARNING) -> None:
    """Pin transport-level loggers to ``level`` (default ``WARNING``)."""
    for name in NOISY_LOGGERS:
        logging.getLogger(name).setLevel(level)


def configure_logging(
    level: int = logging.INFO,
    *,
    log_format: str = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    noisy_level: int = logging.WARNING,
) -> logging.Filter:
    """Install the redaction filter and mute noisy transports exactly once.

    Idempotent: repeated calls do not stack duplicate filters/handlers, so the
    ``bot.py`` entry point and the ``post_init`` lifecycle hook can both call it
    without ever producing duplicated log lines. Returns the installed filter
    (also handy for tests that want to ``removeFilter`` afterwards).
    """
    root = logging.getLogger()

    # Ensure a single stream handler exists at the requested level.
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter(log_format))
        root.addHandler(handler)
    else:
        for h in root.handlers:
            if h.formatter is None:
                h.setFormatter(logging.Formatter(log_format))
    root.setLevel(level)

    # Install the redaction filter exactly once (idempotent by type).
    installed: LoggingFilter = install(root)

    mute_noisy_loggers(noisy_level)
    return installed


def install(root: logging.Logger | None = None) -> LoggingFilter:
    """Attach a single :class:`LoggingFilter` so every record is scrubbed.

    The filter is attached to the logger **and** every handler it owns. This
    matters because CPython only runs a *logger's own* filters for records the
    logger itself emits — records emitted by child loggers (e.g.
    ``logging.getLogger("trading")``) propagate straight to the root handlers,
    skipping the root logger's filter list. Handler-level filters, by contrast,
    run for every record the handler processes, giving us a true global net.
    """
    target = root if root is not None else logging.getLogger()

    existing = list(target.filters)
    installed = next((f for f in existing if isinstance(f, LoggingFilter)), None)
    if installed is None:
        installed = LoggingFilter()
        target.addFilter(installed)

    # Mirror the filter onto every handler so child-logger records are scrubbed.
    for handler in target.handlers:
        if not any(isinstance(f, LoggingFilter) for f in handler.filters):
            handler.addFilter(installed)

    return installed