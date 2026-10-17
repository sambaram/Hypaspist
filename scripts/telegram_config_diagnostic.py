"""
scripts/telegram_config_diagnostic.py
=====================================
Safe startup diagnostic for the Telegram bot token **without contacting Telegram**
and **without printing any part of the token**.

It reports only:
  * which configuration source supplied the token (process environment, .env, or
    missing);
  * whether the token is present;
  * whether its *shape* looks valid (``^\\d{8,10}:[A-Za-z0-9_-]{35}$``), without
    revealing any character of it;
  * whether a process-environment variable is shadowing ``.env`` (the
    ``override=False`` precedence) and from which working directory ``.env``
    would be read.

Read-only. It does not import ``bot``, does not build an ``Application``, and
makes no network calls. PAPER_ONLY and all trading safety controls are untouched.

Usage (from the repository root)::

    python scripts/telegram_config_diagnostic.py
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

# The same shape the logging redactor recognises for a Telegram bot token.
_TOKEN_SHAPE = re.compile(r"^\d{8,10}:[A-Za-z0-9_-]{35}$")
_VAR = "TELEGRAM_BOT_TOKEN"


def _dotenv_value(dotenv_path: Path) -> str | None:
    """Return the raw value for ``_VAR`` in ``.env`` (or ``None``).

    Parsing is intentionally minimal (``KEY=VALUE`` per line, ``#`` comments,
    optional surrounding quotes). The value is returned only for an in-process
    validity check and is **never** printed.
    """
    if not dotenv_path.is_file():
        return None
    try:
        text = dotenv_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        if key.strip() != _VAR:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        return value
    return None


def _describe(value: str | None) -> str:
    """Describe a token value without revealing any part of it."""
    if value is None:
        return "present=no"
    if not value:
        return "present=yes (empty)"
    shape_ok = bool(_TOKEN_SHAPE.match(value))
    return f"present=yes shape_valid={shape_ok} length_bucket={_bucket(len(value))}"


def _bucket(n: int) -> str:
    if n == 0:
        return "0"
    if n <= 20:
        return "1-20"
    if n <= 45:
        return "21-45"
    return "46+"


def _structural_hints(raw: str) -> list[str]:
    """Return structural hints about a token value WITHOUT revealing any of it.

    These distinguish the common causes of a shape-invalid token so the operator
    knows the minimal fix. No character of the value is printed — only structural
    facts (lengths, presence of a separator, charset class).
    """
    hints: list[str] = []
    value = raw.strip()
    if raw != value:
        hints.append("value has leading/trailing whitespace (dotenv strips it)")
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        hints.append("value appears wrapped in quotes")
    if value and ":" not in value:
        hints.append("value has no ':' separator (a bot token is <digits>:<35 chars>)")
        return hints
    if ":" in value:
        prefix, _, suffix = value.partition(":")
        if not prefix.isdigit():
            hints.append("the part before ':' is not all digits")
        elif not (8 <= len(prefix) <= 10):
            hints.append(
                f"the digits before ':' number {len(prefix)} ({_bucket(len(prefix))} bucket); "
                "a bot id is typically 8-10 digits"
            )
        if len(suffix) != 35:
            hints.append(
                f"the secret after ':' is {len(suffix)} chars ({_bucket(len(suffix))} bucket); "
                "a bot token secret is exactly 35 chars — likely an incomplete or over-long paste"
            )
        if suffix and not re.fullmatch(r"[A-Za-z0-9_-]+", suffix):
            hints.append("the secret after ':' contains characters outside [A-Za-z0-9_-]")
    if re.search(r"\s", value):
        hints.append("value contains internal whitespace")
    lowered = value.lower()
    if any(m in lowered for m in ("your", "placeholder", "changeme", "xxx", "<", "example")):
        hints.append("value looks like a placeholder copied from .env.example")
    return hints


def main() -> int:
    cwd = Path.cwd()
    dotenv_path = (cwd / ".env").resolve()

    print("Hypaspist Telegram configuration diagnostic (no network, no secrets)")
    print(f"  expected variable   : {_VAR}")
    print(f"  working directory   : {cwd}")
    print(f"  .env path consulted : {dotenv_path}")
    print(f"  .env exists         : {dotenv_path.is_file()}")

    proc_value = os.environ.get(_VAR)
    env_value = _dotenv_value(dotenv_path)

    # Which source is actually used? load_dotenv(override=False) means the
    # process environment WINS when it is set (even to an empty string).
    if proc_value is not None:
        source = "process environment"
        effective = proc_value
        shadowing = env_value is not None and proc_value.strip() != (env_value or "").strip()
    elif env_value is not None:
        source = ".env"
        effective = env_value
        shadowing = False
    else:
        source = "missing"
        effective = None
        shadowing = False

    print(f"  configuration source: {source}")
    print(f"  token               : {_describe(effective)}")
    if proc_value is not None:
        print(f"  process env present : yes ({_describe(proc_value)})")
    if env_value is not None:
        print(f"  .env value present  : yes ({_describe(env_value)})")
    if shadowing:
        print("  WARNING             : a process-environment variable is shadowing the")
        print("                        .env value (load_dotenv uses override=False).")

    # Structural hints (never reveal the value) when it is present but invalid.
    if effective is not None and effective and not _TOKEN_SHAPE.match(effective):
        hints = _structural_hints(effective)
        if hints:
            print("  structural hints    :")
            for h in hints:
                print(f"    - {h}")

    if source == "missing":
        print("\nRESULT: MISSING — set TELEGRAM_BOT_TOKEN in the process environment")
        print("        or in the .env file at the path above.")
        return 2
    if not effective or not _TOKEN_SHAPE.match(effective):
        print("\nRESULT: PRESENT BUT INVALID SHAPE — Telegram will reject it at")
        print("        startup with InvalidToken/Unauthorized. Replace it with the")
        print("        full token from @BotFather (format <digits>:<35 chars>).")
        return 3
    print("\nRESULT: OK — token present and shape-valid (no Telegram API called).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
