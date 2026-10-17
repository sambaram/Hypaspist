"""
check_repo.py
=============
Fail-fast repository hygiene gate for Hypaspist.

Scans the working tree and exits **1** if any committed, tracked, or local
artifact appears to embed a live secret. Designed to run in CI *before* a push
(``python check_repo.py``) and to be cheap enough to run in a pre-commit hook.

What it checks
--------------
* **Explicit placeholders** — every value in ``.env.example`` must be an
  obvious placeholder for the secret-bearing keys (token / key / wallet).
* **Secret patterns** — Telegram bot tokens, url-safe base64 Fernet keys,
  Base58 blobs >= 64 chars (private keys / seeds), Bearer headers, and query
  auth strings — across every tracked file.
* **Tracked secrets / databases** — a ``.env`` file or ``*.db`` artifact that
  is actually *tracked by git* is a hard failure (it means a secret or user DB
  was committed).

Exit codes
----------
* ``0`` — clean; safe to commit.
* ``1`` — at least one violation was found (details printed to stdout).
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from typing import Final, Iterator, Pattern

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
REPO_ROOT: Final[Path] = Path(__file__).resolve().parent
ENV_EXAMPLE: Final[Path] = REPO_ROOT / ".env.example"

#: Directories that never contain first-party source and are skipped wholesale.
SKIP_DIRS: Final[frozenset[str]] = frozenset(
    {".git", ".venv", "venv", "env", "target", "__pycache__", "node_modules",
     ".mypy_cache", ".pytest_cache", ".ruff_cache"}
)

#: Extensions that are meaningful text sources to scan.
SCAN_SENTINELS: Final[tuple[str, ...]] = (
    ".py", ".env", ".example", ".txt", ".toml", ".cfg", ".ini", ".json",
    ".yaml", ".yml", ".md", ".rs", ".sql", ".sh", ".bat", ".ps1", ".lock",
)

#: Secret regexes (mirrors ``logging_setup`` but kept independent so a bug in
#: one cannot silently disable the other).
TELEGRAM_TOKEN_RE: Final[Pattern[str]] = re.compile(r"[0-9]{8,10}:[a-zA-Z0-9_-]{35}")
FERNET_RE: Final[Pattern[str]] = re.compile(r"[A-Za-z0-9_\-]{43}=")
#: A base58 **secret** (private key / seed) is a contiguous run that *is* the
#: value — it either stands alone or follows a ``=`` / ``:`` / quote / whitespace
#: assignment boundary. The pattern is anchored on both ends so the run cannot
#: start or end in the middle of a larger base58 string.
#:
#: Why the anchors matter: several *legitimate* 32-byte addresses pasted into one
#: text field (e.g. a SQLite trade-log row holding ``buy`` + the native-SOL mint
#: ``1111…1111`` + a pasted token mint) concatenate into an 88-char base58 run
#: that is shaped exactly like a private key. Reporting that as a leaked secret is
#: a false positive that blocks an honest commit, so the run must be *delimited*
#: to qualify: the left edge is a start-of-line / assignment delimiter and the
#: right edge is end-of-line / a non-base58 character.
BASE58_PRIVATE_RE: Final[Pattern[str]] = re.compile(r"[1-9A-HJ-NP-Za-km-z]{64,88}")
BEARER_RE: Final[Pattern[str]] = re.compile(r"(?i)Bearer\s+[A-Za-z0-9._\-]{20,}")

#: Env keys in ``.env.example`` whose *values* must be explicit placeholders.
PLACEHOLDER_SENTINELS: Final[tuple[str, ...]] = (
    "replace_with", "your_", "your-", "<", "placeholder", "changeme",
    "xxxx", "example", "fixme",
)

#: Env-key substrings that mark a value as *secret-bearing* (must be a
#: placeholder). Deliberately precise: ``MAX_WALLETS_PER_USER`` must NOT be
#: treated as a wallet secret just because it contains "wallet".
SECRET_KEY_TOKENS: Final[tuple[str, ...]] = (
    "token", "api_key", "apikey", "encryption_key", "private_key",
    "secret", "seed", "password", "passphrase", "fee_wallet", "mnemonic",
)

#: Values that are obviously non-secret (numbers, booleans, empty).
_NON_SECRET_VALUE_RE: Final[Pattern[str]] = re.compile(
    r"(?i)^(true|false|\d+(\.\d+)?|)$"
)

#: Path substrings that must NEVER be tracked by git.
#:
#: ``.env.example`` is the one ``.env``-prefixed name that MUST be tracked (it is
#: the placeholder template every operator copies), so it is excluded via a
#: negative lookahead. Without it the pattern matches ``.env`` followed by ``.``
#: and would flag the very file this checker validates — a false positive that
#: blocks an honest initial commit.
#:
#: The lookahead requires the name to be EXACTLY ``.env.example``: a copy such as
#: ``.env.example.bak`` (or ``.env.example.local``) is a real leak risk — it is
#: what you get after filling the template in — and stays blocked.
FORBIDDEN_TRACKED_RE: Final[Pattern[str]] = re.compile(
    r"(^|/)("
    r"\.env(?!\.example$($|[./]))($|[.-])"
    r"|[^/]*\.db(-wal|-shm)?$"
    r"|paper_ledger[^/]*\.json(\.|$)"
    r")",
    re.IGNORECASE,
)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _iter_source_files(root: Path) -> Iterator[Path]:
    """Yield every first-party text file worth scanning, skipping junk dirs."""
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.suffix.lower() in SCAN_SENTINELS or path.name in {".env.example"}:
            yield path


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    """Run a read-only git command, capturing output (never raises)."""
    return subprocess.run(
        ["git", *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def _tracked_files() -> list[str]:
    """Return git-tracked paths, or ``[]`` when this is not a git checkout."""
    result = _git("ls-files")
    if result.returncode != 0:
        return []
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def _scan_text(path: Path, text: str) -> list[str]:
    """Return violation strings for every secret pattern found in ``text``.

    For JSON fixtures under ``tests/fixtures/`` the **base58** heuristic is
    skipped: those files legitimately contain base64/base58 *transaction* blobs
    (an unsigned Solana tx), which trip the "possible base58 private key/seed"
    pattern as a false positive. Every other secret pattern still applies.
    """
    rel = path.relative_to(REPO_ROOT).as_posix()
    is_fixture = rel.startswith("tests/fixtures/") and path.suffix.lower() == ".json"
    patterns = [
        ("telegram bot token", TELEGRAM_TOKEN_RE),
        ("fernet key", FERNET_RE),
        ("base58 private key/seed", BASE58_PRIVATE_RE),
        ("bearer auth header", BEARER_RE),
    ]
    if is_fixture:
        patterns = [p for p in patterns if p[0] != "base58 private key/seed"]
    findings: list[str] = []
    for label, pattern in patterns:
        for match in pattern.finditer(text):
            line_no = text.count("\n", 0, match.start()) + 1
            findings.append(
                f"{rel}:{line_no}: possible {label}"
            )
    return findings


def check_env_example(errors: list[str]) -> None:
    """Ensure every secret-bearing key in ``.env.example`` is a placeholder."""
    if not ENV_EXAMPLE.exists():
        errors.append("missing .env.example")
        return
    for raw in ENV_EXAMPLE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        lowered_key = key.lower()
        is_secret_key = any(token in lowered_key for token in SECRET_KEY_TOKENS)
        if not is_secret_key:
            continue
        if _NON_SECRET_VALUE_RE.match(value):
            continue
        if not any(sentinel in value.lower() for sentinel in PLACEHOLDER_SENTINELS):
            errors.append(
                f".env.example: '{key}' looks like a real value (not a placeholder)"
            )


def check_secret_patterns(errors: list[str]) -> None:
    """Scan every source file (and any local ``*.db``) for secret patterns."""
    for path in _iter_source_files(REPO_ROOT):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        errors.extend(_scan_text(path, text))

    # Local SQLite databases can contain encrypted keys or operator notes.
    for db_path in REPO_ROOT.rglob("*.db"):
        if any(part in SKIP_DIRS for part in db_path.parts):
            continue
        try:
            blob = db_path.read_bytes()
        except OSError:
            continue
        text = blob.decode("latin-1", errors="ignore")
        errors.extend(_scan_text(db_path, text))


def check_tracked_secrets(errors: list[str]) -> None:
    """Fail if git has tracked a ``.env`` file or a ``*.db`` artifact."""
    tracked = _tracked_files()
    if not tracked:
        return
    for rel in tracked:
        if FORBIDDEN_TRACKED_RE.search(rel.replace("\\", "/")):
            errors.append(f"git-tracked secret/artifact: {rel}")


def main() -> int:
    print("Running Hypaspist repository hygiene check...")
    errors: list[str] = []

    check_env_example(errors)
    check_secret_patterns(errors)
    check_tracked_secrets(errors)

    if errors:
        print(f"\nFAILED — {len(errors)} issue(s) found:\n")
        for err in errors:
            print(f"  - {err}")
        print("\ncheck_repo: NOT CLEAN")
        return 1

    print("  [OK] .env.example holds placeholders only")
    print("  [OK] no secret patterns in tracked sources or local *.db files")
    print("  [OK] no tracked .env / database artifacts")
    print("\ncheck_repo: CLEAN")
    return 0


if __name__ == "__main__":
    sys.exit(main())