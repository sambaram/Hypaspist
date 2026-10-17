"""
config.py
=========
Centralised, fail-fast configuration for the Hypaspist Solana sniping bot.

Design goals
------------
* **Single source of truth** — every module imports the module-level singleton
  ``settings`` instead of reading ``os.environ`` directly. This makes tests and
  audits trivial (one file to review for secret handling).
* **Fail fast, fail loud** — a misconfigured bot must not boot half-way and
  start moving real money. All validation happens at import time and raises
  :class:`ConfigError` with an actionable message.
* **Secrets never leak** — :meth:`Settings.safe_summary` produces a redacted
  view suitable for logs / the ``/debug`` command. ``__repr__`` is also
  redacted so a stray ``log.info(settings)`` cannot dump the bot token or
  Fernet key.
"""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Final

from dotenv import load_dotenv

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #
#: The canonical Solana wrapped-SOL mint — used as the ``inputMint`` for buys
#: and the ``outputMint`` for sells. Native SOL is auto-wrapped/unwrapped by
#: Jupiter when ``wrapAndUnwrapSol`` is enabled.
WSOL_MINT: Final[str] = "So11111111111111111111111111111111111111112"

#: Lamports per SOL.
LAMPORTS_PER_SOL: Final[int] = 1_000_000_000

#: Solana addresses are base58 and 32..44 chars. 32 is the all-zero Pubkey, 44
#: is the practical maximum for a 32-byte value.
_SOLANA_ADDRESS_MIN: Final[int] = 32
_SOLANA_ADDRESS_MAX: Final[int] = 44

#: Base58 alphabet (Bitcoin/Solana variant — no 0, O, I, l).
_BASE58_ALPHABET: Final[str] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

#: Fernet keys are url-safe base64 of 32 raw bytes -> always 44 characters.
_FERNET_KEY_LEN: Final[int] = 44

#: AES-256-GCM master key length in raw bytes (the burner-wallet vault key).
_AES256_KEY_BYTES: Final[int] = 32

# --------------------------------------------------------------------------- #
# AUTOMATED TRADING (burner wallets + Jito MEV)
# --------------------------------------------------------------------------- #
#: Jito's official **tip accounts** (mainnet-beta). A bundle must transfer SOL to
#: exactly one of these addresses for the block engine to consider it. Verified
#: against Jito's published ``getTipAccounts`` list. The dispatcher picks one at
#: random per bundle (a fixed tip account is a public fingerprint).
JITO_TIP_ACCOUNTS: Final[tuple[str, ...]] = (
    "96gYZGLnJYVFmbjzopPSU6QiEV5fGqZNyN9nmNhvrZU5",
    "HFqU5x63VTqvQss8hp11i4wVV8bD44PvwucfZ2bU7gRe",
    "Cw8CFyM9FkoMi7K7Crf6HNQqf4uEMzpKw6QNghXLvLkY",
    "ADaUMid9yfUytqMBgopwjb2DTLSokTSzL1zt6iGPaS49",
    "DfXygSm4jCyNCybVYYK6DwvWqjKee8pbDmJGcLWNDXjh",
    "ADuUkR4vqLUMWXxW9gh6D6L8pMSawimctcNZ5pGwDcEt",
    "DttWaMuVvTiduZRnguLF7jNxTgiMBZ1hyAumKUiL2KRL",
    "3AVi9Tg9Uo68tJfuvoKvqKNWKkC5wPdSSdeBnizKZ6jT",
)

#: Jito Block Engine ``sendBundle`` endpoints by region. The dispatcher fails
#: over across these so a single-region outage cannot block a sell. Ordering is
#: significant: the EU pair (Amsterdam, Frankfurt) is listed **first** because
#: the recommended production VPS sits in Europe — we want the lowest-ping engine
#: to win the sticky-preference race on the very first bundle.
#: ``JITO_BLOCK_ENGINE_URL`` in ``.env`` pins one explicitly (highest priority);
#: ``JITO_REGION`` selects which region is tried first (default ``frankfurt``).
JITO_REGIONS: Final[dict[str, str]] = {
    "frankfurt": "https://frankfurt.mainnet.block-engine.jito.wtf",
    "amsterdam": "https://amsterdam.mainnet.block-engine.jito.wtf",
    "ny": "https://ny.mainnet.block-engine.jito.wtf",
    "tokyo": "https://tokyo.mainnet.block-engine.jito.wtf",
}

#: Default region for a European deployment (see :attr:`Settings.jito_endpoints`).
JITO_DEFAULT_REGION: Final[str] = "frankfurt"

#: Trading-mode values. ``notify`` keeps the legacy non-custodial behaviour
#: (build unsigned, hand the user a signing link). ``auto`` enables the burner
#: wallet: the server signs and broadcasts, which is what makes sub-second
#: sniping / TP-SL possible.
TRADING_MODE_NOTIFY: Final[str] = "notify"
TRADING_MODE_AUTO: Final[str] = "auto"
TRADING_MODES: Final[frozenset[str]] = frozenset({TRADING_MODE_NOTIFY, TRADING_MODE_AUTO})

#: Multi-tier referral split (Phase 5). Each entry is the fraction of the
#: **collected fee** routed to that referral tier, in order (tier 1, 2, 3).
#: The remainder (1 - sum) always goes to ``OWNER_FEE_WALLET``. Sum must be < 1.
#: Default: 25% / 15% / 5% = 45% to referrers, 55% to the owner.
REFERRAL_TIER_SHARES: Final[tuple[float, ...]] = (0.25, 0.15, 0.05)

#: How the tier shares are derived from a single operator knob,
#: ``REFERRAL_SPLIT_PERCENTAGE`` (the tier-1 share). Tier 2 receives half of the
#: tier-1 share and tier 3 one fifth, so the total routed to referrers is
#: ``1.7 * tier1``. With the 0.40 default that is 40 / 20 / 8 = 68% of the fee to
#: referrers and 32% to the owner, inside the 40-50% launch band.
REFERRAL_TIER_FALLS_OFF: Final[tuple[float, ...]] = (1.0, 0.5, 0.2)

#: The largest ``REFERRAL_SPLIT_PERCENTAGE`` we allow. The derived total must stay
#: below 1.0 so the owner always keeps a non-zero remainder; 0.90 * 1.7 = 1.53 is
#: already impossible, so the true ceiling is 1 / 1.7. We expose the round 0.90
#: bound in the docs and enforce the *derived* total separately.
REFERRAL_SPLIT_MAX: Final[float] = 0.90


def derive_referral_tier_shares(tier1_share: float) -> tuple[float, ...]:
    """Expand a single tier-1 share into the full 3-tier share tuple.

    ``REFERRAL_SPLIT_PERCENTAGE`` is the operator-facing knob; this is the one
    place that turns it into the per-tier fractions ``trading`` and
    ``referral`` consume, so the UI text, the fee split and the config
    validation can never disagree about the schedule.

    Raises :class:`ConfigError` when the tier-1 share is out of range or the
    derived total would leave the owner with nothing (or worse, over-allocate
    the fee).
    """
    if not (0.0 <= tier1_share < 1.0):
        raise ConfigError(
            f"REFERRAL_SPLIT_PERCENTAGE must be in [0, 1); got {tier1_share!r}."
        )
    shares = tuple(tier1_share * f for f in REFERRAL_TIER_FALLS_OFF)
    total = sum(shares)
    if total >= 1.0:
        raise ConfigError(
            f"REFERRAL_SPLIT_PERCENTAGE={tier1_share} allocates {total:.4f} of the "
            "fee to referrers, leaving nothing for OWNER_FEE_WALLET. Lower it so "
            "the derived total stays below 1.0."
        )
    return shares

#: Pump.fun bonding-curve program (Phase 2 sniper log subscription + Phase 8
#: discovery). This is the well-known, on-chain Pump.fun program id. It decodes
#: to exactly 32 bytes; an earlier placeholder value was a *truncated/garbled*
#: base58 string that JSON-RPC rejected with ``-32602 WrongSize``.
PUMP_FUN_PROGRAM: Final[str] = "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P"
#: Raydium Liquidity Pool V4 AMM program (Phase 2 sniper + migration target).
#: Same authoritative value already used by ``copy_trade.SWAP_PROGRAMS``.
RAYDIUM_V4_PROGRAM: Final[str] = "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8"

#: Pump.fun **PumpSwap / AMM** program (the post-migration AMM). Verified from the
#: official Pump.fun public IDL ``pump_amm.json`` (``"address"`` field).
#: ``create_pool`` creates the pool a bonding-curve coin migrates into.
PUMP_AMM_PROGRAM: Final[str] = "pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA"
#: Raydium **CPMM** (constant-product) program. Verified from the official
#: ``raydium-io/raydium-cp-swap`` source: ``declare_id!("CPMMoo8L3F4NbTegBC")``
#: (mainnet branch; devnet is ``DRaycpLY18LhpbydsBWbVJtxpNv9oXPgjRSfpF2bWpYb``).
#: Pool creation is the Anchor ``initialize`` instruction; the program emits only
#: ``LpChangeEvent`` and ``SwapEvent`` (no pool-creation event).
RAYDIUM_CPMM_PROGRAM: Final[str] = "CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C"

#: Anchor **event discriminators** (first 8 bytes of a ``Program data:`` log line)
#: for the authoritative creation/migration signals. Verified against the official
#: Pump.fun public IDL (``idl/pump.json`` / ``idl/pump_amm.json``) and confirmed on
#: live mainnet logs (a live sample matched ``TradeEvent`` exactly). Anything not
#: listed here is treated as an **unrecognised** program-data event, never guessed.
PUMPFUN_EVENT_DISCRIMINATORS: Final[dict[str, tuple[int, ...]]] = {
    # pump.json -> events.CreateEvent  (coin creation on the bonding curve)
    "CreateEvent": (27, 114, 169, 77, 222, 235, 99, 118),
    # pump.json -> events.CompleteEvent (bonding curve completed)
    "CompleteEvent": (95, 114, 97, 156, 212, 46, 152, 8),
    # pump.json -> events.CompletePumpAmmMigrationEvent (migrated to PumpSwap)
    "CompletePumpAmmMigrationEvent": (189, 233, 93, 185, 92, 148, 234, 148),
    # pump.json -> events.TradeEvent (used only to recognise a trade, not a launch)
    "TradeEvent": (189, 219, 127, 211, 78, 230, 97, 238),
    # pump_amm.json -> events.CreatePoolEvent (PumpSwap pool created)
    "CreatePoolEvent": (177, 49, 12, 210, 160, 118, 167, 116),
}


#: Pump.fun bonding-curve ``global`` account (PDA of the program seeded with the
#: literal ``global``). Owns the fee-recipient wallets a ``buy``/``sell`` must
#: pass. Verified: ``Pubkey.find_program_address([b"global"], PUMP_FUN_PROGRAM)``.
#: Computed at import time by :mod:`direct_router` rather than hard-coded, so a
#: program-id change cannot silently leave a stale PDA behind.

#: Anchor instruction discriminators for the two Pump.fun bonding-curve swaps we
#: build. Derived from the official public IDL (``idl/pump.json``):
#: ``sha256("global:buy")[:8]`` and ``sha256("global:sell")[:8]``. Both are
#: verified at import time in :mod:`direct_router` against the IDL bytes, so a
#: transcription typo fails loudly instead of building one wrong instruction.
PUMPFUN_BUY_DISCRIMINATOR: Final[tuple[int, ...]] = (102, 6, 61, 18, 1, 218, 235, 234)
PUMPFUN_SELL_DISCRIMINATOR: Final[tuple[int, ...]] = (51, 230, 133, 164, 1, 127, 131, 173)

#: Raydium AMM v4 instruction discriminators (the ``u8`` tag that prefixes the
#: instruction data in the on-chain program; enum index in ``AmmInstruction``).
#: ``SwapBaseIn`` == 9 and ``SwapBaseOut`` == 11.
RAYDIUM_SWAP_BASE_IN: Final[int] = 9
RAYDIUM_SWAP_BASE_OUT: Final[int] = 11

#: The well-known mainnet addresses a Raydium v4 swap needs that are *not*
#: derivable from the mint (the program's own config/open-orders accounts are
#: resolved per pool at runtime; these two are protocol constants):
RAYDIUM_AUTHORITY: Final[str] = "5Q544fKrFoe6tsEbD7S8EmxGTJYAKtTVhAW5Q5pge4j1"
RAYDIUM_OPENBOOK_PROGRAM: Final[str] = "srmqPvymJeFKQ4zGQed1GFppgkRHL9kaELCbyksJtPX"
RAYDIUM_SERUM_PROGRAM: Final[str] = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"

#: Expected cluster genesis hashes (from ``getGenesisHash``). Marketing/aliased
#: RPC hostnames are NOT proof of the intended cluster, so a read-only
#: ``getGenesisHash`` check compares the endpoint's hash against these. Source:
#: the canonical Solana Cluster RPC endpoints documentation.
CLUSTER_GENESIS_HASHES: Final[dict[str, str]] = {
    "mainnet": "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
    "devnet": "EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
    "testnet": "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY",
}


def validate_solana_pubkey(address: str) -> bool:
    """Return ``True`` iff ``address`` is a valid base58 Solana public key.

    Uses the project's existing parser (``solders.pubkey.Pubkey`` via
    ``wallet.public_key_from_base58``) so a *configured* program id is held to
    exactly the same standard the RPC applies. Imported lazily to keep
    ``config`` import-safe when ``solders`` is unavailable (tests, tooling).
    """
    try:
        from wallet import public_key_from_base58

        public_key_from_base58(address)
        return True
    except Exception:  # noqa: BLE001 - any parse failure == invalid
        return False


def expected_genesis_for(network: str) -> str | None:
    """Return the expected genesis hash for ``network``, or ``None`` if unknown."""
    return CLUSTER_GENESIS_HASHES.get((network or "").strip().lower())


class ConfigError(RuntimeError):
    """Raised when the environment is missing or holds an invalid value.

    Raising a dedicated type (instead of ``SystemExit`` / bare ``Exception``)
    lets ``bot.py`` print a friendly operator message and lets unit tests assert
    on configuration failures precisely.
    """


# --------------------------------------------------------------------------- #
# Parsing helpers
# --------------------------------------------------------------------------- #
def _require_env(name: str) -> str:
    """Return a mandatory env var or raise a descriptive :class:`ConfigError`."""
    value = os.getenv(name, "").strip()
    if not value:
        raise ConfigError(
            f"Missing required environment variable '{name}'. "
            f"Did you copy .env.example to .env and fill it in?"
        )
    return value


def _get_float(name: str, default: float) -> float:
    """Parse an optional float env var, raising on malformed input."""
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ConfigError(f"Environment variable '{name}' must be a number, got {raw!r}.") from exc


def _get_int(name: str, default: int) -> int:
    """Parse an optional integer env var, raising on malformed input."""
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"Environment variable '{name}' must be an integer, got {raw!r}.") from exc


def _get_bool(name: str, default: bool) -> bool:
    """Parse a permissive boolean env var (true/1/yes/on vs false/0/no/off)."""
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    if raw in {"1", "true", "yes", "on", "y"}:
        return True
    if raw in {"0", "false", "no", "off", "n"}:
        return False
    raise ConfigError(f"Environment variable '{name}' must be a boolean, got {raw!r}.")


def _get_optional_int(name: str) -> int | None:
    """Parse an optional integer env var that may legitimately be unset/blank."""
    raw = os.getenv(name, "").strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"Environment variable '{name}' must be an integer, got {raw!r}.") from exc


def _get_int_set(name: str) -> frozenset[int]:
    """Parse a comma-separated list of integers into a frozenset.

    Used for allow-lists such as ``ADMIN_USER_IDS``. Unset/blank yields the empty
    set — callers treat that as "nobody is authorised" (fail closed) rather than
    "everybody is authorised". A malformed entry raises so a typo makes the bot
    refuse to boot instead of silently dropping an operator.
    """
    raw = os.getenv(name, "").strip()
    if not raw:
        return frozenset()
    values: set[int] = set()
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        try:
            values.add(int(token))
        except ValueError as exc:
            raise ConfigError(
                f"Environment variable '{name}' must be a comma-separated list of "
                f"integers, got {token!r}."
            ) from exc
    return frozenset(values)


def _is_valid_solana_address(value: str) -> bool:
    """Cheap, dependency-free sanity check for a base58 Solana public key.

    This intentionally does NOT try to fully decode the key — that is the job of
    ``solders.pubkey.Pubkey`` when we actually use it. It exists to catch the
    classic operator mistakes: pasted placeholders, truncated keys, or pasting a
    *private* key / mnemonic / browser URL into ``OWNER_FEE_WALLET``.
    """
    if not (_SOLANA_ADDRESS_MIN <= len(value) <= _SOLANA_ADDRESS_MAX):
        return False
    return all(ch in _BASE58_ALPHABET for ch in value)


def _optional_fernet_key(name: str) -> bytes | None:
    """Parse an optional Fernet key env var, validating it via ``Fernet()``.

    Returns ``None`` when unset/blank. Raises :class:`ConfigError` on a malformed
    value so a typo cannot silently disable backups.
    """
    raw = os.getenv(name, "").strip()
    if not raw:
        return None
    try:
        from cryptography.fernet import Fernet

        key = raw.encode("ascii")
        if len(key) != _FERNET_KEY_LEN:
            raise ValueError("wrong length")
        Fernet(key)  # full validation
        return key
    except Exception as exc:  # noqa: BLE001
        raise ConfigError(
            f"{name} must be a 44-character url-safe base64 Fernet key. "
            'Generate one with: python -c "from cryptography.fernet import Fernet; '
            'print(Fernet.generate_key().decode())"'
        ) from exc


def _optional_fernet_keys(name: str) -> tuple[bytes, ...]:
    """Parse a comma-separated list of Fernet keys (decrypt-only rotations)."""
    raw = os.getenv(name, "").strip()
    if not raw:
        return ()
    keys: list[bytes] = []
    for piece in raw.split(","):
        piece = piece.strip()
        if not piece:
            continue
        try:
            from cryptography.fernet import Fernet

            key = piece.encode("ascii")
            if len(key) != _FERNET_KEY_LEN:
                raise ValueError("wrong length")
            Fernet(key)
            keys.append(key)
        except Exception as exc:  # noqa: BLE001
            raise ConfigError(f"{name} contains an invalid Fernet key.") from exc
    return tuple(keys)


def _aes256_key(name: str, *, required: bool) -> bytes:
    """Parse an AES-256-GCM master key (base64 or hex, 32 raw bytes).

    Accepted encodings (both 32 raw bytes):

    * **base64 / url-safe base64** (44 chars, e.g. ``Fernet.generate_key()``
      output — its first 32 bytes ARE a valid AES-256 key, so an operator can
      reuse one generator for both keys).
    * **hex** (64 chars).

    The returned value is the raw 32-byte key, never the textual form, so it can
    be handed straight to ``AESGCM``. Raises :class:`ConfigError` on a malformed
    value: a wrong-length key would silently weaken every burner wallet.

    When ``required`` is false and the value is unset, a 32-byte zero key is
    returned. That placeholder is *deliberately* unusable in practice and
    ``Settings`` refuses auto-signing with it — see :meth:`Settings.burner_key`.
    """
    raw = os.getenv(name, "").strip()
    if not raw:
        if required:
            raise ConfigError(
                f"Missing required environment variable '{name}'. "
                "Generate one with: python -c \"import os,base64; "
                "print(base64.urlsafe_b64encode(os.urandom(32)).decode())\""
            )
        return b"\x00" * _AES256_KEY_BYTES

    decoded: bytes | None = None

    # 1) base64 / urlsafe-base64 (Fernet.generate_key() is exactly this).
    try:
        import base64

        padded = raw + "=" * (-len(raw) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception:  # noqa: BLE001 - fall through to hex
        decoded = None

    # 2) hex.
    if decoded is None or len(decoded) != _AES256_KEY_BYTES:
        try:
            candidate = bytes.fromhex(raw)
            if len(candidate) == _AES256_KEY_BYTES:
                decoded = candidate
        except ValueError:
            decoded = None

    if decoded is None or len(decoded) != _AES256_KEY_BYTES:
        raise ConfigError(
            f"{name} must decode to exactly 32 raw bytes (AES-256). Provide a "
            "44-character url-safe base64 key or a 64-character hex key."
        )
    return decoded


def _endpoint_host(url: str) -> str:
    """Return only the host of a URL (drops scheme, path, query, credentials).

    Defined here (not imported from ``rpc_health``) to avoid a circular import:
    ``rpc_health`` imports from ``config`` at module load.
    """
    if not url:
        return ""
    without_scheme = url.split("://", 1)[-1]
    return without_scheme.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]


def detect_network_mismatch(rpc_url: str, network: str) -> str | None:
    """Heuristic: return a warning when the RPC host obviously targets another cluster.

    Advisory hostname check only (``mainnet`` in a devnet run, or vice-versa).
    The authoritative cluster check remains the genesis-hash probe in
    ``rpc_health``. Never changes config; the caller decides whether to fail.
    """
    host = _endpoint_host(rpc_url).lower()
    net = (network or "").strip().lower()
    if not host:
        return None
    if net == "devnet" and "mainnet" in host:
        return (
            "RPC host looks like a mainnet endpoint but NETWORK=devnet. "
            "Set SOLANA_RPC_URL to a devnet endpoint, or set NETWORK=mainnet."
        )
    if net == "mainnet" and ("devnet" in host or "testnet" in host):
        return (
            "RPC host looks like a devnet/testnet endpoint but NETWORK=mainnet. "
            "Set SOLANA_RPC_URL to a mainnet endpoint, or set NETWORK=devnet."
        )
    return None


def _redact(secret: str | None, keep: int = 4) -> str:
    """Return a ``abcd…wxyz`` style fingerprint of a secret for safe logging."""
    if not secret:
        return "<unset>"
    if len(secret) <= keep * 2:
        return "*" * len(secret)
    return f"{secret[:keep]}…{secret[-keep:]}"


# --------------------------------------------------------------------------- #
# Settings dataclass
# --------------------------------------------------------------------------- #
@dataclass(frozen=True, slots=True)
class Settings:
    """Immutable, validated runtime configuration.

    Instantiated once via :func:`load_settings`. ``slots=True`` keeps the object
    tiny and, combined with ``frozen=True``, guarantees no code path can mutate
    a live config value at runtime.
    """

    # --- Telegram ---
    telegram_bot_token: str

    # --- Solana ---
    solana_rpc_url: str
    solana_wss_url: str

    # --- Revenue routing ---
    owner_fee_wallet: str
    fee_percentage: float



    # --- Jupiter ---
    jupiter_api_base: str
    jupiter_api_key: str | None

    # --- Trading defaults ---
    default_slippage_bps: int
    priority_fee_micro_lamports: int
    min_sol_reserve: float
    max_single_buy_sol: float

    # --- Worker pool ---
    worker_pool_size: int
    worker_queue_maxsize: int

    # --- Admin & copy-trade ---
    admin_telegram_id: int | None


    copy_trade_poll_seconds: int
    copy_trade_delay_ms: int

    # --- Phase 1: limit orders / TP-SL / DCA ---
    limit_order_poll_seconds: float
    max_wallets_per_user: int

    # --- Phase 2: sniper ---
    sniper_enabled: bool

    # --- Phase 4: web gateway ---
    web_enabled: bool
    web_host: str
    web_port: int

    # --- Ops ---
    database_path: str
    log_level: str

    # --- Network / safety flags (non-custodial deployment guard) ---
    network: str                      # "devnet" | "mainnet"
    mainnet_ack: bool                 # operator acknowledges mainnet risks

    # --- Backup / encryption (Phase 4-5) ---
    backup_key: bytes | None          # Fernet key for DB backups (may be unset)
    backup_key_old: tuple[bytes, ...] # prior keys, decrypt-only (rotation)
    backup_dir: str
    backup_interval_hours: int
    backup_keep: int

    # --- Web gateway security (Phase 6) ---
    web_behind_tls: bool
    web_token_ttl_seconds: int
    web_rate_limit_per_min: int

    # --- Abuse protection (Phase 7) ---
    rate_limit_actions: int           # actions allowed per window
    rate_limit_window_seconds: int
    require_terms: bool               # gate trading behind T&C acceptance

    # --- Phase 8: LOCAL LIVE-DATA PAPER SNIPER (simulated execution only) ---
    # Every field below configures the *local* paper sniper. None of them can
    # enable real signing/broadcasting: the paper engine never reaches that code.
    paper_sniper_ledger_path: str
    paper_sniper_starting_balance_sol: float
    paper_sniper_position_sol: float
    paper_sniper_max_concurrent: int
    paper_sniper_max_total_exposure_sol: float
    paper_sniper_max_daily_loss_sol: float
    paper_sniper_max_token_age_seconds: int
    paper_sniper_min_liquidity_usd: float
    paper_sniper_min_activity_usd: float
    paper_sniper_max_price_impact_pct: float
    paper_sniper_max_stale_seconds: int
    paper_sniper_max_hold_seconds: int
    paper_sniper_take_profit_pct: float
    paper_sniper_stop_loss_pct: float
    paper_sniper_cooldown_seconds: int
    paper_sniper_discovery_poll_seconds: float
    paper_sniper_lookback_seconds: int
    paper_sniper_exit_poll_seconds: float
    paper_sniper_require_safe: bool
    paper_sniper_fee_bps: int
    paper_sniper_slippage_bps: int
    paper_sniper_latency_ms: int
    #: Optional dedicated RPC/HTTP for the sniper. When unset the sniper falls
    #: back to ``SOLANA_RPC_URL`` (read-only JSON-RPC is all it needs).
    paper_sniper_rpc_url: str
    #: DexScreener base URL (public, no key required). Overridable for tests.
    paper_sniper_dexscreener_base: str
    #: Explicit cluster the sniper READS market/chain data from ("devnet" |
    #: "mainnet"). Kept separate from execution so a paper run can clearly label
    #: mainnet-sourced data while execution stays simulated. Verified against the
    #: RPC endpoint's genesis hash at startup; a mismatch is reported, never
    #: silently relabelled.
    paper_sniper_data_network: str
    #: Execution mode. Only "paper" is accepted — there is no live mode.
    paper_sniper_execution_mode: str

    # ------------------------------------------------------------------ #
    # AUTOMATED TRADING — burner wallets + Jito MEV (MVP go-to-market)
    # ------------------------------------------------------------------ #
    #: **AES-256-GCM master key** for the burner-wallet vault (raw 32 bytes).
    #: Encrypts every user's ephemeral private key at rest. It is the single most
    #: sensitive value in the deployment: losing it makes every burner key
    #: unrecoverable, leaking it drains every burner wallet. Defaults to a 32-byte
    #: zero placeholder so tests/tooling can construct ``Settings`` directly; the
    #: placeholder is refused for auto-signing (see ``auto_signing_enabled``).
    encryption_key: bytes = b"\x00" * _AES256_KEY_BYTES

    #: ``notify`` (legacy non-custodial: unsigned tx + signing link) or ``auto``
    #: (burner wallet signs and broadcasts server-side). Auto is required for
    #: sniping, copy-trading, and TP/SL.
    trading_mode: str = TRADING_MODE_NOTIFY

    #: Auto take-profit / stop-loss background worker switch.
    auto_tp_sl_enabled: bool = True

    #: TP/SL worker loop period in seconds (default 0.5s = 500 ms).
    tp_sl_poll_seconds: float = 0.5

    #: Maximum age (seconds) of a price reading before TP/SL refuses to act
    #: (fail-closed: never exit on a stale price).
    max_price_staleness_seconds: int = 10

    #: Explicit Jito Block Engine base URL. Blank = race the region map.
    jito_block_engine_url: str = ""

    #: Preferred Jito region (``frankfurt`` | ``amsterdam`` | ``ny`` | ``tokyo``).
    #: Defaults to Frankfurt because the recommended production VPS is in Europe:
    #: the lowest-ping engine is tried first and becomes the sticky preference.
    jito_region: str = JITO_DEFAULT_REGION

    #: SOL tipped to Jito per bundle (MEV priority). 0 disables the tip.
    jito_tip_sol: float = 0.0001

    #: Whether to attempt a Jito bundle first (falling back to plain RPC).
    jito_enabled: bool = True

    #: Default slippage (bps) for one-tap quick-buy buttons.
    quick_buy_slippage_bps: int = 1500

    #: Keep at least this much SOL in a burner wallet for fees/rent; a manual
    #: ``/withdraw`` is capped so it can never leave the account unspendable.
    burner_min_reserve_sol: float = 0.005

    #: Lamports charged as a one-off burner-wallet creation fee (anti-abuse).
    burner_creation_fee_lamports: int = 0

    #: Seconds a fresh burner wallet must exist before auto-signing is allowed
    #: (a cooling-off window that also blocks account-farming abuse).
    burner_activation_delay_seconds: int = 0

    #: Seconds to pause RPC-dependent polling after an explicit *daily quota*
    #: response (QuickNode et al.). Defaults to 15 min; a manual reset clears it.
    #: Has a default so it is optional in tests and backward-compatible.
    rpc_quota_cooldown_seconds: float = 15 * 60.0

    #: Operator opt-in to run with an obvious NETWORK/endpoint cluster mismatch
    #: (e.g. mainnet RPC while NETWORK=devnet). Defaults to False so a mismatch
    #: is a hard startup error unless explicitly acknowledged.
    network_mismatch_ack: bool = False

    #: Tier-1 referral share of the **collected fee** (``REFERRAL_SPLIT_PERCENTAGE``).
    #: Tiers 2 and 3 are derived from it (see :func:`derive_referral_tier_shares`);
    #: the remainder always goes to ``owner_fee_wallet``. Defaulted so tooling and
    #: tests can construct ``Settings`` directly (mirrors ``encryption_key``).
    referral_split_percentage: float = 0.40

    #: Per-tier fractions actually used for the split, expanded from
    #: ``referral_split_percentage`` at load time so every consumer agrees.
    referral_tier_shares: tuple[float, ...] = (0.40, 0.20, 0.08)

    #: Every Telegram user id allowed to use ``/admin`` (``ADMIN_USER_IDS``).
    #: Empty means **nobody** — admin commands stay fail-closed on a deployment
    #: that has not named its operators. ``admin_telegram_id`` is the separate,
    #: legacy *alert target* and does not grant privileges. Defaulted to the empty
    #: set so direct ``Settings`` construction fails closed too.
    admin_user_ids: frozenset[int] = frozenset()

    # --- Derived (not read from env) ---
    db_url: str = field(init=False)

    def __post_init__(self) -> None:
        # ``field(init=False)`` values must be set with object.__setattr__ on a
        # frozen dataclass.
        object.__setattr__(self, "db_url", f"file:{self.database_path}")

    # ------------------------------------------------------------------ #
    # Safety helpers
    # ------------------------------------------------------------------ #
    @property
    def min_sol_reserve_lamports(self) -> int:
        """``MIN_SOL_RESERVE`` expressed in lamports (integer)."""
        return int(round(self.min_sol_reserve * LAMPORTS_PER_SOL))

    @property
    def max_single_buy_lamports(self) -> int:
        """``MAX_SINGLE_BUY_SOL`` expressed in lamports (integer)."""
        return int(round(self.max_single_buy_sol * LAMPORTS_PER_SOL))

    # ------------------------------------------------------------------ #
    # Automated-trading helpers (burner wallets + Jito MEV)
    # ------------------------------------------------------------------ #
    @property
    def auto_signing_enabled(self) -> bool:
        """``True`` only when auto-signing is *safely* configured.

        Auto-signing requires **both** ``TRADING_MODE=auto`` and a real (non-zero)
        ``ENCRYPTION_KEY``. Requiring the key here means a deployment that forgot
        to set it can never silently fall back to a well-known all-zero key: it
        simply stays in ``notify`` mode. Fails closed.
        """
        return (
            self.trading_mode == TRADING_MODE_AUTO
            and self.encryption_key != b"\x00" * _AES256_KEY_BYTES
        )

    @property
    def jito_tip_lamports(self) -> int:
        """``JITO_TIP_SOL`` expressed in lamports (integer, never negative)."""
        return max(0, int(round(self.jito_tip_sol * LAMPORTS_PER_SOL)))

    @property
    def burner_min_reserve_lamports(self) -> int:
        """Per-wallet SOL reserve kept for fees/rent (integer lamports)."""
        return max(0, int(round(self.burner_min_reserve_sol * LAMPORTS_PER_SOL)))

    @property
    def jito_endpoints(self) -> tuple[str, ...]:
        """Ordered Block Engine endpoints for the fastest landing.

        Order: an explicit ``JITO_BLOCK_ENGINE_URL`` (an operator may point at a
        private/self-hosted engine) -> the preferred :attr:`jito_region` ->
        the remaining regions. Putting the operator's region first matters: the
        dispatcher marks the first endpoint that answers as its sticky
        preference, so the order decides which engine every later bundle uses.

        For the recommended European VPS the default (Frankfurt, then Amsterdam)
        means the lowest-ping engine wins on the very first bundle.
        """
        explicit = (self.jito_block_engine_url or "").strip().rstrip("/")
        preferred = (self.jito_region or "").strip().lower()
        endpoints: list[str] = []
        if explicit:
            endpoints.append(explicit)
        # Preferred region first, then the documented EU pair, then the rest.
        ordered_regions = (
            [preferred] if preferred in JITO_REGIONS else []
        ) + [r for r in JITO_REGIONS if r != preferred]
        for region in ordered_regions:
            url = JITO_REGIONS.get(region)
            if url and url not in endpoints:
                endpoints.append(url)
        return tuple(endpoints)

    def apply_fee(self, gross_lamports: int) -> tuple[int, int]:
        """Split a gross buy amount into ``(fee_lamports, trade_lamports)``.

        The fee is computed with :class:`decimal.Decimal` to avoid binary
        floating-point drift (``0.01`` is not exactly representable as a float),
        then floored to whole lamports so the user is never over-charged by a
        rounding artefact.

        Invariant: ``fee + trade == gross`` — the tuple always reconstructs the
        original amount exactly, with any sub-lamport remainder going to the
        trade (the user), never to the fee.
        """
        if gross_lamports <= 0:
            raise ValueError("gross_lamports must be positive")
        fee = int(
            (Decimal(gross_lamports) * Decimal(str(self.fee_percentage))).to_integral_value(
                rounding="ROUND_DOWN"
            )
        )
        # Guarantee at least 1 lamport of trade so a swap is always requested,
        # and never let the fee exceed the gross amount.
        fee = max(0, min(fee, gross_lamports - 1))
        return fee, gross_lamports - fee

    # ------------------------------------------------------------------ #
    # Redaction
    # ------------------------------------------------------------------ #
    def safe_summary(self) -> dict[str, object]:
        """Return a log-safe dict with all secrets redacted."""
        return {
            "telegram_bot_token": _redact(self.telegram_bot_token),
            # Log only the host: providers embed the API key in the URL *path*,
            # so even a truncated full URL could leak credentials.
            "solana_rpc_host": _endpoint_host(self.solana_rpc_url) or "<unset>",
            "solana_wss_host": _endpoint_host(self.solana_wss_url) or "<unset>",
            "owner_fee_wallet": self.owner_fee_wallet,
            "fee_percentage": self.fee_percentage,
            "referral_split_percentage": self.referral_split_percentage,
            "referral_tier_shares": list(self.referral_tier_shares),
            "jupiter_api_base": self.jupiter_api_base,
            "jupiter_api_key": _redact(self.jupiter_api_key) if self.jupiter_api_key else "<none>",
            "default_slippage_bps": self.default_slippage_bps,
            "priority_fee_micro_lamports": self.priority_fee_micro_lamports,
            "min_sol_reserve": self.min_sol_reserve,
            "max_single_buy_sol": self.max_single_buy_sol,
            "worker_pool_size": self.worker_pool_size,
            "admin_telegram_id": self.admin_telegram_id,
            "admin_user_ids": sorted(self.admin_user_ids),
            "copy_trade_poll_seconds": self.copy_trade_poll_seconds,
            "limit_order_poll_seconds": self.limit_order_poll_seconds,
            "max_wallets_per_user": self.max_wallets_per_user,
            "sniper_enabled": self.sniper_enabled,
            "web_enabled": self.web_enabled,
            "web_host": self.web_host,
            "web_port": self.web_port,
            "network": self.network,
            "backup_key": _redact(self.backup_key.decode("ascii", "replace")) if self.backup_key else "<unset>",
            "backup_dir": self.backup_dir,
            "backup_interval_hours": self.backup_interval_hours,
            "backup_keep": self.backup_keep,
            "web_behind_tls": self.web_behind_tls,
            "rate_limit_actions": self.rate_limit_actions,
            "rate_limit_window_seconds": self.rate_limit_window_seconds,
            "require_terms": self.require_terms,
            "database_path": self.database_path,
            "log_level": self.log_level,
            # --- Automated trading (burner + Jito) ---
            # The AES master key is NEVER printed: only whether one is set. A
            # set-but-zero placeholder is reported as unset because auto-signing
            # treats it as unset.
            "encryption_key": (
                "<set>"
                if self.encryption_key != b"\x00" * _AES256_KEY_BYTES
                else "<unset>"
            ),
            "trading_mode": self.trading_mode,
            "auto_signing_enabled": self.auto_signing_enabled,
            "auto_tp_sl_enabled": self.auto_tp_sl_enabled,
            "tp_sl_poll_seconds": self.tp_sl_poll_seconds,
            "max_price_staleness_seconds": self.max_price_staleness_seconds,
            "jito_enabled": self.jito_enabled,
            # Host only: an explicit engine URL may embed credentials in its path.
            "jito_block_engine_host": _endpoint_host(self.jito_block_engine_url) or "<auto-region>",
            "jito_region": self.jito_region,
            "jito_tip_sol": self.jito_tip_sol,
            "quick_buy_slippage_bps": self.quick_buy_slippage_bps,
            "burner_min_reserve_sol": self.burner_min_reserve_sol,
            "burner_creation_fee_lamports": self.burner_creation_fee_lamports,
            "burner_activation_delay_seconds": self.burner_activation_delay_seconds,
        }

    def __repr__(self) -> str:  # never leak secrets through accidental logging
        return f"Settings({self.safe_summary()})"


# --------------------------------------------------------------------------- #
# Mutable runtime state (admin-controlled overrides)
# --------------------------------------------------------------------------- #
class RuntimeState:
    """Process-wide, *mutable* knobs that the admin dashboard can change live.

    ``Settings`` is frozen on purpose (config is immutable after boot). But an
    operator must be able to **pause trading** during an RPC outage or nudge the
    global fee without a redeploy — so those two values live here instead.

    Exactly one instance is created at boot and shared. Every write is guarded
    by an :class:`asyncio.Lock` so a pause triggered from a Telegram handler is
    visible atomically to all 20 worker coroutines.
    """

    __slots__ = ("_fee_percentage", "_paused", "_pause_reason", "_lock")

    def __init__(self, fee_percentage: float) -> None:
        self._fee_percentage = fee_percentage
        self._paused = False
        self._pause_reason = ""
        self._lock = asyncio.Lock()

    # -- fee ----------------------------------------------------------- #
    @property
    def fee_percentage(self) -> float:
        """Effective fee rate. Defaults to ``FEE_PERCENTAGE`` from ``.env``."""
        return self._fee_percentage

    async def set_fee_percentage(self, value: float) -> None:
        """Atomically update the global fee. ``value`` must be in ``[0, 1)``."""
        if not (0.0 <= value < 1.0):
            raise ValueError("fee_percentage must be in the range [0.0, 1.0)")
        async with self._lock:
            self._fee_percentage = value

    def apply_fee(self, gross_lamports: int) -> tuple[int, int]:
        """Same contract as :meth:`Settings.apply_fee` but using the live fee.

        Uses :class:`Decimal` for the identical float-drift-free guarantee.
        """
        if gross_lamports <= 0:
            raise ValueError("gross_lamports must be positive")
        fee = int(
            (Decimal(gross_lamports) * Decimal(str(self._fee_percentage))).to_integral_value(
                rounding="ROUND_DOWN"
            )
        )
        fee = max(0, min(fee, gross_lamports - 1))
        return fee, gross_lamports - fee

    # -- pause --------------------------------------------------------- #
    @property
    def paused(self) -> bool:
        """``True`` when the emergency brake is engaged (no trades execute)."""
        return self._paused

    @property
    def pause_reason(self) -> str:
        """Human-readable reason shown to users while paused."""
        return self._pause_reason

    async def set_paused(self, paused: bool, reason: str = "") -> None:
        """Toggle the emergency global pause."""
        async with self._lock:
            self._paused = paused
            self._pause_reason = reason if paused else ""

    def reset(self, fee_percentage: float) -> None:
        """Reset state in place (used by :func:`bootstrap_runtime` at boot).

        Mutates the existing object rather than creating a new one so module-level
        ``from config import runtime`` bindings remain valid.
        """
        self._fee_percentage = fee_percentage
        self._paused = False
        self._pause_reason = ""


# --------------------------------------------------------------------------- #
# Loader
# --------------------------------------------------------------------------- #
def load_settings(*, env_file: str | None = ".env") -> Settings:
    """Load, validate, and return a :class:`Settings` instance.

    Parameters
    ----------
    env_file:
        Path to the dotenv file. Pass ``None`` to read purely from the process
        environment (used by tests / containerised deployments).

    Raises
    ------
    ConfigError
        If any required variable is missing or semantically invalid.
    """
    # ``override=False`` means real process env vars win over the .env file —
    # the conventional 12-factor precedence order.
    if env_file:
        load_dotenv(env_file, override=False)

    # --- Required ---------------------------------------------------------- #
    telegram_bot_token = _require_env("TELEGRAM_BOT_TOKEN")
    solana_rpc_url = _require_env("SOLANA_RPC_URL")
    solana_wss_url = _require_env("SOLANA_WSS_URL")
    owner_fee_wallet = _require_env("OWNER_FEE_WALLET")

    # --- Validation: Solana URLs (sanity only; solana-py validates on connect) #
    if not solana_rpc_url.startswith(("http://", "https://")):
        raise ConfigError("SOLANA_RPC_URL must start with http:// or https://")
    if not solana_wss_url.startswith(("ws://", "wss://")):
        raise ConfigError("SOLANA_WSS_URL must start with ws:// or wss://")

    # --- Validation: fee wallet must be a *public* address ------------------ #
    if not _is_valid_solana_address(owner_fee_wallet):
        raise ConfigError(
            "OWNER_FEE_WALLET is not a valid base58 Solana public address. "
            "Paste only the public key (never a private key or mnemonic)."
        )
    if "YourFeeWallet" in owner_fee_wallet or "REPLACE" in owner_fee_wallet.upper():
        raise ConfigError("OWNER_FEE_WALLET still holds the .env.example placeholder value.")

    # --- Validation: fee percentage ---------------------------------------- #
    fee_percentage = _get_float("FEE_PERCENTAGE", 0.01)
    if not (0.0 <= fee_percentage < 1.0):
        raise ConfigError("FEE_PERCENTAGE must be in the range [0.0, 1.0) i.e. < 100%.")

    # --- Validation: referral split (Phase 5) ------------------------------ #
    # One operator-facing knob (``REFERRAL_SPLIT_PERCENTAGE`` = the tier-1 share)
    # expands into the full 3-tier schedule; ``derive_referral_tier_shares``
    # rejects values that would starve the owner, so a typo cannot silently
    # redirect the whole fee to referrers.
    referral_split_percentage = _get_float("REFERRAL_SPLIT_PERCENTAGE", 0.40)
    referral_tier_shares = derive_referral_tier_shares(referral_split_percentage)

    # --- Optional with defaults -------------------------------------------- #
    jupiter_api_base = (
        os.getenv("JUPITER_API_BASE", "https://lite-api.jup.ag/swap/v1").strip().rstrip("/")
    )
    if not jupiter_api_base.startswith(("http://", "https://")):
        raise ConfigError("JUPITER_API_BASE must start with http:// or https://")

    jupiter_api_key = os.getenv("JUPITER_API_KEY", "").strip() or None
    is_pro_endpoint = "api.jup.ag" in jupiter_api_base and "lite-api" not in jupiter_api_base
    if jupiter_api_key is None and is_pro_endpoint:
        raise ConfigError(
            "JUPITER_API_BASE points at api.jup.ag but JUPITER_API_KEY is empty. "
            "Either set an API key or switch to https://lite-api.jup.ag/swap/v1"
        )

    default_slippage_bps = _get_int("DEFAULT_SLIPPAGE_BPS", 300)
    if not (1 <= default_slippage_bps <= 5000):
        raise ConfigError("DEFAULT_SLIPPAGE_BPS must be between 1 and 5000 (0.01% - 50%).")

    priority_fee_micro_lamports = _get_int("PRIORITY_FEE_MICRO_LAMPORTS", 200_000)
    if priority_fee_micro_lamports < 0:
        raise ConfigError("PRIORITY_FEE_MICRO_LAMPORTS cannot be negative.")

    min_sol_reserve = _get_float("MIN_SOL_RESERVE", 0.005)
    if min_sol_reserve < 0:
        raise ConfigError("MIN_SOL_RESERVE cannot be negative.")

    max_single_buy_sol = _get_float("MAX_SINGLE_BUY_SOL", 1.0)
    if max_single_buy_sol <= 0:
        raise ConfigError("MAX_SINGLE_BUY_SOL must be positive.")

    log_level = os.getenv("LOG_LEVEL", "INFO").strip().upper()
    if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        raise ConfigError("LOG_LEVEL must be one of DEBUG, INFO, WARNING, ERROR, CRITICAL.")

    # --- Worker pool ------------------------------------------------------ #
    worker_pool_size = _get_int("WORKER_POOL_SIZE", 20)
    if not (1 <= worker_pool_size <= 512):
        raise ConfigError("WORKER_POOL_SIZE must be between 1 and 512.")

    worker_queue_maxsize = _get_int("WORKER_QUEUE_MAXSIZE", 10_000)
    if worker_queue_maxsize < 1:
        raise ConfigError("WORKER_QUEUE_MAXSIZE must be >= 1.")

    # --- Admin & copy-trade ----------------------------------------------- #
    admin_telegram_id = _get_optional_int("ADMIN_TELEGRAM_ID")

    # ``ADMIN_USER_IDS`` is the *authorisation* list (``ADMIN_TELEGRAM_ID`` above
    # is only the legacy alert target). Fail closed: an unset/blank value yields
    # an empty allow-list, so no one can reach /admin until operators are named.
    admin_user_ids = _get_int_set("ADMIN_USER_IDS")

    copy_trade_poll_seconds = _get_int("COPY_TRADE_POLL_SECONDS", 8)
    if copy_trade_poll_seconds < 1:
        raise ConfigError("COPY_TRADE_POLL_SECONDS must be >= 1.")

    copy_trade_delay_ms = _get_int("COPY_TRADE_DELAY_MS", 0)
    if copy_trade_delay_ms < 0:
        raise ConfigError("COPY_TRADE_DELAY_MS cannot be negative.")

    # --- Phase 1: limit orders / TP-SL / DCA ------------------------------ #
    limit_order_poll_seconds = _get_float("LIMIT_ORDER_POLL_SECONDS", 2.0)
    if limit_order_poll_seconds < 0.5:
        raise ConfigError("LIMIT_ORDER_POLL_SECONDS must be >= 0.5.")

    max_wallets_per_user = _get_int("MAX_WALLETS_PER_USER", 5)
    if not (1 <= max_wallets_per_user <= 5):
        raise ConfigError("MAX_WALLETS_PER_USER must be between 1 and 5.")

    # --- Phase 2: sniper -------------------------------------------------- #
    sniper_enabled = _get_bool("SNIPER_ENABLED", True)

    # --- Program-id sanity (Phase 2 sniper + Phase 8 discovery) ----------- #
    # An invalid program id makes every getSignaturesForAddress / logsSubscribe
    # call fail with -32602 WrongSize. Fail fast here instead so an operator sees
    # the misconfiguration at boot rather than a repeating RPC error.
    for _name, _addr in (
        ("PUMP_FUN_PROGRAM", PUMP_FUN_PROGRAM),
        ("RAYDIUM_V4_PROGRAM", RAYDIUM_V4_PROGRAM),
    ):
        if not validate_solana_pubkey(_addr):
            raise ConfigError(
                f"{_name} is not a valid Solana program address (it does not "
                f"decode to 32 bytes). This will be rejected by JSON-RPC with "
                f"'WrongSize'. Fix the constant in config.py."
            )

    # --- Phase 4: web gateway --------------------------------------------- #
    web_enabled = _get_bool("WEB_ENABLED", False)  # disabled by default (Phase 6)
    web_host = os.getenv("WEB_HOST", "127.0.0.1").strip() or "127.0.0.1"
    web_port = _get_int("WEB_PORT", 8787)
    if not (1 <= web_port <= 65535):
        raise ConfigError("WEB_PORT must be a valid TCP port (1-65535).")

    web_behind_tls = _get_bool("WEB_BEHIND_TLS", False)
    if web_enabled and web_host not in {"127.0.0.1", "localhost", "::1"} and not web_behind_tls:
        raise ConfigError(
            "WEB_HOST is not localhost but WEB_BEHIND_TLS is not 'yes'. Refusing to "
            "bind a plaintext gateway to a public interface. Either set WEB_HOST to "
            "127.0.0.1 (behind a TLS reverse proxy) or set WEB_BEHIND_TLS=yes."
        )

    web_token_ttl_seconds = _get_int("WEB_TOKEN_TTL_SECONDS", 15 * 60)
    if not (60 <= web_token_ttl_seconds <= 24 * 3600):
        raise ConfigError("WEB_TOKEN_TTL_SECONDS must be between 60 and 86400.")

    web_rate_limit_per_min = _get_int("WEB_RATE_LIMIT_PER_MIN", 60)
    if web_rate_limit_per_min < 1:
        raise ConfigError("WEB_RATE_LIMIT_PER_MIN must be >= 1.")

    # --- Network / mainnet guard ------------------------------------------ #
    network = os.getenv("NETWORK", "devnet").strip().lower() or "devnet"
    if network not in {"devnet", "mainnet"}:
        raise ConfigError("NETWORK must be either 'devnet' or 'mainnet'.")
    mainnet_ack = _get_bool("MAINNET_ACK", False)
    if network == "mainnet" and not mainnet_ack:
        raise ConfigError(
            "NETWORK=mainnet but MAINNET_ACK is not 'yes'. Refusing to start on "
            "mainnet without an explicit acknowledgement of financial risk."
        )

    # Fail safe on an obvious network/endpoint disagreement: a devnet label with
    # a mainnet RPC host (or vice-versa) would silently read the wrong cluster.
    # We NEVER auto-switch networks; we stop with an actionable error instead.
    # An operator who genuinely wants this (e.g. NETWORK=devnet for the execution
    # label while reading mainnet market data) must opt in explicitly, mirroring
    # the MAINNET_ACK pattern.
    network_mismatch_ack = _get_bool("NETWORK_MISMATCH_ACK", False)
    mismatch = detect_network_mismatch(solana_rpc_url, network)
    if mismatch and not network_mismatch_ack:
        raise ConfigError(
            f"Network configuration mismatch: {mismatch} "
            "(refusing to start rather than silently switch clusters; set "
            "NETWORK_MISMATCH_ACK=yes only if this is intentional)."
        )

    # --- RPC quota cooldown (QuickNode daily-limit handling) --------------- #
    rpc_quota_cooldown_seconds = _get_float("RPC_QUOTA_COOLDOWN_SECONDS", 15 * 60.0)
    if not (30.0 <= rpc_quota_cooldown_seconds <= 24 * 3600.0):
        raise ConfigError(
            "RPC_QUOTA_COOLDOWN_SECONDS must be between 30 and 86400 seconds."
        )

    # --- Backup / encryption (Phase 4-5) ---------------------------------- #
    backup_dir = os.getenv("BACKUP_DIR", "backups").strip() or "backups"
    backup_interval_hours = _get_int("BACKUP_INTERVAL_HOURS", 6)
    if backup_interval_hours < 1:
        raise ConfigError("BACKUP_INTERVAL_HOURS must be >= 1.")
    backup_keep = _get_int("BACKUP_KEEP", 14)
    if backup_keep < 1:
        raise ConfigError("BACKUP_KEEP must be >= 1.")

    backup_key = _optional_fernet_key("BACKUP_KEY")
    backup_key_old = _optional_fernet_keys("BACKUP_KEY_OLD")

    # --- Abuse protection (Phase 7) --------------------------------------- #
    rate_limit_actions = _get_int("RATE_LIMIT_ACTIONS", 20)
    if rate_limit_actions < 1:
        raise ConfigError("RATE_LIMIT_ACTIONS must be >= 1.")
    rate_limit_window_seconds = _get_int("RATE_LIMIT_WINDOW_SECONDS", 10)
    if rate_limit_window_seconds < 1:
        raise ConfigError("RATE_LIMIT_WINDOW_SECONDS must be >= 1.")
    require_terms = _get_bool("REQUIRE_TERMS", True)

    # --- Phase 8: local live-data paper sniper ----------------------------- #
    # All optional. Conservative defaults; documentation explains each choice.
    # Nothing here can enable real execution — the paper engine has no signing
    # or broadcast path at all.
    paper_sniper_ledger_path = (
        os.getenv("PAPER_SNIPER_LEDGER_PATH", "paper_ledger.json").strip()
        or "paper_ledger.json"
    )
    paper_sniper_starting_balance_sol = _get_float("PAPER_SNIPER_STARTING_BALANCE_SOL", 10.0)
    if paper_sniper_starting_balance_sol <= 0:
        raise ConfigError("PAPER_SNIPER_STARTING_BALANCE_SOL must be positive.")

    paper_sniper_position_sol = _get_float("PAPER_SNIPER_POSITION_SOL", 0.2)
    if paper_sniper_position_sol <= 0:
        raise ConfigError("PAPER_SNIPER_POSITION_SOL must be positive.")
    if paper_sniper_position_sol > paper_sniper_starting_balance_sol:
        raise ConfigError(
            "PAPER_SNIPER_POSITION_SOL cannot exceed PAPER_SNIPER_STARTING_BALANCE_SOL."
        )

    paper_sniper_max_concurrent = _get_int("PAPER_SNIPER_MAX_CONCURRENT", 3)
    if not (1 <= paper_sniper_max_concurrent <= 100):
        raise ConfigError("PAPER_SNIPER_MAX_CONCURRENT must be between 1 and 100.")

    paper_sniper_max_total_exposure_sol = _get_float("PAPER_SNIPER_MAX_TOTAL_EXPOSURE_SOL", 2.0)
    if paper_sniper_max_total_exposure_sol <= 0:
        raise ConfigError("PAPER_SNIPER_MAX_TOTAL_EXPOSURE_SOL must be positive.")

    paper_sniper_max_daily_loss_sol = _get_float("PAPER_SNIPER_MAX_DAILY_LOSS_SOL", 1.0)
    if paper_sniper_max_daily_loss_sol <= 0:
        raise ConfigError("PAPER_SNIPER_MAX_DAILY_LOSS_SOL must be positive.")

    paper_sniper_max_token_age_seconds = _get_int("PAPER_SNIPER_MAX_TOKEN_AGE_SECONDS", 900)
    if paper_sniper_max_token_age_seconds < 1:
        raise ConfigError("PAPER_SNIPER_MAX_TOKEN_AGE_SECONDS must be >= 1.")

    paper_sniper_min_liquidity_usd = _get_float("PAPER_SNIPER_MIN_LIQUIDITY_USD", 5_000.0)
    if paper_sniper_min_liquidity_usd < 0:
        raise ConfigError("PAPER_SNIPER_MIN_LIQUIDITY_USD cannot be negative.")

    paper_sniper_min_activity_usd = _get_float("PAPER_SNIPER_MIN_ACTIVITY_USD", 2_000.0)
    if paper_sniper_min_activity_usd < 0:
        raise ConfigError("PAPER_SNIPER_MIN_ACTIVITY_USD cannot be negative.")

    paper_sniper_max_price_impact_pct = _get_float("PAPER_SNIPER_MAX_PRICE_IMPACT_PCT", 10.0)
    if not (0.0 < paper_sniper_max_price_impact_pct <= 100.0):
        raise ConfigError("PAPER_SNIPER_MAX_PRICE_IMPACT_PCT must be in (0, 100].")

    paper_sniper_max_stale_seconds = _get_int("PAPER_SNIPER_MAX_STALE_SECONDS", 120)
    if paper_sniper_max_stale_seconds < 1:
        raise ConfigError("PAPER_SNIPER_MAX_STALE_SECONDS must be >= 1.")

    paper_sniper_max_hold_seconds = _get_int("PAPER_SNIPER_MAX_HOLD_SECONDS", 1_800)
    if paper_sniper_max_hold_seconds < 1:
        raise ConfigError("PAPER_SNIPER_MAX_HOLD_SECONDS must be >= 1.")

    paper_sniper_take_profit_pct = _get_float("PAPER_SNIPER_TAKE_PROFIT_PCT", 50.0)
    if paper_sniper_take_profit_pct <= 0:
        raise ConfigError("PAPER_SNIPER_TAKE_PROFIT_PCT must be positive.")

    paper_sniper_stop_loss_pct = _get_float("PAPER_SNIPER_STOP_LOSS_PCT", 30.0)
    if not (0.0 < paper_sniper_stop_loss_pct < 100.0):
        raise ConfigError("PAPER_SNIPER_STOP_LOSS_PCT must be in (0, 100).")

    paper_sniper_cooldown_seconds = _get_int("PAPER_SNIPER_COOLDOWN_SECONDS", 120)
    if paper_sniper_cooldown_seconds < 0:
        raise ConfigError("PAPER_SNIPER_COOLDOWN_SECONDS cannot be negative.")

    paper_sniper_discovery_poll_seconds = _get_float("PAPER_SNIPER_DISCOVERY_POLL_SECONDS", 15.0)
    if paper_sniper_discovery_poll_seconds < 1.0:
        raise ConfigError("PAPER_SNIPER_DISCOVERY_POLL_SECONDS must be >= 1.0.")

    paper_sniper_lookback_seconds = _get_int("PAPER_SNIPER_LOOKBACK_SECONDS", 3_600)
    if paper_sniper_lookback_seconds < 1:
        raise ConfigError("PAPER_SNIPER_LOOKBACK_SECONDS must be >= 1.")

    paper_sniper_exit_poll_seconds = _get_float("PAPER_SNIPER_EXIT_POLL_SECONDS", 20.0)
    if paper_sniper_exit_poll_seconds < 1.0:
        raise ConfigError("PAPER_SNIPER_EXIT_POLL_SECONDS must be >= 1.0.")

    paper_sniper_require_safe = _get_bool("PAPER_SNIPER_REQUIRE_SAFE", True)

    paper_sniper_fee_bps = _get_int("PAPER_SNIPER_FEE_BPS", 100)
    if not (0 <= paper_sniper_fee_bps <= 5_000):
        raise ConfigError("PAPER_SNIPER_FEE_BPS must be between 0 and 5000.")

    paper_sniper_slippage_bps = _get_int("PAPER_SNIPER_SLIPPAGE_BPS", 200)
    if not (0 <= paper_sniper_slippage_bps <= 5_000):
        raise ConfigError("PAPER_SNIPER_SLIPPAGE_BPS must be between 0 and 5000.")

    paper_sniper_latency_ms = _get_int("PAPER_SNIPER_LATENCY_MS", 500)
    if paper_sniper_latency_ms < 0:
        raise ConfigError("PAPER_SNIPER_LATENCY_MS cannot be negative.")

    paper_sniper_rpc_url = (
        os.getenv("PAPER_SNIPER_RPC_URL", "").strip() or solana_rpc_url
    )

    paper_sniper_dexscreener_base = (
        os.getenv("PAPER_SNIPER_DEXSCREENER_BASE", "https://api.dexscreener.com/latest/dex").strip().rstrip("/")
        or "https://api.dexscreener.com/latest/dex"
    )
    if not paper_sniper_dexscreener_base.startswith(("http://", "https://")):
        raise ConfigError("PAPER_SNIPER_DEXSCREENER_BASE must start with http:// or https://")

    # Explicit data cluster (distinct from execution). Defaults to NETWORK so an
    # operator who set NETWORK=devnet still gets devnet data by default, but can
    # deliberately read mainnet data while executing in paper mode.
    paper_sniper_data_network = (
        os.getenv("PAPER_SNIPER_DATA_NETWORK", "").strip().lower() or network
    )
    if paper_sniper_data_network not in {"devnet", "mainnet"}:
        raise ConfigError("PAPER_SNIPER_DATA_NETWORK must be 'devnet' or 'mainnet'.")

    # Execution mode is PAPER ONLY. No live value is accepted.
    paper_sniper_execution_mode = (
        os.getenv("PAPER_SNIPER_EXECUTION_MODE", "paper").strip().lower() or "paper"
    )
    if paper_sniper_execution_mode != "paper":
        raise ConfigError(
            "PAPER_SNIPER_EXECUTION_MODE must be 'paper'. Live execution is not "
            "implemented and cannot be enabled."
        )

    # --- AUTOMATED TRADING: burner wallets + Jito MEV ---------------------- #
    # ENCRYPTION_KEY is optional *only* because a notify-mode deployment does not
    # need it. It becomes mandatory (checked below) the moment TRADING_MODE=auto,
    # so a half-configured auto deployment can never boot.
    trading_mode = (
        os.getenv("TRADING_MODE", TRADING_MODE_NOTIFY).strip().lower() or TRADING_MODE_NOTIFY
    )
    if trading_mode not in TRADING_MODES:
        raise ConfigError(
            "TRADING_MODE must be either 'notify' (non-custodial: unsigned tx + "
            "signing link) or 'auto' (burner wallet signs + broadcasts)."
        )

    encryption_key = _aes256_key("ENCRYPTION_KEY", required=trading_mode == TRADING_MODE_AUTO)

    auto_tp_sl_enabled = _get_bool("AUTO_TP_SL_ENABLED", True)
    tp_sl_poll_seconds = _get_float("TP_SL_POLL_SECONDS", 0.5)
    if not (0.1 <= tp_sl_poll_seconds <= 60.0):
        raise ConfigError("TP_SL_POLL_SECONDS must be between 0.1 and 60.0 seconds.")

    max_price_staleness_seconds = _get_int("MAX_PRICE_STALENESS_SECONDS", 10)
    if not (1 <= max_price_staleness_seconds <= 600):
        raise ConfigError("MAX_PRICE_STALENESS_SECONDS must be between 1 and 600.")

    jito_block_engine_url = os.getenv("JITO_BLOCK_ENGINE_URL", "").strip().rstrip("/")
    if jito_block_engine_url and not jito_block_engine_url.startswith(("http://", "https://")):
        raise ConfigError("JITO_BLOCK_ENGINE_URL must start with http:// or https://")

    # Regional Block Engine selection. Defaults to Frankfurt (the recommended
    # European VPS location) so the lowest-ping engine is tried first.
    jito_region = os.getenv("JITO_REGION", JITO_DEFAULT_REGION).strip().lower()
    if jito_region not in JITO_REGIONS:
        raise ConfigError(
            f"JITO_REGION must be one of {sorted(JITO_REGIONS)} (got {jito_region!r})."
        )

    jito_tip_sol = _get_float("JITO_TIP_SOL", 0.0001)
    if not (0.0 <= jito_tip_sol <= 1.0):
        raise ConfigError("JITO_TIP_SOL must be between 0.0 and 1.0 SOL.")

    jito_enabled = _get_bool("JITO_ENABLED", True)

    quick_buy_slippage_bps = _get_int("QUICK_BUY_SLIPPAGE_BPS", 1500)
    if not (1 <= quick_buy_slippage_bps <= 5000):
        raise ConfigError("QUICK_BUY_SLIPPAGE_BPS must be between 1 and 5000.")

    burner_min_reserve_sol = _get_float("BURNER_MIN_RESERVE_SOL", 0.005)
    if burner_min_reserve_sol < 0:
        raise ConfigError("BURNER_MIN_RESERVE_SOL cannot be negative.")

    burner_creation_fee_lamports = _get_int("BURNER_CREATION_FEE_LAMPORTS", 0)
    if burner_creation_fee_lamports < 0:
        raise ConfigError("BURNER_CREATION_FEE_LAMPORTS cannot be negative.")

    burner_activation_delay_seconds = _get_int("BURNER_ACTIVATION_DELAY_SECONDS", 0)
    if burner_activation_delay_seconds < 0:
        raise ConfigError("BURNER_ACTIVATION_DELAY_SECONDS cannot be negative.")

    # Fail closed: an auto-trading deployment must never run on mainnet without
    # the explicit MAINNET_ACK (already validated above) AND a real AES key.
    if trading_mode == TRADING_MODE_AUTO and encryption_key == b"\x00" * _AES256_KEY_BYTES:
        raise ConfigError(
            "TRADING_MODE=auto requires a real ENCRYPTION_KEY (auto-signing holds "
            "user funds; a placeholder key is refused)."
        )

    return Settings(
        telegram_bot_token=telegram_bot_token,
        solana_rpc_url=solana_rpc_url,
        solana_wss_url=solana_wss_url,
        owner_fee_wallet=owner_fee_wallet,
        fee_percentage=fee_percentage,
        referral_split_percentage=referral_split_percentage,
        referral_tier_shares=referral_tier_shares,
        jupiter_api_base=jupiter_api_base,
        jupiter_api_key=jupiter_api_key,
        default_slippage_bps=default_slippage_bps,
        priority_fee_micro_lamports=priority_fee_micro_lamports,
        min_sol_reserve=min_sol_reserve,
        max_single_buy_sol=max_single_buy_sol,
        worker_pool_size=worker_pool_size,
        worker_queue_maxsize=worker_queue_maxsize,
        admin_telegram_id=admin_telegram_id,
        admin_user_ids=admin_user_ids,
        copy_trade_poll_seconds=copy_trade_poll_seconds,
        copy_trade_delay_ms=copy_trade_delay_ms,
        limit_order_poll_seconds=limit_order_poll_seconds,
        max_wallets_per_user=max_wallets_per_user,
        sniper_enabled=sniper_enabled,
        web_enabled=web_enabled,
        web_host=web_host,
        web_port=web_port,
        database_path=os.getenv("DATABASE_PATH", "hypaspist.db").strip() or "hypaspist.db",
        log_level=log_level,
        network=network,
        mainnet_ack=mainnet_ack,
        backup_key=backup_key,
        backup_key_old=backup_key_old,
        backup_dir=backup_dir,
        backup_interval_hours=backup_interval_hours,
        backup_keep=backup_keep,
        web_behind_tls=web_behind_tls,
        web_token_ttl_seconds=web_token_ttl_seconds,
        web_rate_limit_per_min=web_rate_limit_per_min,
        rate_limit_actions=rate_limit_actions,
        rate_limit_window_seconds=rate_limit_window_seconds,
        require_terms=require_terms,
        paper_sniper_ledger_path=paper_sniper_ledger_path,
        paper_sniper_starting_balance_sol=paper_sniper_starting_balance_sol,
        paper_sniper_position_sol=paper_sniper_position_sol,
        paper_sniper_max_concurrent=paper_sniper_max_concurrent,
        paper_sniper_max_total_exposure_sol=paper_sniper_max_total_exposure_sol,
        paper_sniper_max_daily_loss_sol=paper_sniper_max_daily_loss_sol,
        paper_sniper_max_token_age_seconds=paper_sniper_max_token_age_seconds,
        paper_sniper_min_liquidity_usd=paper_sniper_min_liquidity_usd,
        paper_sniper_min_activity_usd=paper_sniper_min_activity_usd,
        paper_sniper_max_price_impact_pct=paper_sniper_max_price_impact_pct,
        paper_sniper_max_stale_seconds=paper_sniper_max_stale_seconds,
        paper_sniper_max_hold_seconds=paper_sniper_max_hold_seconds,
        paper_sniper_take_profit_pct=paper_sniper_take_profit_pct,
        paper_sniper_stop_loss_pct=paper_sniper_stop_loss_pct,
        paper_sniper_cooldown_seconds=paper_sniper_cooldown_seconds,
        paper_sniper_discovery_poll_seconds=paper_sniper_discovery_poll_seconds,
        paper_sniper_lookback_seconds=paper_sniper_lookback_seconds,
        paper_sniper_exit_poll_seconds=paper_sniper_exit_poll_seconds,
        paper_sniper_require_safe=paper_sniper_require_safe,
        paper_sniper_fee_bps=paper_sniper_fee_bps,
        paper_sniper_slippage_bps=paper_sniper_slippage_bps,
        paper_sniper_latency_ms=paper_sniper_latency_ms,
        paper_sniper_rpc_url=paper_sniper_rpc_url,
        paper_sniper_dexscreener_base=paper_sniper_dexscreener_base,
        paper_sniper_data_network=paper_sniper_data_network,
        paper_sniper_execution_mode=paper_sniper_execution_mode,
        rpc_quota_cooldown_seconds=rpc_quota_cooldown_seconds,
        network_mismatch_ack=network_mismatch_ack,
        encryption_key=encryption_key,
        trading_mode=trading_mode,
        auto_tp_sl_enabled=auto_tp_sl_enabled,
        tp_sl_poll_seconds=tp_sl_poll_seconds,
        max_price_staleness_seconds=max_price_staleness_seconds,
        jito_block_engine_url=jito_block_engine_url,
        jito_region=jito_region,
        jito_tip_sol=jito_tip_sol,
        jito_enabled=jito_enabled,
        quick_buy_slippage_bps=quick_buy_slippage_bps,
        burner_min_reserve_sol=burner_min_reserve_sol,
        burner_creation_fee_lamports=burner_creation_fee_lamports,
        burner_activation_delay_seconds=burner_activation_delay_seconds,
    )


# --------------------------------------------------------------------------- #
# Lazy module-level singleton
# --------------------------------------------------------------------------- #
class _SettingsProxy:
    """Lazy proxy so ``from config import settings`` stays import-safe.

    Importing a leaf module (e.g. to unit-test one helper) must not immediately
    require a fully populated ``.env``. The real :class:`Settings` is built on
    first attribute access and cached for the process lifetime.
    """

    _instance: Settings | None = None

    def get(self) -> Settings:
        if _SettingsProxy._instance is None:
            _SettingsProxy._instance = load_settings()
        return _SettingsProxy._instance

    def __getattr__(self, item: str) -> object:
        return getattr(self.get(), item)


settings: Settings = _SettingsProxy()  # type: ignore[assignment]

#: Process-wide mutable runtime state (admin overrides). Theme: the frozen
#: ``settings`` above is *configuration*; this object is *live operator state*.
#:
#: IMPORTANT: this object is created once and **mutated in place** by
#: :func:`bootstrap_runtime` — it is never rebound. Modules that do
#: ``from config import runtime`` therefore always observe admin changes (a
#: rebind would leave those modules holding a stale object).
runtime: RuntimeState = RuntimeState(0.01)


def apply_referral_tier_shares(shares: tuple[float, ...]) -> None:
    """Rebind :data:`REFERRAL_TIER_SHARES` to the configured schedule.

    ``trading`` and ``referral`` read ``config.REFERRAL_TIER_SHARES`` at *call*
    time and validate the derived total independently, so re-pointing the module
    attribute is enough to make the whole process honour
    ``REFERRAL_SPLIT_PERCENTAGE`` without threading a new parameter through every
    swap builder. The value is still self-consistent by construction: it can only
    come from :func:`derive_referral_tier_shares`, which rejects any schedule
    that would leave the owner with nothing.
    """
    global REFERRAL_TIER_SHARES
    total = sum(shares)
    if not (0.0 <= total < 1.0):
        raise ConfigError(
            f"Referral tier shares {shares} allocate {total:.4f} of the fee, which "
            "leaves nothing for OWNER_FEE_WALLET."
        )
    REFERRAL_TIER_SHARES = tuple(shares)


def bootstrap_runtime() -> RuntimeState:
    """Initialise :data:`runtime` from the validated settings, in place.

    Called once from ``bot.py``'s ``post_init`` so the admin-editable fee starts
    at the value configured in ``.env``. We mutate the existing singleton rather
    than reassigning ``runtime`` so every ``from config import runtime`` binding
    (in ``bot.py``, ``admin.py``, ``trading.py``, ...) stays valid.

    The referral schedule is applied in the same step so the fee split and the
    ``/refer`` UI can never disagree about the tier percentages.
    """
    runtime.reset(settings.fee_percentage)
    apply_referral_tier_shares(settings.referral_tier_shares)
    return runtime


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    # `python config.py` prints a redacted config dump and validates the env.
    import json

    print(json.dumps(settings.get().safe_summary(), indent=2))
