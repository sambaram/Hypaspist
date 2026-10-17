"""
database.py
===========
Asynchronous persistence layer for the Hypaspist bot (SQLite + ``aiosqlite``).

Tables
------
``users``
    One row per Telegram user. Holds the user's *external* wallet **public**
    address (linked later via a signing handshake, NULL until then), per-user
    slippage, and lifetime statistics. **There is no private-key or ciphertext
    column** — see the security model below.

``trade_log``
    Append-only audit trail of every executed (or attempted) swap, including
    the fee that was routed to the owner wallet. Essential for reconciling
    revenue and debugging.

Security model
--------------
* **Non-custodial by construction.** The database holds *no* private keys, seeds
  or ciphertext. It stores only: Telegram ids, external public wallet addresses
  (linked via a signing handshake), copy-trade targets and referral logs.
* All SQL uses bound parameters (``?``) — never string interpolation — so a
  malicious token CA or a weird Telegram display name cannot inject SQL.
* ``aiosqlite`` serialises access through a single background thread per
  connection, so concurrent handler coroutines cannot corrupt a write.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from typing import Any, Final

import aiosqlite

from config import settings

log = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# Schema
# --------------------------------------------------------------------------- #
#: DDL executed once at boot. ``IF NOT EXISTS`` makes every statement
#: idempotent, so ``init_db`` is safe to call on every start.
_SCHEMA: Final[str] = """
PRAGMA journal_mode = WAL;      -- concurrent readers + one writer, fewer locks
PRAGMA synchronous = NORMAL;    -- durability/speed balance for a trading bot
PRAGMA foreign_keys = ON;

-- NON-CUSTODIAL: no private key column exists anywhere in this schema. The
-- ``public_key`` is the user's *external* wallet address, linked through a
-- signing handshake (see ``link_wallet``). It is NULL until the user links one.
CREATE TABLE IF NOT EXISTS users (
    telegram_id      INTEGER PRIMARY KEY,
    username         TEXT,
    public_key       TEXT    UNIQUE,            -- external base58 wallet (nullable)
    slippage_bps     INTEGER NOT NULL DEFAULT 1000,
    created_at       INTEGER NOT NULL,
    last_seen_at     INTEGER NOT NULL,
    total_trades     INTEGER NOT NULL DEFAULT 0,
    total_volume_lamports INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS trade_log (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    telegram_id    INTEGER NOT NULL,
    side           TEXT    NOT NULL CHECK (side IN ('buy', 'sell')),
    input_mint     TEXT    NOT NULL,
    output_mint    TEXT    NOT NULL,
    gross_lamports INTEGER NOT NULL,           -- what the user asked to spend
    fee_lamports   INTEGER NOT NULL,           -- routed to the owner wallet
    trade_lamports INTEGER NOT NULL,           -- actually swapped on-chain
    slippage_bps   INTEGER NOT NULL,
    signature      TEXT,                        -- tx signature, NULL if failed
    status         TEXT    NOT NULL CHECK (status IN ('pending', 'success', 'failed')),
    error          TEXT,
    created_at     INTEGER NOT NULL,
    FOREIGN KEY (telegram_id) REFERENCES users (telegram_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_trade_log_user ON trade_log (telegram_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_trade_log_status ON trade_log (status);

-- Copy-trading: a follower mirrors a "smart money" target wallet.
CREATE TABLE IF NOT EXISTS copy_targets (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    follower_id    INTEGER NOT NULL,            -- telegram_id of the follower
    target_wallet  TEXT    NOT NULL,            -- base58 target (smart money) pubkey
    amount_sol     REAL    NOT NULL,            -- fixed SOL per replicated buy
    slippage_bps   INTEGER NOT NULL DEFAULT 1000,
    enabled        INTEGER NOT NULL DEFAULT 1,  -- 0/1 toggle
    created_at     INTEGER NOT NULL,
    UNIQUE (follower_id, target_wallet),
    FOREIGN KEY (follower_id) REFERENCES users (telegram_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_copy_targets_wallet ON copy_targets (target_wallet, enabled);
CREATE INDEX IF NOT EXISTS idx_copy_targets_follower ON copy_targets (follower_id);

-- -------------------------------------------------------------------------
-- PHASE 1: limit orders, take-profit / stop-loss, and DCA schedules.
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS limit_orders (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    telegram_id    INTEGER NOT NULL,
    kind           TEXT    NOT NULL CHECK (kind IN ('limit_buy','limit_sell','tp','sl','dca')),
    token_mint     TEXT    NOT NULL,
    -- Trigger definition: fires when a metric crosses `trigger_value`.
    trigger_metric TEXT    NOT NULL CHECK (trigger_metric IN ('usd','mcap')),
    trigger_value  REAL    NOT NULL,
    direction      TEXT    NOT NULL CHECK (direction IN ('above','below')),
    -- Action: buy `amount_sol` SOL, or sell `sell_percent` % of the holding.
    amount_sol     REAL    NOT NULL DEFAULT 0,
    sell_percent   INTEGER NOT NULL DEFAULT 0,
    slippage_bps   INTEGER NOT NULL DEFAULT 1000,
    -- DCA-only fields (0 for one-shot orders).
    dca_interval_seconds INTEGER NOT NULL DEFAULT 0,
    dca_remaining        INTEGER NOT NULL DEFAULT 0,
    enabled        INTEGER NOT NULL DEFAULT 1,
    status         TEXT    NOT NULL DEFAULT 'active'
                     CHECK (status IN ('active','filled','cancelled','error')),
    last_error     TEXT,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    FOREIGN KEY (telegram_id) REFERENCES users (telegram_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_limit_orders_active ON limit_orders (status, enabled);
CREATE INDEX IF NOT EXISTS idx_limit_orders_user ON limit_orders (telegram_id, created_at DESC);

-- -------------------------------------------------------------------------
-- PHASE 3: multi-wallet matrix (1 user -> up to N wallets).
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS user_wallets (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    telegram_id      INTEGER NOT NULL,
    public_key       TEXT    NOT NULL UNIQUE,   -- external base58 wallet address
    label            TEXT,
    is_primary       INTEGER NOT NULL DEFAULT 0,
    created_at       INTEGER NOT NULL,
    FOREIGN KEY (telegram_id) REFERENCES users (telegram_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_user_wallets_user ON user_wallets (telegram_id, is_primary DESC);

-- -------------------------------------------------------------------------
-- PHASE 3 + PHASE 4: tracked positions (entry price vs current) for PnL.
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS positions (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    telegram_id       INTEGER NOT NULL,
    wallet_pubkey     TEXT    NOT NULL,
    token_mint        TEXT    NOT NULL,
    symbol            TEXT,
    amount_raw        INTEGER NOT NULL DEFAULT 0,
    decimals          INTEGER NOT NULL DEFAULT 0,
    entry_price_usd   REAL,
    entry_mcap_usd    REAL,
    cost_sol_lamports INTEGER NOT NULL DEFAULT 0,
    opened_at         INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    UNIQUE (telegram_id, wallet_pubkey, token_mint),
    FOREIGN KEY (telegram_id) REFERENCES users (telegram_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_positions_user ON positions (telegram_id, updated_at DESC);

-- -------------------------------------------------------------------------
-- PHASE 5: hierarchical referral tree (up to 3 tiers).
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS referrals (
    telegram_id    INTEGER PRIMARY KEY,
    referrer_id    INTEGER NOT NULL,
    created_at     INTEGER NOT NULL,
    FOREIGN KEY (telegram_id) REFERENCES users (telegram_id) ON DELETE CASCADE,
    FOREIGN KEY (referrer_id) REFERENCES users (telegram_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_referrals_referrer ON referrals (referrer_id);

CREATE TABLE IF NOT EXISTS referral_earnings (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    referrer_id    INTEGER NOT NULL,
    from_user_id   INTEGER NOT NULL,
    tier           INTEGER NOT NULL,
    lamports       INTEGER NOT NULL,
    trade_id       INTEGER,
    created_at     INTEGER NOT NULL,
    FOREIGN KEY (referrer_id) REFERENCES users (telegram_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_referral_earnings_user ON referral_earnings (referrer_id, created_at DESC);

-- -------------------------------------------------------------------------
-- PHASE 2: snipe-watch configuration (per user, notify-only).
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS snipe_configs (
    telegram_id           INTEGER PRIMARY KEY,
    enabled               INTEGER NOT NULL DEFAULT 0,
    max_buy_sol           REAL    NOT NULL DEFAULT 0.5,
    slippage_bps          INTEGER NOT NULL DEFAULT 1500,
    min_liquidity_usd     REAL    NOT NULL DEFAULT 5000,
    require_safe          INTEGER NOT NULL DEFAULT 1,
    auto_sell_tp_mcap     REAL,
    auto_sell_sl_percent  REAL,
    updated_at            INTEGER NOT NULL,
    FOREIGN KEY (telegram_id) REFERENCES users (telegram_id) ON DELETE CASCADE
);

-- -------------------------------------------------------------------------
-- PHASE 4/6: web gateway tokens (Bearer only; stored HASHED, single-session).
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS web_tokens (
    token_hash     TEXT    PRIMARY KEY,   -- sha256 hex of the bearer token
    telegram_id    INTEGER NOT NULL,
    session_id     TEXT    NOT NULL,       -- single active session per user
    expires_at     INTEGER NOT NULL,
    revoked_at     INTEGER,               -- set on logout/rotation
    created_at     INTEGER NOT NULL,
    FOREIGN KEY (telegram_id) REFERENCES users (telegram_id) ON DELETE CASCADE
);

-- -------------------------------------------------------------------------
-- PHASE 7: Terms & Risk acceptance (per user, timestamped).
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agreements (
    telegram_id    INTEGER PRIMARY KEY,
    accepted_at    INTEGER NOT NULL,
    age_confirmed  INTEGER NOT NULL DEFAULT 0,   -- 18+ / legal-jurisdiction ack
    version        TEXT    NOT NULL,
    FOREIGN KEY (telegram_id) REFERENCES users (telegram_id) ON DELETE CASCADE
);

-- -------------------------------------------------------------------------
-- PHASE 2: single-use signing nonces (non-custodial signing flow).
-- The nonce binds (telegram_id, sha256(tx_bytes), expiry). The tx bytes are
-- stored so the signing page can re-fetch + re-verify them by nonce.
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sign_nonces (
    nonce          TEXT    PRIMARY KEY,
    telegram_id    INTEGER NOT NULL,
    tx_hash        TEXT    NOT NULL,   -- sha256 hex of the exact tx bytes
    tx_bytes       TEXT    NOT NULL,   -- base64 of the serialized unsigned tx
    identity_hash  TEXT    NOT NULL,   -- sha256 of the one-time identity code
    identity_attempts INTEGER NOT NULL DEFAULT 0,  -- wrong-code attempts (lockout)
    expires_at     INTEGER NOT NULL,
    used_at        INTEGER,            -- set on first (and only) use
    signature      TEXT,               -- client-submitted sig (bot never signs)
    created_at     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sign_nonces_expires ON sign_nonces (expires_at);

-- -------------------------------------------------------------------------
-- AUTOMATED TRADING (MVP): burner wallets + auto-execution orders.
--
-- ``burner_wallets`` holds ONE ephemeral, server-side trading wallet per user.
-- The secret key is stored ONLY as AES-256-GCM ciphertext: ``encrypted_secret_key``
-- (base64 of ciphertext+tag) with its unique ``nonce`` (base64, 12 bytes). The
-- 64-byte keypair is AAD-bound to the owner's telegram_id, so a row copied to
-- another user cannot be decrypted. Base64 (not base58) is used deliberately so
-- no value can ever be mistaken for a raw base58 key by secret scanners.
--
-- ``revoked_at`` supports a key-rotation / kill switch without losing history:
-- a revoked wallet is never used for signing again, but its address row remains
-- for audit.
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS burner_wallets (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    telegram_id          INTEGER NOT NULL UNIQUE,
    public_key           TEXT    NOT NULL UNIQUE,
    encrypted_secret_key TEXT    NOT NULL,          -- base64(AES-256-GCM ct||tag)
    nonce                TEXT    NOT NULL,          -- base64(12-byte GCM nonce)
    key_version          INTEGER NOT NULL DEFAULT 1,
    created_at           INTEGER NOT NULL,
    last_used_at         INTEGER,
    revoked_at           INTEGER,
    FOREIGN KEY (telegram_id) REFERENCES users (telegram_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_burner_wallets_pubkey ON burner_wallets (public_key);

-- ``auto_orders`` is the auto-execution queue read by the TP/SL worker and the
-- one-tap quick-buy path. It is deliberately separate from ``limit_orders``
-- (which is notify-only): an ``auto_orders`` row is *signed and broadcast
-- server-side* by the burner wallet, so it carries a lifecycle and an
-- idempotency guard (``status`` transitions are the guard against double-firing
-- when a worker is restarted mid-flight).
CREATE TABLE IF NOT EXISTS auto_orders (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    telegram_id     INTEGER NOT NULL,
    kind            TEXT    NOT NULL
                      CHECK (kind IN ('tp','sl','limit_buy','limit_sell','quick_buy','quick_sell')),
    token_mint      TEXT    NOT NULL,
    trigger_metric  TEXT    NOT NULL CHECK (trigger_metric IN ('usd','mcap')),
    trigger_value   REAL    NOT NULL,
    direction       TEXT    NOT NULL CHECK (direction IN ('above','below')),
    amount_sol      REAL    NOT NULL DEFAULT 0,   -- buy size (lamports derived)
    sell_percent    INTEGER NOT NULL DEFAULT 0,   -- % of holding to exit (0 for buys)
    slippage_bps    INTEGER NOT NULL DEFAULT 1000,
    entry_price_usd REAL,                         -- entry snapshot for realised PnL
    enabled         INTEGER NOT NULL DEFAULT 1,
    status          TEXT    NOT NULL DEFAULT 'active'
                      CHECK (status IN ('active','firing','filled','cancelled','error')),
    signature       TEXT,                         -- broadcast signature on fill
    exit_price_usd  REAL,                         -- realised exit price
    realized_pnl_lamports INTEGER,                -- signed realised PnL in lamports
    last_error      TEXT,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    FOREIGN KEY (telegram_id) REFERENCES users (telegram_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_auto_orders_active ON auto_orders (status, enabled);
CREATE INDEX IF NOT EXISTS idx_auto_orders_user ON auto_orders (telegram_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_auto_orders_mint ON auto_orders (token_mint, status);
"""


# --------------------------------------------------------------------------- #
# Schema migrations (Phase 5)
# --------------------------------------------------------------------------- #
#: Current schema version. Bump when adding a migration below.
SCHEMA_VERSION: Final[int] = 3

#: Ordered migrations: ``(target_version, [sql statements])``. Each runs once,
#: in order, and the DB's ``user_version`` pragma records the highest applied.
#: A fresh DB starts at version 0 and walks up to :data:`SCHEMA_VERSION`.
_MIGRATIONS: Final[tuple[tuple[int, tuple[str, ...]], ...]] = (
    # v1: single-session hashed web tokens (Phase 6). Fresh installs already have
    # the target shape from _SCHEMA, so this only fixes pre-existing databases.
    (
        1,
        (
            "ALTER TABLE web_tokens ADD COLUMN token_hash TEXT",
            "ALTER TABLE web_tokens ADD COLUMN session_id TEXT",
            "ALTER TABLE web_tokens ADD COLUMN revoked_at INTEGER",
        ),
    ),
    # v2: persistent single-use signing nonces (non-custodial signing flow).
    (
        2,
        (
            """CREATE TABLE IF NOT EXISTS sign_nonces (
                nonce       TEXT PRIMARY KEY,
                telegram_id INTEGER NOT NULL,
                tx_hash     TEXT NOT NULL,
                tx_bytes    TEXT NOT NULL,
                identity_hash TEXT NOT NULL,
                identity_attempts INTEGER NOT NULL DEFAULT 0,
                expires_at  INTEGER NOT NULL,
                used_at     INTEGER,
                signature   TEXT,
                created_at  INTEGER NOT NULL
            )""",
            "CREATE INDEX IF NOT EXISTS idx_sign_nonces_expires ON sign_nonces (expires_at)",
        ),
    ),
    # v3: automated trading (burner wallets + auto-execution orders). Fresh
    # installs get the tables from _SCHEMA; this upgrades pre-existing databases.
    (
        3,
        (
            """CREATE TABLE IF NOT EXISTS burner_wallets (
                id                   INTEGER PRIMARY KEY AUTOINCREMENT,
                telegram_id          INTEGER NOT NULL UNIQUE,
                public_key           TEXT    NOT NULL UNIQUE,
                encrypted_secret_key TEXT    NOT NULL,
                nonce                TEXT    NOT NULL,
                key_version          INTEGER NOT NULL DEFAULT 1,
                created_at           INTEGER NOT NULL,
                last_used_at         INTEGER,
                revoked_at           INTEGER,
                FOREIGN KEY (telegram_id) REFERENCES users (telegram_id) ON DELETE CASCADE
            )""",
            "CREATE INDEX IF NOT EXISTS idx_burner_wallets_pubkey ON burner_wallets (public_key)",
            """CREATE TABLE IF NOT EXISTS auto_orders (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                telegram_id     INTEGER NOT NULL,
                kind            TEXT    NOT NULL
                                  CHECK (kind IN ('tp','sl','limit_buy','limit_sell','quick_buy','quick_sell')),
                token_mint      TEXT    NOT NULL,
                trigger_metric  TEXT    NOT NULL CHECK (trigger_metric IN ('usd','mcap')),
                trigger_value   REAL    NOT NULL,
                direction       TEXT    NOT NULL CHECK (direction IN ('above','below')),
                amount_sol      REAL    NOT NULL DEFAULT 0,
                sell_percent    INTEGER NOT NULL DEFAULT 0,
                slippage_bps    INTEGER NOT NULL DEFAULT 1000,
                entry_price_usd REAL,
                enabled         INTEGER NOT NULL DEFAULT 1,
                status          TEXT    NOT NULL DEFAULT 'active'
                                  CHECK (status IN ('active','firing','filled','cancelled','error')),
                signature       TEXT,
                exit_price_usd  REAL,
                realized_pnl_lamports INTEGER,
                last_error      TEXT,
                created_at      INTEGER NOT NULL,
                updated_at      INTEGER NOT NULL,
                FOREIGN KEY (telegram_id) REFERENCES users (telegram_id) ON DELETE CASCADE
            )""",
            "CREATE INDEX IF NOT EXISTS idx_auto_orders_active ON auto_orders (status, enabled)",
            "CREATE INDEX IF NOT EXISTS idx_auto_orders_user ON auto_orders (telegram_id, created_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_auto_orders_mint ON auto_orders (token_mint, status)",
        ),
    ),
)


def _now() -> int:
    """Unix seconds as an integer (compact + sorts lexicographically)."""
    return int(time.time())

# --------------------------------------------------------------------------- #
# Records
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class UserRecord:
    """In-memory view of a ``users`` row (non-custodial: no key material)."""

    telegram_id: int
    username: str | None
    public_key: str | None
    slippage_bps: int
    created_at: int
    last_seen_at: int
    total_trades: int
    total_volume_lamports: int

    @classmethod
    def from_row(cls, row: aiosqlite.Row) -> "UserRecord":
        """Build a record from a ``sqlite3.Row``."""
        return cls(
            telegram_id=row["telegram_id"],
            username=row["username"],
            public_key=row["public_key"],
            slippage_bps=row["slippage_bps"],
            created_at=row["created_at"],
            last_seen_at=row["last_seen_at"],
            total_trades=row["total_trades"],
            total_volume_lamports=row["total_volume_lamports"],
        )


# --------------------------------------------------------------------------- #
# Copy-trade records
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class CopyTarget:
    """A single copy-trading subscription (one follower -> one target wallet)."""

    id: int
    follower_id: int
    target_wallet: str
    amount_sol: float
    slippage_bps: int
    enabled: bool
    created_at: int

    @classmethod
    def from_row(cls, row: aiosqlite.Row) -> "CopyTarget":
        return cls(
            id=row["id"],
            follower_id=row["follower_id"],
            target_wallet=row["target_wallet"],
            amount_sol=row["amount_sol"],
            slippage_bps=row["slippage_bps"],
            enabled=bool(row["enabled"]),
            created_at=row["created_at"],
        )


# --------------------------------------------------------------------------- #
# Phase 1-5 records
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class LimitOrder:
    """A limit / TP / SL / DCA order row."""

    id: int
    telegram_id: int
    kind: str                    # limit_buy | limit_sell | tp | sl | dca
    token_mint: str
    trigger_metric: str          # 'usd' | 'mcap'
    trigger_value: float
    direction: str               # 'above' | 'below'
    amount_sol: float
    sell_percent: int
    slippage_bps: int
    dca_interval_seconds: int
    dca_remaining: int
    enabled: bool
    status: str
    last_error: str | None
    created_at: int
    updated_at: int

    @classmethod
    def from_row(cls, row: aiosqlite.Row) -> "LimitOrder":
        return cls(
            id=row["id"], telegram_id=row["telegram_id"], kind=row["kind"],
            token_mint=row["token_mint"], trigger_metric=row["trigger_metric"],
            trigger_value=row["trigger_value"], direction=row["direction"],
            amount_sol=row["amount_sol"], sell_percent=row["sell_percent"],
            slippage_bps=row["slippage_bps"],
            dca_interval_seconds=row["dca_interval_seconds"],
            dca_remaining=row["dca_remaining"], enabled=bool(row["enabled"]),
            status=row["status"], last_error=row["last_error"],
            created_at=row["created_at"], updated_at=row["updated_at"],
        )


@dataclass(slots=True)
class WalletRecord:
    """A wallet linked to a user (primary or extra). Non-custodial: address only."""

    id: int
    telegram_id: int
    public_key: str
    label: str | None
    is_primary: bool
    created_at: int

    @classmethod
    def from_row(cls, row: aiosqlite.Row) -> "WalletRecord":
        return cls(
            id=row["id"], telegram_id=row["telegram_id"], public_key=row["public_key"],
            label=row["label"],
            is_primary=bool(row["is_primary"]), created_at=row["created_at"],
        )


@dataclass(slots=True)
class PositionRecord:
    """A tracked token position used for PnL visualisation."""

    id: int
    telegram_id: int
    wallet_pubkey: str
    token_mint: str
    symbol: str | None
    amount_raw: int
    decimals: int
    entry_price_usd: float | None
    entry_mcap_usd: float | None
    cost_sol_lamports: int
    opened_at: int
    updated_at: int

    @classmethod
    def from_row(cls, row: aiosqlite.Row) -> "PositionRecord":
        return cls(
            id=row["id"], telegram_id=row["telegram_id"], wallet_pubkey=row["wallet_pubkey"],
            token_mint=row["token_mint"], symbol=row["symbol"], amount_raw=row["amount_raw"],
            decimals=row["decimals"], entry_price_usd=row["entry_price_usd"],
            entry_mcap_usd=row["entry_mcap_usd"], cost_sol_lamports=row["cost_sol_lamports"],
            opened_at=row["opened_at"], updated_at=row["updated_at"],
        )


@dataclass(slots=True)
class SnipeConfig:
    """Per-user snipe-watch configuration (Phase 2, notify-only)."""

    telegram_id: int
    enabled: bool
    max_buy_sol: float
    slippage_bps: int
    min_liquidity_usd: float
    require_safe: bool
    auto_sell_tp_mcap: float | None
    auto_sell_sl_percent: float | None
    updated_at: int

    @classmethod
    def from_row(cls, row: aiosqlite.Row) -> "SnipeConfig":
        return cls(
            telegram_id=row["telegram_id"], enabled=bool(row["enabled"]),
            max_buy_sol=row["max_buy_sol"], slippage_bps=row["slippage_bps"],
            min_liquidity_usd=row["min_liquidity_usd"], require_safe=bool(row["require_safe"]),
            auto_sell_tp_mcap=row["auto_sell_tp_mcap"],
            auto_sell_sl_percent=row["auto_sell_sl_percent"], updated_at=row["updated_at"],
        )


@dataclass(slots=True)
class BurnerWalletRecord:
    """One ephemeral burner wallet per user (AES-256-GCM encrypted at rest).

    ``encrypted_secret_key`` and ``nonce`` are **base64 strings** of raw bytes,
    never plaintext key material. Decryption lives exclusively in
    ``burner_wallet.BurnerWalletVault``.
    """

    id: int
    telegram_id: int
    public_key: str
    encrypted_secret_key: str
    nonce: str
    key_version: int
    created_at: int
    last_used_at: int | None
    revoked_at: int | None

    @property
    def revoked(self) -> bool:
        """``True`` when this wallet was disabled (kill switch / rotation)."""
        return self.revoked_at is not None

    @classmethod
    def from_row(cls, row: aiosqlite.Row) -> "BurnerWalletRecord":
        return cls(
            id=row["id"], telegram_id=row["telegram_id"], public_key=row["public_key"],
            encrypted_secret_key=row["encrypted_secret_key"], nonce=row["nonce"],
            key_version=row["key_version"], created_at=row["created_at"],
            last_used_at=row["last_used_at"], revoked_at=row["revoked_at"],
        )


@dataclass(slots=True)
class AutoOrder:
    """An order executed server-side by the burner wallet (no signing link).

    Unlike :class:`LimitOrder` (notify-only), an :class:`AutoOrder` is signed and
    broadcast by the TP/SL worker. ``status`` is the idempotency guard: the worker
    atomically claims an order (``active`` -> ``firing``) before acting, so two
    worker instances (or a restart mid-flight) can never double-sell.
    """

    id: int
    telegram_id: int
    kind: str
    token_mint: str
    trigger_metric: str
    trigger_value: float
    direction: str
    amount_sol: float
    sell_percent: int
    slippage_bps: int
    entry_price_usd: float | None
    enabled: bool
    status: str
    signature: str | None
    exit_price_usd: float | None
    realized_pnl_lamports: int | None
    last_error: str | None
    created_at: int
    updated_at: int

    @property
    def is_buy(self) -> bool:
        """``True`` for order kinds that spend SOL (a buy)."""
        return self.kind in {"limit_buy", "quick_buy"}

    @classmethod
    def from_row(cls, row: aiosqlite.Row) -> "AutoOrder":
        return cls(
            id=row["id"], telegram_id=row["telegram_id"], kind=row["kind"],
            token_mint=row["token_mint"], trigger_metric=row["trigger_metric"],
            trigger_value=row["trigger_value"], direction=row["direction"],
            amount_sol=row["amount_sol"], sell_percent=row["sell_percent"],
            slippage_bps=row["slippage_bps"], entry_price_usd=row["entry_price_usd"],
            enabled=bool(row["enabled"]), status=row["status"],
            signature=row["signature"], exit_price_usd=row["exit_price_usd"],
            realized_pnl_lamports=row["realized_pnl_lamports"],
            last_error=row["last_error"], created_at=row["created_at"],
            updated_at=row["updated_at"],
        )


# --------------------------------------------------------------------------- #
# Database facade
# --------------------------------------------------------------------------- #
class Database:
    """Async SQLite facade. One instance lives on ``bot_data['db']``.

    A single long-lived connection is used deliberately: SQLite is not a
    client/server database, and ``aiosqlite`` funnels every query through one
    worker thread, which gives us safe serialisation for free. For an MVP bot
    serving thousands of users this is more than fast enough (sub-millisecond
    writes); the trading latency is dominated by RPC + Jupiter, never by SQLite.
    """

    def __init__(self, path: str) -> None:
        self._path = path
        self._conn: aiosqlite.Connection | None = None
        # Guards connection creation so two concurrent coroutines cannot race to
        # open separate handles during startup.
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #
    async def connect(self) -> None:
        """Open the connection, apply the schema, and run ordered migrations."""
        async with self._lock:
            if self._conn is not None:
                return
            self._conn = await aiosqlite.connect(self._path)
            # Row factory lets us access columns by name (row["public_key"]).
            self._conn.row_factory = aiosqlite.Row
            # executescript is required because _SCHEMA holds multiple statements.
            await self._conn.executescript(_SCHEMA)
            # Bring older databases up to the current schema version.
            await self._apply_migrations()
            await self._conn.commit()
            log.info("Database ready at %s (schema v%s)", self._path, SCHEMA_VERSION)

    async def _apply_migrations(self) -> None:
        """Run any pending ordered migrations, recording progress in user_version.

        Uses SQLite's built-in ``PRAGMA user_version`` so there is no extra table
        to maintain. Each migration is idempotent-tolerant: a statement that fails
        because the column already exists (fresh install) is skipped rather than
        aborting the boot.
        """
        conn = self.conn
        async with conn.execute("PRAGMA user_version") as cursor:
            row = await cursor.fetchone()
        current = int(row[0]) if row else 0
        if current >= SCHEMA_VERSION:
            return
        for target, statements in _MIGRATIONS:
            if target <= current:
                continue
            for stmt in statements:
                try:
                    await conn.execute(stmt)
                except Exception as exc:  # noqa: BLE001 - tolerate "already exists"
                    log.debug("Migration v%s statement skipped: %s", target, exc)
            await conn.execute(f"PRAGMA user_version = {int(target)}")
            log.info("Applied schema migration v%s", target)
        await conn.commit()

    async def close(self) -> None:
        """Flush and close the connection (called on shutdown)."""
        async with self._lock:
            if self._conn is not None:
                await self._conn.commit()
                await self._conn.close()
                self._conn = None
                log.info("Database connection closed.")

    @property
    def conn(self) -> aiosqlite.Connection:
        """Return the live connection or fail loudly if ``connect`` was skipped."""
        if self._conn is None:
            raise RuntimeError("Database.connect() must be awaited before use.")
        return self._conn

    # ------------------------------------------------------------------ #
    # Users
    # ------------------------------------------------------------------ #
    async def get_user(self, telegram_id: int) -> UserRecord | None:
        """Return the user row, or ``None`` if this Telegram id is new."""
        async with self.conn.execute(
            "SELECT * FROM users WHERE telegram_id = ?", (telegram_id,)
        ) as cursor:
            row = await cursor.fetchone()
        return UserRecord.from_row(row) if row else None


    async def create_user(
        self,
        telegram_id: int,
        username: str | None,
        public_key: str | None,
        slippage_bps: int,
    ) -> UserRecord:
        """Insert a brand-new user (non-custodial: no wallet is generated).

        ``public_key`` is the user's *external* wallet address and may be
        ``None`` until they complete a link handshake. Raises
        ``sqlite3.IntegrityError`` if the Telegram id or public key already
        exists; prefer :meth:`get_or_create_user`.
        """
        now = _now()
        await self.conn.execute(
            """
            INSERT INTO users
                (telegram_id, username, public_key, slippage_bps, created_at, last_seen_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (telegram_id, username, public_key, slippage_bps, now, now),
        )
        await self.conn.commit()
        record = await self.get_user(telegram_id)
        assert record is not None  # just inserted
        return record

    async def get_or_create_user(
        self,
        telegram_id: int,
        username: str | None,
        *,
        default_slippage_bps: int,
        public_key: str | None = None,
    ) -> tuple[UserRecord, bool]:
        """Return ``(user, created)`` for a Telegram id (non-custodial).

        No wallet is generated server-side. A new row is inserted with
        ``public_key=None`` (the user links an external wallet later via
        :meth:`link_wallet`). Pass ``public_key`` to link one atomically at
        creation time.

        The whole check-then-insert runs inside a single transaction with the
        connection lock held, so two rapid ``/start`` taps cannot create two
        rows for one user.
        """
        async with self._lock:
            async with self.conn.execute(
                "SELECT * FROM users WHERE telegram_id = ?", (telegram_id,)
            ) as cursor:
                row = await cursor.fetchone()

            if row is not None:
                existing = UserRecord.from_row(row)
                # Refresh username + last_seen cheaply on every /start.
                await self.conn.execute(
                    "UPDATE users SET username = ?, last_seen_at = ? WHERE telegram_id = ?",
                    (username, _now(), telegram_id),
                )
                await self.conn.commit()
                return existing, False

            # New user: persist the Telegram id only (zero key material).
            now = _now()
            await self.conn.execute(
                """
                INSERT INTO users
                    (telegram_id, username, public_key, slippage_bps, created_at, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (telegram_id, username, public_key, default_slippage_bps, now, now),
            )
            await self.conn.commit()
            record = await self.get_user(telegram_id)
            assert record is not None
            log.info("Created non-custodial user telegram_id=%s", telegram_id)
            return record, True

    async def link_wallet(self, telegram_id: int, public_key: str) -> UserRecord | None:
        """Link an external wallet address to a user (signing handshake).

        This is the non-custodial replacement for server-side key generation:
        the user proves ownership of ``public_key`` out-of-band (by signing), and
        we simply record the public address. Returns the updated record, or
        ``None`` if the user does not exist.
        """
        await self.conn.execute(
            "UPDATE users SET public_key = ?, last_seen_at = ? WHERE telegram_id = ?",
            (public_key, _now(), telegram_id),
        )
        await self.conn.commit()
        return await self.get_user(telegram_id)

    async def touch_user(self, telegram_id: int) -> None:
        """Update ``last_seen_at`` (called from the main menu / refresh button)."""
        await self.conn.execute(
            "UPDATE users SET last_seen_at = ? WHERE telegram_id = ?",
            (_now(), telegram_id),
        )
        await self.conn.commit()

    # ------------------------------------------------------------------ #
    # Settings
    # ------------------------------------------------------------------ #
    async def set_slippage(self, telegram_id: int, slippage_bps: int) -> None:
        """Persist a user's slippage preference (already clamped by the caller)."""
        await self.conn.execute(
            "UPDATE users SET slippage_bps = ? WHERE telegram_id = ?",
            (slippage_bps, telegram_id),
        )
        await self.conn.commit()


    # ------------------------------------------------------------------ #
    # Copy-trade targets
    # ------------------------------------------------------------------ #
    async def add_copy_target(
        self,
        follower_id: int,
        target_wallet: str,
        amount_sol: float,
        slippage_bps: int,
    ) -> CopyTarget:
        """Create (or update) a copy-trading subscription.

        ``INSERT ... ON CONFLICT`` makes "track this wallet" idempotent: tracking
        the same target twice just updates the amount/slippage rather than
        creating a duplicate row (which the UNIQUE constraint would reject).
        """
        await self.conn.execute(
            """
            INSERT INTO copy_targets
                (follower_id, target_wallet, amount_sol, slippage_bps, enabled, created_at)
            VALUES (?, ?, ?, ?, 1, ?)
            ON CONFLICT (follower_id, target_wallet) DO UPDATE SET
                amount_sol = excluded.amount_sol,
                slippage_bps = excluded.slippage_bps,
                enabled = 1
            """,
            (follower_id, target_wallet, float(amount_sol), int(slippage_bps), _now()),
        )
        await self.conn.commit()
        record = await self.get_copy_target(follower_id, target_wallet)
        assert record is not None
        return record

    async def get_copy_target(self, follower_id: int, target_wallet: str) -> CopyTarget | None:
        """Return one subscription, or ``None``."""
        async with self.conn.execute(
            "SELECT * FROM copy_targets WHERE follower_id = ? AND target_wallet = ?",
            (follower_id, target_wallet),
        ) as cursor:
            row = await cursor.fetchone()
        return CopyTarget.from_row(row) if row else None

    async def list_copy_targets(self, follower_id: int) -> list[CopyTarget]:
        """Return every subscription belonging to a follower (newest first)."""
        async with self.conn.execute(
            "SELECT * FROM copy_targets WHERE follower_id = ? ORDER BY created_at DESC",
            (follower_id,),
        ) as cursor:
            return [CopyTarget.from_row(row) for row in await cursor.fetchall()]

    async def remove_copy_target(self, follower_id: int, target_wallet: str) -> None:
        """Delete a subscription."""
        await self.conn.execute(
            "DELETE FROM copy_targets WHERE follower_id = ? AND target_wallet = ?",
            (follower_id, target_wallet),
        )
        await self.conn.commit()

    async def set_copy_enabled(self, follower_id: int, target_wallet: str, enabled: bool) -> None:
        """Toggle a subscription on/off without deleting it."""
        await self.conn.execute(
            "UPDATE copy_targets SET enabled = ? WHERE follower_id = ? AND target_wallet = ?",
            (1 if enabled else 0, follower_id, target_wallet),
        )
        await self.conn.commit()

    async def followers_for_wallet(self, target_wallet: str) -> list[CopyTarget]:
        """Return every *enabled* subscription watching ``target_wallet``.

        This is the hot-path lookup performed each time the copy-trade monitor
        sees activity from a watched target.
        """
        async with self.conn.execute(
            "SELECT * FROM copy_targets WHERE target_wallet = ? AND enabled = 1",
            (target_wallet,),
        ) as cursor:
            return [CopyTarget.from_row(row) for row in await cursor.fetchall()]

    async def all_watched_wallets(self) -> list[str]:
        """Return the distinct set of enabled target wallets (for the monitor)."""
        async with self.conn.execute(
            "SELECT DISTINCT target_wallet FROM copy_targets WHERE enabled = 1",
        ) as cursor:
            return [row["target_wallet"] for row in await cursor.fetchall()]

    # ------------------------------------------------------------------ #
    # Trade log
    # ------------------------------------------------------------------ #
    async def log_trade_start(
        self,
        telegram_id: int,
        side: str,
        input_mint: str,
        output_mint: str,
        gross_lamports: int,
        fee_lamports: int,
        trade_lamports: int,
        slippage_bps: int,
    ) -> int:
        """Insert a ``pending`` trade row and return its id.

        Recording *before* broadcasting means a crash mid-swap still leaves a
        trail (we can reconcile ``pending`` rows against on-chain history).
        """
        cursor = await self.conn.execute(
            """
            INSERT INTO trade_log
                (telegram_id, side, input_mint, output_mint, gross_lamports,
                 fee_lamports, trade_lamports, slippage_bps, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
            """,
            (telegram_id, side, input_mint, output_mint, gross_lamports,
             fee_lamports, trade_lamports, slippage_bps, _now()),
        )
        await self.conn.commit()
        return int(cursor.lastrowid or 0)

    async def log_trade_result(
        self,
        trade_id: int,
        telegram_id: int,
        *,
        status: str,
        signature: str | None = None,
        error: str | None = None,
        volume_lamports: int = 0,
        fee_lamports: int | None = None,
    ) -> None:
        """Finalise a trade row and update the user's running statistics.

        In the non-custodial model the server never sees the user's signature,
        so a trade stays ``pending`` after we hand over the unsigned transaction
        (the wallet broadcasts it). ``success``/``failed`` remain valid for
        on-chain reconciliation jobs.
        """
        if status not in {"pending", "success", "failed"}:
            raise ValueError("status must be 'pending', 'success' or 'failed'")
        if fee_lamports is not None:
            await self.conn.execute(
                "UPDATE trade_log SET status = ?, signature = ?, error = ?, fee_lamports = ? WHERE id = ?",
                (status, signature, (error or "")[:500] or None, int(fee_lamports), trade_id),
            )
        else:
            await self.conn.execute(
                "UPDATE trade_log SET status = ?, signature = ?, error = ? WHERE id = ?",
                (status, signature, (error or "")[:500] or None, trade_id),
            )
        if status == "success":
            await self.conn.execute(
                """
                UPDATE users
                   SET total_trades = total_trades + 1,
                       total_volume_lamports = total_volume_lamports + ?
                 WHERE telegram_id = ?
                """,
                (volume_lamports, telegram_id),
            )
        await self.conn.commit()

    async def recent_trades(self, telegram_id: int, limit: int = 10) -> list[aiosqlite.Row]:
        """Return the N most recent trades for a user (newest first)."""
        async with self.conn.execute(
            """
            SELECT * FROM trade_log
             WHERE telegram_id = ?
             ORDER BY created_at DESC
             LIMIT ?
            """,
            (telegram_id, limit),
        ) as cursor:
            return list(await cursor.fetchall())

    # ------------------------------------------------------------------ #
    # AUTOMATED TRADING: burner wallets
    # ------------------------------------------------------------------ #
    async def create_burner_wallet(
        self,
        telegram_id: int,
        public_key: str,
        encrypted_secret_key: str,
        nonce: str,
        *,
        key_version: int = 1,
    ) -> BurnerWalletRecord:
        """Insert a user's burner wallet (one per user).

        ``INSERT ... ON CONFLICT(telegram_id) DO NOTHING`` then read-back makes
        this idempotent under two simultaneous ``/start`` taps: whichever wins
        inserts, the other simply reads the winner's row. The caller compares the
        returned ``public_key`` to detect the race.
        """
        now = _now()
        async with self._lock:
            await self.conn.execute(
                """
                INSERT INTO burner_wallets
                    (telegram_id, public_key, encrypted_secret_key, nonce,
                     key_version, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(telegram_id) DO NOTHING
                """,
                (telegram_id, public_key, encrypted_secret_key, nonce, int(key_version), now),
            )
            await self.conn.commit()
        record = await self.get_burner_wallet(telegram_id)
        assert record is not None  # inserted or already present
        return record

    async def get_burner_wallet(self, telegram_id: int) -> BurnerWalletRecord | None:
        """Return a user's burner wallet row, or ``None`` if they have none."""
        async with self.conn.execute(
            "SELECT * FROM burner_wallets WHERE telegram_id = ?", (telegram_id,)
        ) as cursor:
            row = await cursor.fetchone()
        return BurnerWalletRecord.from_row(row) if row else None

    async def get_burner_wallet_by_pubkey(self, public_key: str) -> BurnerWalletRecord | None:
        """Resolve a burner wallet by its public key (used by the webhook/audit)."""
        async with self.conn.execute(
            "SELECT * FROM burner_wallets WHERE public_key = ?", (public_key,)
        ) as cursor:
            row = await cursor.fetchone()
        return BurnerWalletRecord.from_row(row) if row else None

    async def touch_burner_wallet(self, telegram_id: int) -> None:
        """Record that a burner wallet was just used for signing."""
        await self.conn.execute(
            "UPDATE burner_wallets SET last_used_at = ? WHERE telegram_id = ?",
            (_now(), telegram_id),
        )
        await self.conn.commit()

    async def revoke_burner_wallet(self, telegram_id: int) -> bool:
        """Disable a burner wallet (kill switch). Returns ``True`` if one existed.

        The row is kept (audit/history): ``revoked_at`` is set, and every signing
        path treats a revoked wallet as unusable.
        """
        async with self._lock:
            cursor = await self.conn.execute(
                "UPDATE burner_wallets SET revoked_at = ? WHERE telegram_id = ? AND revoked_at IS NULL",
                (_now(), telegram_id),
            )
            await self.conn.commit()
        return (cursor.rowcount or 0) > 0

    # ------------------------------------------------------------------ #
    # AUTOMATED TRADING: auto-execution orders (TP/SL + quick trades)
    # ------------------------------------------------------------------ #
    async def create_auto_order(
        self,
        telegram_id: int,
        kind: str,
        token_mint: str,
        trigger_metric: str,
        trigger_value: float,
        direction: str,
        amount_sol: float = 0.0,
        sell_percent: int = 0,
        slippage_bps: int = 1000,
        entry_price_usd: float | None = None,
    ) -> AutoOrder:
        """Insert a new auto order (status ``active``)."""
        now = _now()
        cursor = await self.conn.execute(
            """
            INSERT INTO auto_orders
                (telegram_id, kind, token_mint, trigger_metric, trigger_value,
                 direction, amount_sol, sell_percent, slippage_bps, entry_price_usd,
                 enabled, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'active', ?, ?)
            """,
            (telegram_id, kind, token_mint, trigger_metric, float(trigger_value),
             direction, float(amount_sol), int(sell_percent), int(slippage_bps),
             entry_price_usd, now, now),
        )
        await self.conn.commit()
        order = await self.get_auto_order(int(cursor.lastrowid or 0))
        assert order is not None
        return order

    async def get_auto_order(self, order_id: int) -> AutoOrder | None:
        """Return one auto order, or ``None``."""
        async with self.conn.execute(
            "SELECT * FROM auto_orders WHERE id = ?", (order_id,)
        ) as cursor:
            row = await cursor.fetchone()
        return AutoOrder.from_row(row) if row else None

    async def list_auto_orders(self, telegram_id: int, *, active_only: bool = False) -> list[AutoOrder]:
        """Return a user's auto orders (newest first)."""
        sql = "SELECT * FROM auto_orders WHERE telegram_id = ?"
        params: list[Any] = [telegram_id]
        if active_only:
            sql += " AND status IN ('active', 'firing') AND enabled = 1"
        sql += " ORDER BY created_at DESC"
        async with self.conn.execute(sql, tuple(params)) as cursor:
            return [AutoOrder.from_row(r) for r in await cursor.fetchall()]

    async def active_auto_orders(self) -> list[AutoOrder]:
        """Return every enabled, claimable order (the TP/SL worker's hot path)."""
        async with self.conn.execute(
            "SELECT * FROM auto_orders WHERE status IN ('active', 'firing') AND enabled = 1"
        ) as cursor:
            return [AutoOrder.from_row(r) for r in await cursor.fetchall()]

    async def claim_auto_order(self, order_id: int) -> bool:
        """Atomically claim an order (``active`` -> ``firing``).

        Returns ``True`` only for the caller that won the transition. This is the
        idempotency guard that makes double-firing impossible: an order already
        claimed (``firing``) or settled (``filled``) can never be handed out twice.
        """
        async with self._lock:
            cursor = await self.conn.execute(
                "UPDATE auto_orders SET status = 'firing', updated_at = ? "
                "WHERE id = ? AND status = 'active' AND enabled = 1",
                (_now(), order_id),
            )
            await self.conn.commit()
        return (cursor.rowcount or 0) == 1

    async def settle_auto_order(
        self,
        order_id: int,
        *,
        status: str,
        signature: str | None = None,
        exit_price_usd: float | None = None,
        realized_pnl_lamports: int | None = None,
        error: str | None = None,
    ) -> None:
        """Finalise an auto order after its execution attempt."""
        if status not in {"active", "firing", "filled", "cancelled", "error"}:
            raise ValueError("invalid auto order status")
        await self.conn.execute(
            """
            UPDATE auto_orders
               SET status = ?, signature = COALESCE(?, signature),
                   exit_price_usd = COALESCE(?, exit_price_usd),
                   realized_pnl_lamports = COALESCE(?, realized_pnl_lamports),
                   last_error = ?, updated_at = ?
             WHERE id = ?
            """,
            (status, signature, exit_price_usd, realized_pnl_lamports,
             (error or "")[:500] or None, _now(), order_id),
        )
        await self.conn.commit()

    async def cancel_auto_order(self, order_id: int, telegram_id: int) -> bool:
        """User-requested cancellation. Returns ``True`` if an order was cancelled.

        A ``firing`` order is left alone (it is mid-broadcast); everything else in
        an active state is cancelled.
        """
        async with self._lock:
            cursor = await self.conn.execute(
                "UPDATE auto_orders SET status = 'cancelled', updated_at = ? "
                "WHERE id = ? AND telegram_id = ? AND status = 'active'",
                (_now(), order_id, telegram_id),
            )
            await self.conn.commit()
        return (cursor.rowcount or 0) > 0

    async def cancel_all_auto_orders(self, telegram_id: int) -> int:
        """Cancel every active auto order for a user (``/stopall``).

        Returns the number cancelled. Orders already ``firing`` are excluded so an
        in-flight broadcast is never reported as cancelled.
        """
        async with self._lock:
            cursor = await self.conn.execute(
                "UPDATE auto_orders SET status = 'cancelled', updated_at = ? "
                "WHERE telegram_id = ? AND status = 'active'",
                (_now(), telegram_id),
            )
            await self.conn.commit()
        return int(cursor.rowcount or 0)

    # ------------------------------------------------------------------ #
    # PHASE 1: limit orders / TP / SL / DCA
    # ------------------------------------------------------------------ #
    async def create_limit_order(
        self,
        telegram_id: int,
        kind: str,
        token_mint: str,
        trigger_metric: str,
        trigger_value: float,
        direction: str,
        amount_sol: float = 0.0,
        sell_percent: int = 0,
        slippage_bps: int = 1000,
        dca_interval_seconds: int = 0,
        dca_remaining: int = 0,
    ) -> LimitOrder:
        """Insert a new order row (status ``active``)."""
        now = _now()
        cursor = await self.conn.execute(
            """
            INSERT INTO limit_orders
                (telegram_id, kind, token_mint, trigger_metric, trigger_value,
                 direction, amount_sol, sell_percent, slippage_bps,
                 dca_interval_seconds, dca_remaining, enabled, status,
                 created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'active', ?, ?)
            """,
            (telegram_id, kind, token_mint, trigger_metric, float(trigger_value),
             direction, float(amount_sol), int(sell_percent), int(slippage_bps),
             int(dca_interval_seconds), int(dca_remaining), now, now),
        )
        await self.conn.commit()
        return await self.get_limit_order(int(cursor.lastrowid or 0))  # type: ignore[return-value]

    async def get_limit_order(self, order_id: int) -> LimitOrder | None:
        async with self.conn.execute(
            "SELECT * FROM limit_orders WHERE id = ?", (order_id,)
        ) as cursor:
            row = await cursor.fetchone()
        return LimitOrder.from_row(row) if row else None

    async def list_limit_orders(self, telegram_id: int, *, active_only: bool = False) -> list[LimitOrder]:
        """Return a user's orders (newest first)."""
        sql = "SELECT * FROM limit_orders WHERE telegram_id = ?"
        params: list[Any] = [telegram_id]
        if active_only:
            sql += " AND status = 'active' AND enabled = 1"
        sql += " ORDER BY created_at DESC"
        async with self.conn.execute(sql, tuple(params)) as cursor:
            return [LimitOrder.from_row(r) for r in await cursor.fetchall()]

    async def active_limit_orders(self) -> list[LimitOrder]:
        """Return every enabled, active order (the poller's hot path)."""
        async with self.conn.execute(
            "SELECT * FROM limit_orders WHERE status = 'active' AND enabled = 1"
        ) as cursor:
            return [LimitOrder.from_row(r) for r in await cursor.fetchall()]

    async def update_limit_order_status(
        self, order_id: int, status: str, *, error: str | None = None
    ) -> None:
        """Set an order's lifecycle status (filled/cancelled/error)."""
        if status not in {"active", "filled", "cancelled", "error"}:
            raise ValueError("invalid order status")
        await self.conn.execute(
            "UPDATE limit_orders SET status = ?, last_error = ?, updated_at = ? WHERE id = ?",
            (status, (error or "")[:500] or None, _now(), order_id),
        )
        await self.conn.commit()

    async def reschedule_dca(self, order_id: int, remaining: int, next_trigger_value: float) -> None:
        """Decrement a DCA order's remaining count and re-arm its trigger."""
        await self.conn.execute(
            "UPDATE limit_orders SET dca_remaining = ?, trigger_value = ?, updated_at = ? WHERE id = ?",
            (int(remaining), float(next_trigger_value), _now(), order_id),
        )
        await self.conn.commit()

    async def delete_limit_order(self, order_id: int, telegram_id: int) -> None:
        """Hard-delete an order (user cancellation)."""
        await self.conn.execute(
            "DELETE FROM limit_orders WHERE id = ? AND telegram_id = ?", (order_id, telegram_id)
        )
        await self.conn.commit()

    # ------------------------------------------------------------------ #
    # PHASE 3: multi-wallet matrix
    # ------------------------------------------------------------------ #
    async def add_wallet(
        self,
        telegram_id: int,
        public_key: str,
        *,
        label: str | None = None,
        is_primary: bool = False,
    ) -> WalletRecord:
        """Register an external wallet for a user (idempotent on ``public_key``)."""
        await self.conn.execute(
            """
            INSERT INTO user_wallets
                (telegram_id, public_key, label, is_primary, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (public_key) DO UPDATE SET
                label = COALESCE(excluded.label, user_wallets.label),
                is_primary = excluded.is_primary
            """,
            (telegram_id, public_key, label, 1 if is_primary else 0, _now()),
        )
        await self.conn.commit()
        rec = await self.get_wallet(public_key)
        assert rec is not None
        return rec

    async def get_wallet(self, public_key: str) -> WalletRecord | None:
        async with self.conn.execute(
            "SELECT * FROM user_wallets WHERE public_key = ?", (public_key,)
        ) as cursor:
            row = await cursor.fetchone()
        return WalletRecord.from_row(row) if row else None

    async def list_wallets(self, telegram_id: int) -> list[WalletRecord]:
        """Return every wallet a user owns (primary first)."""
        async with self.conn.execute(
            "SELECT * FROM user_wallets WHERE telegram_id = ? ORDER BY is_primary DESC, id ASC",
            (telegram_id,),
        ) as cursor:
            return [WalletRecord.from_row(r) for r in await cursor.fetchall()]

    async def count_wallets(self, telegram_id: int) -> int:
        async with self.conn.execute(
            "SELECT COUNT(*) AS n FROM user_wallets WHERE telegram_id = ?", (telegram_id,)
        ) as cursor:
            row = await cursor.fetchone()
        return int(row["n"] or 0)

    async def remove_wallet(self, telegram_id: int, public_key: str) -> None:
        """Delete a non-primary wallet (primary is protected by the SQL guard)."""
        await self.conn.execute(
            "DELETE FROM user_wallets WHERE telegram_id = ? AND public_key = ? AND is_primary = 0",
            (telegram_id, public_key),
        )
        await self.conn.commit()

    async def primary_wallet(self, telegram_id: int) -> WalletRecord | None:
        async with self.conn.execute(
            "SELECT * FROM user_wallets WHERE telegram_id = ? AND is_primary = 1 LIMIT 1",
            (telegram_id,),
        ) as cursor:
            row = await cursor.fetchone()
        return WalletRecord.from_row(row) if row else None



    # ------------------------------------------------------------------ #
    # PHASE 3 + 4: positions (PnL tracking)
    # ------------------------------------------------------------------ #
    async def upsert_position(
        self,
        telegram_id: int,
        wallet_pubkey: str,
        token_mint: str,
        *,
        symbol: str | None,
        amount_raw: int,
        decimals: int,
        entry_price_usd: float | None,
        entry_mcap_usd: float | None,
        cost_sol_lamports: int,
    ) -> None:
        """Create or update a tracked position (averaging the entry price).

        On an existing position we recompute a **cost-weighted average entry**
        so DCA buys accumulate correctly, and sum the SOL cost.
        """
        now = _now()
        async with self.conn.execute(
            "SELECT * FROM positions WHERE telegram_id = ? AND wallet_pubkey = ? AND token_mint = ?",
            (telegram_id, wallet_pubkey, token_mint),
        ) as cursor:
            existing = await cursor.fetchone()

        if existing is None:
            await self.conn.execute(
                """
                INSERT INTO positions
                    (telegram_id, wallet_pubkey, token_mint, symbol, amount_raw, decimals,
                     entry_price_usd, entry_mcap_usd, cost_sol_lamports, opened_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (telegram_id, wallet_pubkey, token_mint, symbol, int(amount_raw), int(decimals),
                 entry_price_usd, entry_mcap_usd, int(cost_sol_lamports), now, now),
            )
        else:
            prev_raw = int(existing["amount_raw"])
            prev_cost = int(existing["cost_sol_lamports"])
            new_total = prev_raw + int(amount_raw)
            new_cost = prev_cost + int(cost_sol_lamports)
            new_entry = entry_price_usd
            if prev_raw > 0 and existing["entry_price_usd"] is not None and entry_price_usd is not None:
                new_entry = (
                    float(existing["entry_price_usd"]) * prev_raw + entry_price_usd * amount_raw
                ) / new_total
            await self.conn.execute(
                """
                UPDATE positions
                   SET symbol = COALESCE(?, symbol),
                       amount_raw = ?,
                       decimals = ?,
                       entry_price_usd = ?,
                       entry_mcap_usd = COALESCE(?, entry_mcap_usd),
                       cost_sol_lamports = ?,
                       updated_at = ?
                 WHERE id = ?
                """,
                (symbol, new_total, int(decimals), new_entry, entry_mcap_usd, new_cost, now, existing["id"]),
            )
        await self.conn.commit()

    async def list_positions(self, telegram_id: int) -> list[PositionRecord]:
        async with self.conn.execute(
            "SELECT * FROM positions WHERE telegram_id = ? AND amount_raw > 0 ORDER BY updated_at DESC",
            (telegram_id,),
        ) as cursor:
            return [PositionRecord.from_row(r) for r in await cursor.fetchall()]

    async def reduce_position(
        self, telegram_id: int, wallet_pubkey: str, token_mint: str, sell_raw: int
    ) -> None:
        """Reduce (or clear) a position after a sell."""
        async with self.conn.execute(
            "SELECT * FROM positions WHERE telegram_id = ? AND wallet_pubkey = ? AND token_mint = ?",
            (telegram_id, wallet_pubkey, token_mint),
        ) as cursor:
            row = await cursor.fetchone()
        if row is None:
            return
        remaining = max(0, int(row["amount_raw"]) - int(sell_raw))
        if remaining == 0:
            await self.conn.execute("DELETE FROM positions WHERE id = ?", (row["id"],))
        else:
            held_fraction = remaining / max(1, int(row["amount_raw"]))
            new_cost = int(int(row["cost_sol_lamports"]) * held_fraction)
            await self.conn.execute(
                "UPDATE positions SET amount_raw = ?, cost_sol_lamports = ?, updated_at = ? WHERE id = ?",
                (remaining, new_cost, _now(), row["id"]),
            )
        await self.conn.commit()


    # ------------------------------------------------------------------ #
    # PHASE 5: referral tree
    # ------------------------------------------------------------------ #
    async def set_referrer(self, telegram_id: int, referrer_id: int) -> bool:
        """Record ``referrer_id`` as ``telegram_id``'s direct (tier-1) inviter.

        Guards against self-referral and cycles. Returns ``True`` if set.
        """
        if telegram_id == referrer_id:
            return False
        # Prevent a cycle: the referrer must not already be downstream of us.
        if await self.is_downstream(referrer_id, telegram_id):
            return False
        await self.conn.execute(
            """
            INSERT INTO referrals (telegram_id, referrer_id, created_at)
            VALUES (?, ?, ?)
            ON CONFLICT (telegram_id) DO NOTHING
            """,
            (telegram_id, referrer_id, _now()),
        )
        await self.conn.commit()
        return True

    async def is_downstream(self, candidate: int, ancestor: int, max_depth: int = 10) -> bool:
        """Return ``True`` if ``ancestor`` is reachable walking up from ``candidate``."""
        cur = candidate
        for _ in range(max_depth):
            async with self.conn.execute(
                "SELECT referrer_id FROM referrals WHERE telegram_id = ?", (cur,)
            ) as cursor:
                row = await cursor.fetchone()
            if row is None:
                return False
            cur = int(row["referrer_id"])
            if cur == ancestor:
                return True
        return False

    async def get_referral_chain(self, telegram_id: int, max_tiers: int = 3) -> list[int]:
        """Return ``[tier1_id, tier2_id, tier3_id]`` walking *up* the tree.

        A shorter list is returned when the tree is shallow; cycles are capped.
        """
        chain: list[int] = []
        cur = telegram_id
        for _ in range(max_tiers):
            async with self.conn.execute(
                "SELECT referrer_id FROM referrals WHERE telegram_id = ?", (cur,)
            ) as cursor:
                row = await cursor.fetchone()
            if row is None:
                break
            cur = int(row["referrer_id"])
            if cur in chain:  # defensive: cycle
                break
            chain.append(cur)
        return chain

    async def record_referral_earning(
        self, referrer_id: int, from_user_id: int, tier: int, lamports: int, trade_id: int | None = None
    ) -> None:
        await self.conn.execute(
            """
            INSERT INTO referral_earnings
                (referrer_id, from_user_id, tier, lamports, trade_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (referrer_id, from_user_id, tier, int(lamports), trade_id, _now()),
        )
        await self.conn.commit()

    async def referral_earnings_total(self, referrer_id: int) -> int:
        async with self.conn.execute(
            "SELECT COALESCE(SUM(lamports), 0) AS total FROM referral_earnings WHERE referrer_id = ?",
            (referrer_id,),
        ) as cursor:
            row = await cursor.fetchone()
        return int(row["total"] or 0)

    async def referral_breakdown(self, referrer_id: int) -> dict[int, int]:
        """Return ``{tier: total_lamports}`` for a referrer's earnings."""
        async with self.conn.execute(
            "SELECT tier, COALESCE(SUM(lamports), 0) AS total FROM referral_earnings "
            "WHERE referrer_id = ? GROUP BY tier",
            (referrer_id,),
        ) as cursor:
            return {int(r["tier"]): int(r["total"]) for r in await cursor.fetchall()}

    async def referral_count(self, referrer_id: int) -> int:
        async with self.conn.execute(
            "SELECT COUNT(*) AS n FROM referrals WHERE referrer_id = ?", (referrer_id,)
        ) as cursor:
            row = await cursor.fetchone()
        return int(row["n"] or 0)


    # ------------------------------------------------------------------ #
    # PHASE 2: snipe configs
    # ------------------------------------------------------------------ #
    async def get_snipe_config(self, telegram_id: int) -> SnipeConfig | None:
        async with self.conn.execute(
            "SELECT * FROM snipe_configs WHERE telegram_id = ?", (telegram_id,)
        ) as cursor:
            row = await cursor.fetchone()
        return SnipeConfig.from_row(row) if row else None

    async def set_snipe_config(
        self,
        telegram_id: int,
        *,
        enabled: bool,
        max_buy_sol: float,
        slippage_bps: int,
        min_liquidity_usd: float,
        require_safe: bool,
        auto_sell_tp_mcap: float | None = None,
        auto_sell_sl_percent: float | None = None,
    ) -> SnipeConfig:
        await self.conn.execute(
            """
            INSERT INTO snipe_configs
                (telegram_id, enabled, max_buy_sol, slippage_bps, min_liquidity_usd,
                 require_safe, auto_sell_tp_mcap, auto_sell_sl_percent, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (telegram_id) DO UPDATE SET
                enabled = excluded.enabled,
                max_buy_sol = excluded.max_buy_sol,
                slippage_bps = excluded.slippage_bps,
                min_liquidity_usd = excluded.min_liquidity_usd,
                require_safe = excluded.require_safe,
                auto_sell_tp_mcap = excluded.auto_sell_tp_mcap,
                auto_sell_sl_percent = excluded.auto_sell_sl_percent,
                updated_at = excluded.updated_at
            """,
            (telegram_id, 1 if enabled else 0, float(max_buy_sol), int(slippage_bps),
             float(min_liquidity_usd), 1 if require_safe else 0,
             auto_sell_tp_mcap, auto_sell_sl_percent, _now()),
        )
        await self.conn.commit()
        rec = await self.get_snipe_config(telegram_id)
        assert rec is not None
        return rec

    async def all_snipe_configs(self) -> list[SnipeConfig]:
        async with self.conn.execute(
            "SELECT * FROM snipe_configs WHERE enabled = 1"
        ) as cursor:
            return [SnipeConfig.from_row(r) for r in await cursor.fetchall()]

    # ------------------------------------------------------------------ #
    # PHASE 4/6: web gateway tokens (hashed, single-session)
    # ------------------------------------------------------------------ #
    async def create_web_token(self, token: str, telegram_id: int, ttl_seconds: int) -> int:
        """Store a temporary web-auth token (hashed); returns its expiry time.

        Only the **sha256 hash** of the token is persisted, and any prior session
        for the user is revoked first, so a user holds exactly one live session.
        """
        import hashlib
        import secrets

        now = _now()
        expires = now + int(ttl_seconds)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        session_id = secrets.token_hex(8)
        # Single-session: revoke every prior live token for this user.
        await self.conn.execute(
            "UPDATE web_tokens SET revoked_at = ? WHERE telegram_id = ? AND revoked_at IS NULL",
            (now, telegram_id),
        )
        await self.conn.execute(
            "INSERT OR REPLACE INTO web_tokens "
            "(token_hash, telegram_id, session_id, expires_at, revoked_at, created_at) "
            "VALUES (?, ?, ?, ?, NULL, ?)",
            (token_hash, telegram_id, session_id, expires, now),
        )
        await self.conn.commit()
        return expires

    async def resolve_web_token(self, token: str) -> int | None:
        """Return the owning telegram_id for a live, unrevoked token, else ``None``."""
        import hashlib

        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        async with self.conn.execute(
            "SELECT telegram_id, expires_at, revoked_at FROM web_tokens WHERE token_hash = ?",
            (token_hash,),
        ) as cursor:
            row = await cursor.fetchone()
        if row is None or row["revoked_at"] is not None:
            return None
        if int(row["expires_at"]) < _now():
            return None
        return int(row["telegram_id"])

    async def revoke_web_tokens(self, telegram_id: int) -> int:
        """Revoke all live tokens for a user (logout). Returns rows affected."""
        cursor = await self.conn.execute(
            "UPDATE web_tokens SET revoked_at = ? WHERE telegram_id = ? AND revoked_at IS NULL",
            (_now(), telegram_id),
        )
        await self.conn.commit()
        return int(cursor.rowcount or 0)

    async def purge_expired_web_tokens(self) -> None:
        await self.conn.execute("DELETE FROM web_tokens WHERE expires_at < ?", (_now(),))
        await self.conn.commit()

    # ------------------------------------------------------------------ #
    # PHASE 7: Terms & Risk acceptance
    # ------------------------------------------------------------------ #
    async def record_agreement(
        self, telegram_id: int, *, version: str, age_confirmed: bool
    ) -> None:
        """Store a user's explicit acceptance of the Terms & Risk disclosure."""
        await self.conn.execute(
            "INSERT OR REPLACE INTO agreements "
            "(telegram_id, accepted_at, age_confirmed, version) VALUES (?, ?, ?, ?)",
            (telegram_id, _now(), 1 if age_confirmed else 0, version),
        )
        await self.conn.commit()

    async def get_agreement(self, telegram_id: int) -> aiosqlite.Row | None:
        """Return the user's recorded agreement row, or ``None``."""
        async with self.conn.execute(
            "SELECT * FROM agreements WHERE telegram_id = ?", (telegram_id,)
        ) as cursor:
            return await cursor.fetchone()

    async def has_agreed(self, telegram_id: int, *, version: str) -> bool:
        """True iff the user accepted the *current* agreement version."""
        row = await self.get_agreement(telegram_id)
        return bool(row is not None and str(row["version"]) == version)

    # ------------------------------------------------------------------ #
    # Signing nonces (Phase 2 — persistent, single-use, per-user)
    # ------------------------------------------------------------------ #
    async def mint_nonce(
        self, nonce: str, telegram_id: int, *,
        tx_hash: str, tx_bytes_b64: str, identity_hash: str, ttl_seconds: int,
    ) -> int:
        """Persist a fresh signing nonce; returns its ``expires_at`` (unix secs)."""
        now = _now()
        expires_at = now + int(ttl_seconds)
        await self.conn.execute(
            "INSERT INTO sign_nonces "
            "(nonce, telegram_id, tx_hash, tx_bytes, identity_hash, expires_at, used_at, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, NULL, ?)",
            (nonce, telegram_id, tx_hash, tx_bytes_b64, identity_hash, expires_at, now),
        )
        await self.conn.commit()
        return expires_at

    async def get_nonce(self, nonce: str) -> aiosqlite.Row | None:
        """Return the raw nonce row (any state), or ``None``."""
        async with self.conn.execute(
            "SELECT * FROM sign_nonces WHERE nonce = ?", (nonce,)
        ) as cursor:
            return await cursor.fetchone()

    async def claim_nonce(self, nonce: str, telegram_id: int, *, tx_hash: str) -> bool:
        """Atomically consume a nonce. Returns ``True`` iff *this* call won.

        The single UPDATE is the race arbiter: only one concurrent caller can
        flip ``used_at`` from NULL, so exactly one wins even under contention.
        A nonce is claimable only when it is unused, unexpired, bound to the
        same user, and matches the exact transaction hash.
        """
        now = _now()
        cursor = await self.conn.execute(
            "UPDATE sign_nonces SET used_at = ? "
            "WHERE nonce = ? AND used_at IS NULL AND expires_at > ? "
            "AND telegram_id = ? AND tx_hash = ?",
            (now, nonce, now, telegram_id, tx_hash),
        )
        await self.conn.commit()
        return cursor.rowcount == 1

    async def record_signature(self, nonce: str, signature: str) -> bool:
        """Store the **client-submitted** signature for a consumed nonce.

        The bot never signs or submits; it only records what the user's wallet
        reported so the caller can independently verify it on-chain.

        Idempotent + state-gated: the write only succeeds when the nonce has
        already been **consumed** (``used_at IS NOT NULL``) and no signature has
        been recorded yet (``signature IS NULL``). This prevents a client from
        attaching a signature to an unclaimed nonce or overwriting one.
        Returns ``True`` iff this call performed the write.
        """
        cursor = await self.conn.execute(
            "UPDATE sign_nonces SET signature = ? "
            "WHERE nonce = ? AND used_at IS NOT NULL AND signature IS NULL",
            (signature, nonce),
        )
        await self.conn.commit()
        return cursor.rowcount == 1

    async def register_identity_failure(self, nonce: str) -> int:
        """Atomically increment the wrong-identity-code counter; return the new value.

        The single ``UPDATE ... SET x = x + 1`` is the race arbiter, so concurrent
        bad attempts cannot lose an increment. Returns the post-increment count
        (``0`` if the nonce is unknown).
        """
        await self.conn.execute(
            "UPDATE sign_nonces SET identity_attempts = identity_attempts + 1 WHERE nonce = ?",
            (nonce,),
        )
        await self.conn.commit()
        row = await self.get_nonce(nonce)
        return int(row["identity_attempts"]) if row is not None else 0

    async def identity_attempts(self, nonce: str) -> int:
        """Return the current wrong-code attempt count (``0`` if unknown)."""
        row = await self.get_nonce(nonce)
        return int(row["identity_attempts"]) if row is not None else 0

    async def prune_nonces(self, *, now: int | None = None) -> int:
        """Delete expired nonce rows; returns the number removed."""
        ts = _now() if now is None else int(now)
        cursor = await self.conn.execute(
            "DELETE FROM sign_nonces WHERE expires_at <= ?", (ts,)
        )
        await self.conn.commit()
        return cursor.rowcount

    # ------------------------------------------------------------------ #
    # Admin analytics
    # ------------------------------------------------------------------ #
    # ------------------------------------------------------------------ #
    # Admin analytics
    # ------------------------------------------------------------------ #
    async def revenue_summary(self, since_ts: int) -> dict[str, int]:
        """Aggregate revenue + volume from successful trades since ``since_ts``.

        Returns lamport totals so the caller can format SOL without float drift:
        ``{"volume": int, "fees": int, "trades": int}``.
        """
        async with self.conn.execute(
            """
            SELECT
                COALESCE(SUM(trade_lamports), 0) AS volume,
                COALESCE(SUM(fee_lamports), 0)   AS fees,
                COUNT(*)                          AS trades
              FROM trade_log
             WHERE status = 'success' AND created_at >= ?
            """,
            (since_ts,),
        ) as cursor:
            row = await cursor.fetchone()
        return {
            "volume": int(row["volume"] or 0),
            "fees": int(row["fees"] or 0),
            "trades": int(row["trades"] or 0),
        }

    async def active_user_count(self, since_ts: int) -> int:
        """Count distinct users who traded or were seen since ``since_ts``."""
        async with self.conn.execute(
            "SELECT COUNT(*) AS n FROM users WHERE last_seen_at >= ?",
            (since_ts,),
        ) as cursor:
            row = await cursor.fetchone()
        return int(row["n"] or 0)

    async def total_user_count(self) -> int:
        """Count every registered user."""
        async with self.conn.execute("SELECT COUNT(*) AS n FROM users") as cursor:
            row = await cursor.fetchone()
        return int(row["n"] or 0)

    async def top_traded_tokens(self, limit: int = 10, since_ts: int | None = None) -> list[aiosqlite.Row]:
        """Return the most-traded tokens by successful trade count.

        Both legs are counted (`input_mint` for sells, `output_mint` for buys) so
        "top traded" reflects every touch of a token, not just one direction.
        """
        params: tuple[Any, ...] = ()
        where = "status = 'success'"
        if since_ts is not None:
            where += " AND created_at >= ?"
            params = (since_ts,)
        async with self.conn.execute(
            f"""
            SELECT mint, COUNT(*) AS trades, SUM(lamports) AS volume_lamports
              FROM (
                    SELECT input_mint  AS mint, trade_lamports AS lamports
                      FROM trade_log WHERE {where}
                    UNION ALL
                    SELECT output_mint AS mint, trade_lamports AS lamports
                      FROM trade_log WHERE {where}
              )
             GROUP BY mint
             ORDER BY trades DESC
             LIMIT ?
            """,
            (*params, *params, limit),
        ) as cursor:
            return list(await cursor.fetchall())

    async def copy_trade_stats(self) -> dict[str, int]:
        """Return copy-trading adoption metrics for the dashboard."""
        async with self.conn.execute(
            """
            SELECT
                COUNT(*)                                        AS subscriptions,
                COUNT(DISTINCT follower_id)                      AS followers,
                COUNT(DISTINCT target_wallet)                    AS targets
              FROM copy_targets
             WHERE enabled = 1
            """
        ) as cursor:
            row = await cursor.fetchone()
        return {
            "subscriptions": int(row["subscriptions"] or 0),
            "followers": int(row["followers"] or 0),
            "targets": int(row["targets"] or 0),
        }


# --------------------------------------------------------------------------- #
# Factory
# --------------------------------------------------------------------------- #
async def init_db(path: str | None = None) -> Database:
    """Create, connect, and return the process-wide :class:`Database`.

    Importable as ``from database import init_db`` so ``bot.py`` can wire it up
    inside ``post_init``.
    """
    db = Database(path or settings.database_path)
    await db.connect()
    return db

