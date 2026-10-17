# Hypaspist - Solana Memecoin Sniping Telegram Bot (NON-CUSTODIAL)

## Status: experimental / pre-production (NOT production-ready)

Hypaspist is a **non-custodial** Telegram bot. It **does not hold, store, or
sign with private keys**. Users link an *external* wallet (public address only)
and sign every transaction in their own wallet (Phantom/Solflare deep link on
mobile, Solana Wallet Adapter in the browser). It builds **unsigned**
transactions and appends a flat 1% native-SOL fee to the operator wallet inside
the same transaction.

> Hypaspist does not hold or manage your private keys. You retain 100% ownership
> and liability of your assets through your external wallet.

### What is tested (see `python test_core.py`)
- Fee arithmetic, unsigned-transaction construction + base64 round-trip.
- The **pre-signing transaction validator** (program allow-list, fee amount /
  destination, signer lock, simulation gate) - rejects tampered transactions.
- Database round-trips, schema migrations, hashed single-session web tokens,
  the Terms/agreement gate.
- Encrypted **backup + restore** round-trip (wrong-key guard, retention).
- Per-user rate limiting and supervised-task restart/backoff.
- Logging redaction (tokens / bearer / fernet / base58).

### What is NOT tested / NOT guaranteed
- No third-party security audit, no financial review, no legal review.
- No real mainnet soak test (devnet-first; see `docs/GO_LIVE_CHECKLIST.md`).
- The tx validator checks **structure and destinations**, not whether a token
  is economically safe - that remains the user's judgement.
- The rate limiter is in-memory/per-process.
- There is **no** Rust/TPU-direct ultra-sniper path in this repository; the bot
  never signs or broadcasts, so no such path can exist.

### Required before any real use
1. Full legal review (Terms in `terms.py`, jurisdictions you serve).
2. Operate on **devnet** for a **7-day soak** (see `docs/GO_LIVE_CHECKLIST.md`).
3. Mainnet dry run with **<= 0.05 SOL**.
4. Secrets rotated; `BACKUP_KEY` set; backup **restore drill** completed.

Commit the release only when `python test_core.py` and `python check_repo.py`
both pass.

### Local checks & tooling

```powershell
python test_core.py                 # offline unit + regression tests (no keys/RPC)
python check_repo.py                # repo hygiene (placeholders, secret patterns, artifacts)
python -m compileall . -x '\.venv'  # byte-compile every module
python -m pip install -r requirements-dev.txt   # dev tooling (Ruff, mypy)
python -m ruff check .              # lint (F + E9), config in pyproject.toml
python scripts/devnet_e2e.py --mode synthetic --pubkey <DEVNET_PUBKEY> --sol 0.001
python -m paper_sniper_cli --mode paper --status   # local PAPER_ONLY sniper status
```

> `check_repo.py` is a hygiene gate, **not** a security audit. See
> `docs/ENGINEERING_STATUS.md` for the exact checks and tool status.

### Local live-data paper sniper (PAPER ONLY)

A local engine that fetches **real** Solana market data (read-only Jupiter v2 +
DexScreener), discovers new tokens over read-only RPC, runs the existing risk
engine, and simulates buys/sells in the existing paper ledger. It **never** signs
or broadcasts, holds no keys, and has no live mode.

```powershell
python -m paper_sniper_cli --mode paper          # run continuously (Ctrl+C to stop)
python -m paper_sniper_cli --mode paper --status # one-shot status/report
```

See `docs/LOCAL_PAPER_SNIPER.md` and `docs/MARKET_DATA.md`.

### Documentation

* `docs/RISK_MODEL.md` — risk decision model, conflict detection, thresholds.
* `docs/PAPER_TRADING.md` — paper ledger, persistent idempotency, migration.
* `docs/LOCAL_PAPER_SNIPER.md` — run/operate the local live-data PAPER_ONLY sniper.
* `docs/MARKET_DATA.md` — read-only market-data adapter, quality model, limits.
* `docs/NON_CUSTODIAL.md` — the verified non-custodial capability boundary.
* `docs/TRANSACTION_SECURITY.md` — the mandatory gate + transaction-path inventory.
* `docs/DEVNET_TEST.md` — synthetic vs mocked vs live Devnet testing.
* `docs/ENGINEERING_STATUS.md` — feature status, tooling, known issues, release decision.
* `docs/GO_LIVE_CHECKLIST.md` — what a real deployment must satisfy.

---


An **experimental, non-custodial** asynchronous Telegram trading bot for Solana
token monitoring and **unsigned** Jupiter swap construction. It is
**non-custodial**: it holds no
private keys, links a user's own external wallet by its **public** address,
builds **unsigned** transactions for buys/sells through **Jupiter**, and routes
a **flat 1% fee in native SOL to your admin wallet inside the same atomic
transaction as every swap**.

> **Status: NOT production-ready and NOT autonomous.** The bot **never signs
> and never broadcasts**: it only builds unsigned transactions that the user
> signs in their own wallet. Earlier revisions of this README described a
> "production-ready, fully autonomous" bot and a Jito/Rust acceleration
> subsystem; **those do not exist in this codebase** (there is no
> `jito_engine.py` and no `hypaspist-quic-core/`). See
> `docs/GO_LIVE_CHECKLIST.md` for what is actually required before real use.

> Honest capability note: token detection (sniper) and copy-trading are
> **notify-only** — they build an unsigned transaction, run the mandatory
> pre-signing gate, and ask the user to sign. They never trade on their own.

```
User ──/start──▶ Link external wallet (public address) ──▶ User funds own wallet
                                         │
                ┌────────────────────────┼─────────────────────────┐
                ▼                        ▼                         ▼
          Buy Token CA             Sell Token                Slippage
                │                        │                         │
                └────────► SwapEngine (Jupiter quote + swap) ◄─────┘
                                         │
                 ┌───────────────────────┼────────────────────────┐
                 ▼                       ▼                        ▼
       build UNSIGNED tx        append 1% SOL fee          user signs in their
       (returned as Base64)     system_program.transfer    OWN wallet, then the
                                         │                  WALLET broadcasts
                                         ▼                  (the bot never does)
                              OWNER_FEE_WALLET  ✔ paid atomically
```

---

## 1. Architecture

| File | Responsibility |
|------|----------------|
| `config.py` | Fail-fast, fully validated config singleton (`settings`) + mutable `runtime` state (live fee / pause). Redacts all secrets from logs/repr. |
| `database.py` | Async SQLite (WAL) layer via `aiosqlite`. `users`, `trade_log`, `copy_targets`, `limit_orders`, `user_wallets`, `positions`, `referrals`, `referral_earnings`, `snipe_configs`, `web_tokens` + analytics queries. **Never sees a plaintext key.** |
| `wallet.py` | **Public-address** parsing/validation, RPC balance/SPL-token queries, an HTTP/2 RPC client. Holds **no** keys and performs **no** encryption. |
| `trading.py` | Jupiter quote/swap client, the **fee-append engine** (v0 message surgery, ALT-preserving), **multi-recipient fee splitting** (Phase 5). **Unsigned-only: no broadcast, no Jito.** |
| `tx_validator.py` | **Pre-signing safety validator**: program/instruction allow-lists, fee destination+amount, signer lock, no unexpected SOL outflow, ALT resolution, fail-closed simulation gate. |
| `tx_gate.py` | **The one mandatory pre-signing gate** every presentation path calls: decode → resolve ALTs → validate → blockhash freshness → fail-closed simulation. |
| `paper_trading.py` | **Deterministic paper trading**: separate JSON ledger, fees+slippage modelling, explicit missing-price/failed-exit handling, no signing/broadcast. |
| `market_data.py` | **Phase 8.** Read-only Jupiter v2 + DexScreener adapter (`OK`/`DEGRADED`/`UNKNOWN`, conflicts, retry+jitter). No transaction construction. |
| `discovery.py` | **Phase 8.** Read-only RPC new-token/pool discovery (`getSignaturesForAddress` + `getTransaction`), dedupe, per-candidate isolation. |
| `paper_sniper.py` | **Phase 8.** **PAPER_ONLY** orchestrator: market data → risk → paper ledger, strategy gates, latency-aware entry/exit, status/report, `assert_paper_only()`. |
| `paper_sniper_cli.py` | **Phase 8.** Local operator entry point: `python -m paper_sniper_cli --mode paper`. |
| `worker.py` | Bounded async **priority queue** (HIGH/MEDIUM/LOW) drained by a concurrent worker pool. |
| `copy_trade.py` | WebSocket `logsSubscribe` monitor + polling watchdog, on-chain swap parser, follower replication. |
| `admin.py` | Hard-gated admin dashboard: revenue analytics, emergency pause, live fee control, encrypted DB export. |
| `advanced_trading.py` | **Phase 1.** Limit / TP / SL / DCA poller; dispatches triggers to the worker pool. |
| `sniper.py` | **Phase 2.** Pump.fun + Raydium v4 log listener; new-token / liquidity / migration detection; auto-snipe. |
| `multi_wallet.py` | **Phase 3.** Multi-wallet matrix, distribution/sweep, identical-order bundling. |
| `analytics.py` | **Phase 4.** RugCheck + on-chain risk engine; PnL tracker + performance card. |
| `referral.py` | **Phase 5.** 3-tier referral tree resolution + earnings recording. |
| `web_sync.py` | **Phase 4.** Token-gated REST/JSON gateway (`aiohttp.web`) for an external dashboard. |
| `bot.py` | Telegram UI: inline menus, conversation state machines, worker-pool-backed execution, `post_init` wiring of every subsystem. |
| `test_core.py` | Offline integration tests for all fourteen subsystems. |

### The revenue-routing design (important)

Jupiter's native `platformFeeBps`/`feeAccount` takes the fee **in the swapped
mint** (i.e. the memecoin on a buy) — not the flat 1% native-SOL-to-owner
behaviour this bot requires. So Hypaspist does the deterministic thing instead:

1. `fee, trade = settings.apply_fee(gross)` — 1% fee, exact lamport arithmetic
   (`fee + trade == gross`, verified in tests).
2. Quote & build the swap for `trade` only.
3. **Append** a `system_program.transfer(fee)` from the user to
   `OWNER_FEE_WALLET` into the *same* `VersionedTransaction`, then sign once.

Because it is one transaction, the fee is **atomic**: if the swap reverts, the
fee reverts; if the swap lands, you are paid in the same slot. The append uses
**in-place v0 message surgery** that *preserves Jupiter's Address Lookup Tables*
(keeping the packet under Solana's 1232-byte limit), with a decompile +
`try_compile` fallback.

---

## 2. Security model

* **Non-custodial by construction** — the bot **never** generates, receives,
  stores, decrypts, or transmits a private key or seed phrase. There is no
  encryption-at-rest of wallet material because there is no wallet material to
  encrypt. `wallet.py` deals only in **public** Solana addresses and read-only
  RPC queries.
* **Unsigned transactions only** — every buy/sell/snipe/copy-trade builds an
  **unsigned** `VersionedTransaction` and hands the Base64 payload back to the
  user, who signs it in their own wallet (Phantom/Solflare deep link on mobile,
  Solana Wallet Adapter in the browser). **The bot never signs and never
  broadcasts** — the user's own wallet signs and submits. See
  `docs/NON_CUSTODIAL.md` for the verified boundary.
* **No key leakage** — the bot never displays or logs a private key; users fund
  via their public address. `Settings.__repr__` and `safe_summary()` are redacted.
* **Parameterised SQL only** — no string interpolation anywhere.
* **Server-side guards** — balance is re-checked before building a transaction; a
  `MIN_SOL_RESERVE` (default `0.005 SOL`) is always left so a wallet is never
  drained to zero and stranded; a `MAX_SINGLE_BUY_SOL` cap limits fat-fingers.

> ✅ **Custodial reality:** you hold **nothing**. Users keep their keys in their
> own wallets; a database leak exposes only public addresses, Telegram ids, and
> trade logs — never a key. The only symmetric key the bot uses is `BACKUP_KEY`,
> and it protects **encrypted database backups** alone (see §2b / §3.3). The bot
> never needs (and must never receive) your own admin wallet's private key.

---

## 2b. Subsystems

> The heading below previously read "Enterprise subsystems" and listed a Jito
> Block-Engine. **There is no Jito subsystem and no `jito_engine.py` in this
> codebase.** The bot is unsigned-only and never broadcasts. The real
> subsystems are described below.

### Subsystem 1 — Mandatory pre-signing gate (`tx_gate.py`)
**Every** path that can hand a user an unsigned transaction (manual buy/sell,
sniper, copy-trade, limit/TP-SL/DCA, multi-wallet bundle, web gateway) calls
`SwapEngine.gate()`, which decodes the exact payload, resolves any
address-lookup-tables, runs `tx_validator.validate_unsigned_tx`, checks
blockhash freshness, and runs the **fail-closed** simulation gate. A failure is
a hard stop — no signing link is issued.

### Subsystem 2 — Async Worker Pool (`worker.py`)
Buys/sells run as `HIGH`-priority jobs on a bounded `asyncio.PriorityQueue`
drained by a configurable pool of worker coroutines (`WORKER_POOL_SIZE`, default
20). Scans are `MEDIUM`, logging/metrics are `LOW`. The Telegram callback returns
immediately after enqueuing, so 500 simultaneous taps don't starve the UI loop.
Overflow is handled with back-pressure: `HIGH` jobs raise so the user is told to
retry; `MEDIUM`/`LOW` jobs are dropped (safe to lose).

### Subsystem 3 — Copy-Trading (`copy_trade.py`)
Users paste a smart-money wallet to mirror. The monitor subscribes via
`logsSubscribe` (mentions filter), fetches each transaction with
`getTransaction(jsonParsed)`, and classifies buy/sell from **token-balance
deltas** (with a swap-program allow-list fallback). Classification is
deliberately conservative — anything ambiguous is ignored. Replication reuses the
exact `SwapEngine` path **and the mandatory pre-signing gate**, so mirrored
trades route the 1% fee and pass the same safety checks. A polling
watchdog (`getSignaturesForAddress`) backstops WebSocket drops, a de-dup set
prevents double execution, and a self-signature set prevents reacting to our own
trades (no infinite loops).

### Subsystem 4 — Admin Suite (`admin.py`)
Gated strictly on `ADMIN_TELEGRAM_ID` (fail-closed if unset). `/admin` shows
volume, fees collected, active/registered users, top-10 traded tokens, copy-trade
adoption, and live pool health. Inline controls: **emergency pause/resume**
(instant, observed by all workers via the shared `runtime` state), **live fee
adjustment**, and an **encrypted DB export** (Fernet-encrypted with the dedicated
`BACKUP_KEY` **only**, pushed straight to the admin chat). If `BACKUP_KEY` is
unset the export **refuses** rather than emitting a plaintext database.

---

## 3. Setup

### 3.1 Prerequisites
* Python **3.11+**
* A Telegram bot token from [@BotFather](https://t.me/BotFather)
* A dedicated fast RPC/WS endpoint (Helius / QuickNode / Triton). **Do not** use
  the public `api.mainnet-beta.solana.com` — it is rate-limited and unusable for
  sniping.

### 3.2 Install

```powershell
# Windows PowerShell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

```bash
# macOS / Linux
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3.3 Configure

```powershell
copy .env.example .env      # Windows
# cp .env.example .env      # macOS/Linux
```

To enable **encrypted database backups** (optional, but required for the admin
DB export), generate a Fernet key and paste it into `.env` as `BACKUP_KEY`:

```powershell
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

`BACKUP_KEY` is the **only** symmetric key the bot uses; it protects backup
files and admin exports only. The bot itself holds no wallet keys, so no other
encryption key is needed.

Fill in `.env`:

| Variable | Meaning |
|----------|---------|
| `TELEGRAM_BOT_TOKEN` | BotFather token. |
| `SOLANA_RPC_URL` | Fast HTTP RPC. |
| `SOLANA_WSS_URL` | Matching WebSocket URL. |
| `OWNER_FEE_WALLET` | **Public** address that receives the 1% fee. |
| `FEE_PERCENTAGE` | `0.01` = 1%. |
| `BACKUP_KEY` | Optional 44-char Fernet key; **required only** for encrypted DB backups / admin export. |
| `JUPITER_API_BASE` | `https://lite-api.jup.ag/swap/v1` (free) or `https://api.jup.ag/swap/v1` (+ key). |
| `JUPITER_API_KEY` | Only for `api.jup.ag`. |
| `DEFAULT_SLIPPAGE_BPS` | `1000` = 10%. |
| `PRIORITY_FEE_MICRO_LAMPORTS` | Sniping tip; raise under congestion. |
| `MIN_SOL_RESERVE` | Safety floor kept in each wallet. |
| `MAX_SINGLE_BUY_SOL` | Per-trade cap. |

Validate your config (prints a redacted summary or a clear error):

```powershell
python config.py
```

### 3.4 Initialise the database

No separate migration step is needed — the schema (`users`, `trade_log`, WAL
mode) is created idempotently on first boot. To pre-create/verify it explicitly:

```powershell
python -c "import asyncio; from database import init_db; db=asyncio.run(init_db()); print('DB ready'); asyncio.run(db.close())"
```

### 3.5 Run the tests (offline, no keys needed)

```powershell
python test_core.py
```

Expected:

```
  [OK] fee split: 1 SOL -> 0.01 SOL fee + 0.99 SOL trade
  [OK] config: boots with legacy encryption key absent (BACKUP_KEY optional)
  [OK] admin export: refuses with no BACKUP_KEY (never emits plaintext)
  [OK] wallet non-custodial: no key APIs, address parse, unsigned b64 round-trip
  [OK] database: user/wallet/trade round-trip + persistence
  [OK] fee append: owner wallet writable + 1% transfer in same tx
ALL CORE TESTS PASSED
```

### 3.6 Boot the bot

```powershell
python bot.py
```

Then open Telegram, message your bot, and press **/start**.

---

## 4. User flows

### Slash commands

Only **7 hub commands** are advertised in Telegram's `/` popup
(`set_my_commands`), so the suggestion list stays legible:

| Command | Purpose |
|---------|---------|
| `/start` | Main dashboard / hub |
| `/trade` | Trading hub: buy, sell, positions, orders |
| `/wallet` | Wallet hub: balance, multi-wallet, withdraw, export |
| `/sniper` | Sniper configuration & token scanner |
| `/copytrade` | Copy trading hub & watchlist |
| `/settings` | Preferences: slippage, priority fee, referral |
| `/help` | User manual & quick support |

`/admin` remains fully functional (strict `ADMIN_TELEGRAM_ID` gate) but is
**never advertised** in the public list (privileged surface). Legacy commands
(`/balance`, `/withdraw`, `/positions`, `/orders`, `/portfolio`, `/wallets`,
`/trades`, `/stopall`, `/exportkey`, `/scan`, `/watchlist`, `/refer`, `/web`,
`/menu`, `/health`) stay registered as **silent aliases**, so existing habits
and automated scripts keep working.

### Main menu

The main menu is intentionally compact (one row per logical group) so the
terminal never becomes a wall of buttons:

```
[Tap to copy]
[Buy] [Sell]
[Positions] [Active Trades]
[Orders]  [Copy Trade]
[Scanner] [Sniper]
[Wallet]  [Settings]
[Help]    [Refresh]
```

* **/start** → shows the main menu; a dedicated burner wallet is provisioned
  (auto mode) or you link your external wallet's **public address** once (no key
  is ever sent).
* **Wallet** → the deposit card (address + reserve reminder). In auto mode it
  also carries **Withdraw All** / **Export Key** (kept off the home menu so a
  destructive action is never one stray tap away).
* **Buy** → paste a token CA → metadata + quick-buy buttons
  `[0.1 SOL] [0.5 SOL] [1.0 SOL] [Custom]`.
* **Sell** → scans SPL holdings → pick a token → `[25%] [50%] [100%]`.
* **Positions / Active Trades** → holdings with live PnL plus per-token
  `[Sell 50%] [Sell 100%] [TP/SL]`; **Orders** shows every automatic order
  (limit / TP / SL / DCA) in one screen.
* **Settings** → slippage (`1/5/10/20/50%` or a custom percentage, converted to
  basis points internally and clamped to 0.1%–50%), priority fee, and the
  referral link.
* **Refresh** → re-fetch the live balance in one tap.

### Zero-lag UX & RPC safety

* Buttons always **edit the current message in place** (never stack a duplicate)
  and acknowledge the tap immediately, so the loading spinner clears before any
  slow work runs (`_edit_card`).
* Commands that touch heavy DB / Solana RPC show an inline
  **`⏳ Loading data…`** state first (`_loading_card`), so the bot never freezes
  without feedback.
* Interactive RPC calls are bounded by a hard **4-second** ceiling
  (`RPC_UI_TIMEOUT_SECONDS`, kept inside the 3–4s band); a slow or throttled
  endpoint degrades to cached DB state, annotated with the single shared
  `⚠️ Freshness warning — cached data` footnote (`FRESHNESS_WARNING_PREFIX` /
  `_freshness_warning()`) rather than hanging the command task or freezing the
  callback query (`_rpc_guard`). Balances/holdings are never fabricated.

Every executed swap reports the fee taken and links the signature on Solscan.

See **`ERRORS.md`** for the triage log of every production-shaped failure this
bot has hit (fee-destination writability `rc=4`, RPC degradation, duplicate-tap
spam) with its root cause and the regression test that now locks it in.

---

## 5. Error handling

| Condition | Behaviour |
|-----------|-----------|
| RPC dropout | One automatic retry with backoff; friendly error otherwise. |
| Insufficient SOL | Rejected before signing, explaining the reserve requirement. |
| Invalid CA | Rejected with a clear message before any API call. |
| No route / illiquid | Jupiter's error surfaced verbatim. |
| Slippage failure | Broadcast retried; user retry re-quotes (fresh blockhash). |
| Unknown token | Warning shown; buy still permitted. |
| Any unhandled error | Global handler logs it and replies rather than crashing the poller. |

---

## 6. Notes & limits

* **Non-custodial by design** — the bot never holds user keys; it builds
  unsigned transactions that users sign in their own wallet.
* Jupiter endpoints evolve; the client targets the current
  `…/swap/v1/quote` + `…/swap` scheme and reads the base URL from config, so
  switching tiers is a one-line `.env` change.
* This tool is provided for **your own** deployment. You are responsible for
  compliance with the laws and platform rules that apply to your users and
  jurisdiction.

