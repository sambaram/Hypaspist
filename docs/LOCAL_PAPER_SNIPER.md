# Local live-data paper sniper

> **PAPER_ONLY — simulated execution only.** This build **cannot** sign or
> broadcast a transaction. It requests no private key or seed phrase, and it has
> no live mode and no flag that could activate real execution.

## What it is

A local, continuously-running engine that wires together **real** market data
and the **existing** Hypaspist components:

```
RPC discovery (discovery.py)            real new-token/pool candidates
        │
        ▼
MarketSnapshot (market_data.py)         real price/liquidity/volume (read-only)
        │
        ▼
RiskEngine.audit (analytics.py)          existing PASS/BLOCK/UNKNOWN (fail-closed)
        │
        ▼
PaperSniper strategy gates (paper_sniper.py)
        │
        ▼
PaperTradingEngine (paper_trading.py)    existing JSON ledger (fills, PnL, fees)
        │
        ▼
status() / report()                      counts, PnL, fees, drawdown, win rate
```

It performs **no** transaction construction, so no signing/broadcast path is
reachable.

## Exact commands

Run from the repository root.

```powershell
# 1. Install (once)
python -m pip install -r requirements.txt

# 2. One-shot status / report (no discovery loop) — safe smoke test
python -m paper_sniper_cli --mode paper --status

# 3. Continuous run (Ctrl+C to stop); optional auto-stop for a smoke run
python -m paper_sniper_cli --mode paper
python -m paper_sniper_cli --mode paper --duration 60
```

`--mode` accepts **only** `paper`; any other value is rejected. There is no
`live` mode.

## Required vs optional environment variables

* **Required** (existing config): `TELEGRAM_BOT_TOKEN`, `SOLANA_RPC_URL`,
  `SOLANA_WSS_URL`, `OWNER_FEE_WALLET` (validated at import by `config.py`).
  The sniper only *reads* `SOLANA_RPC_URL` (read-only JSON-RPC); it never uses
  the Telegram token.
* **Optional** (Phase 8, all have conservative defaults): every `PAPER_SNIPER_*`
  variable. See `.env.example`. `PAPER_SNIPER_RPC_URL` defaults to
  `SOLANA_RPC_URL` when unset.


## Configuration and default thresholds (and why)

| Setting | Default | Rationale |
|---|---|---|
| `PAPER_SNIPER_STARTING_BALANCE_SOL` | 10 | Virtual only; large enough to observe several entries. |
| `PAPER_SNIPER_POSITION_SOL` | 0.2 | Small per-entry exposure so a bad rule cannot wipe the virtual account. |
| `PAPER_SNIPER_MAX_CONCURRENT` | 3 | Bounds concurrency and memory. |
| `PAPER_SNIPER_MAX_TOTAL_EXPOSURE_SOL` | 2 | Hard cap on aggregate cost basis. |
| `PAPER_SNIPER_MAX_DAILY_LOSS_SOL` | 1 | Brake on new entries after realized daily loss. |
| `PAPER_SNIPER_MAX_TOKEN_AGE_SECONDS` | 900 | "New token" window; older tokens are not snipe targets. |
| `PAPER_SNIPER_MIN_LIQUIDITY_USD` | 5000 | Dust pools are un-exitable (matches the repo's resolve floor). |
| `PAPER_SNIPER_MIN_ACTIVITY_USD` | 2000 | Requires *some* observed trading, not just a quote. |
| `PAPER_SNIPER_MAX_PRICE_IMPACT_PCT` | 10 | Rejects sizes that would move the pool too far. |
| `PAPER_SNIPER_MAX_STALE_SECONDS` | 120 | Never trade a stale observation. |
| `PAPER_SNIPER_MAX_HOLD_SECONDS` | 1800 | Time-based exit. |
| `PAPER_SNIPER_TAKE_PROFIT_PCT` / `PAPER_SNIPER_STOP_LOSS_PCT` | 50 / 30 | Simple, explicit exits. |
| `PAPER_SNIPER_COOLDOWN_SECONDS` | 120 | Avoids hammering the same mint. |
| `PAPER_SNIPER_FEE_BPS` / `PAPER_SNIPER_SLIPPAGE_BPS` | 100 / 200 | Cost model applied **against the taker** per side. |
| `PAPER_SNIPER_LATENCY_MS` | 500 | Models execution delay between signal and fill. |
| `PAPER_SNIPER_REQUIRE_SAFE` | true | Require risk `PASS` before a simulated entry. |

These are **conservative defaults, not proven-profitable parameters.** They exist
to make the engine fail closed, not to manufacture trades.

## Candidate lifecycle

`DISCOVERED → ENRICHED → RISK_CHECKED → ELIGIBLE / REJECTED → PAPER_SIMULATED`

Every rejection is logged with a stable reason code (`NO_USABLE_PRICE`,
`STALE_MARKET_DATA`, `LIQUIDITY_BELOW_MINIMUM`, `ACTIVITY_BELOW_MINIMUM`,
`TOKEN_TOO_OLD`, `CONFLICTING_MARKET_DATA`, `RISK_UNKNOWN`, `RISK_BLOCKED`,
`MAX_CONCURRENT_POSITIONS`, `MAX_TOTAL_EXPOSURE`, `MAX_DAILY_LOSS`, `COOLDOWN`,
`PRICE_IMPACT_TOO_HIGH`, `INSUFFICIENT_PAPER_BALANCE`, `INVALID_CANDIDATE`).

## Execution model (no look-ahead)

* **Entry** — priced from the first *usable* observation at or after
  `signal_time + latency`. Never the pre-signal price, never a future price. If no
  usable quote is available then, the order is recorded `UNFILLED` — never
  fabricated.
* **Exit** — priced from a **later** observation. A missing/stale exit price
  leaves the position **open** and is logged; a position is never assumed
  sellable at a displayed spot price.
* **Sellability is `UNKNOWN`** — a provider quote is not a verified sell test.

## Accounting

* Starting virtual balance: `PAPER_SNIPER_STARTING_BALANCE_SOL`.
* Available balance, open-position cost basis, realized PnL, unrealized PnL,
  estimated fees (`total_fees_sol`), entry/exit slippage, total exposure,
  drawdown (`peak_balance_sol − balance_sol`), win rate, average win/loss, and
  trade count are all reported.
* **PnL formula:** realized PnL is accumulated per exit as
  `net_proceeds − cost_basis_removed`, where
  `net_proceeds = units·exec_price − fee` and `exec_price` is the
  slippage-penalised price. Fees are charged **once per side** inside
  `paper_trading`; the sniper never adds its own fee.
* Invalid values (`NaN`, `±inf`, negative sizes, absurd quantities) are rejected
  by the ledger and never become a fill.

## Storage, backups, corruption recovery

* Ledger: `PAPER_SNIPER_LEDGER_PATH` (default `paper_ledger.json`) — **separate**
  from the real SQLite DB, git-ignored.
* Observation log: `paper_sniper_observations.jsonl`; rejection log:
  `paper_sniper_rejections.jsonl` (append-only, one JSON object per line).
* Writes are atomic (temp file → `fsync` → `os.replace`).
* A corrupt/unreadable ledger is **quarantined** to
  `paper_ledger.json.corrupt-<ts>` and a fresh ledger is started; the recovery
  path is surfaced in `status()["ledger_recovered_from"]` and logged at WARNING.
  Nothing is silently discarded.
* **Safety model:** single-process. One writer owns the ledger and the JSONL
  files; do not run two sniper processes against the same paths. The ledger is
  thread-safe within the process (re-entrancy lock), not multi-process-safe.

## Operator controls

* **Stop** — `Ctrl+C` (graceful: loops cancelled, HTTP sessions closed, ledger
  left intact on disk).
* **Pause / resume** — `PaperSniper.pause()` / `.resume()` pause/resume **new
  entries** without touching existing ledger data.
* **Inspect** — `--status` prints a JSON status + report; recent rejections and
  observations are in the JSONL files.
* **Provider availability** — if RPC or market data is unavailable, the engine
  logs the failure, retries on the next tick with a bounded sleep (never a tight
  loop), and reports `UNKNOWN` data. It never presents stale prices as live.

## Backtesting / evaluation

* No reliable historical provider is wired in this environment, so **no backtest
  is fabricated.** The engine instead appends every observation to
  `paper_sniper_observations.jsonl` for future evaluation.
* Keep categories separate: **synthetic test fixtures** (`test_core.py`) are
  never mixed into a headline performance number; live-data paper results are
  the only real-market-data performance figures.
* Do not claim profitability from a tiny sample. Reports include sample size and
  the data source; treat any figure as indicative only.

## Tests

`python test_core.py` adds `test_market_data_adapter`, `test_token_discovery`,
`test_market_data_snapshot_never_fabricates`, `test_paper_sniper_risk_paths`,
`test_paper_sniper_gates_and_accounting`, and
`test_paper_sniper_idempotent_and_paper_only` (which asserts the PAPER_ONLY
boundary and that no signing/broadcast call site exists).

## RPC discovery health and cluster verification

Discovery only ever issues **read-only** JSON-RPC (`getSignaturesForAddress`,
`getTransaction`, `getGenesisHash`) and validates configuration before use.

### Program-id validation

The Pump.fun and Raydium v4 program ids (`config.PUMP_FUN_PROGRAM`,
`config.RAYDIUM_V4_PROGRAM`) are validated with the project's Solana public-key
parser (`wallet.public_key_from_base58`) at two points:

* at config load (`load_settings`) — an invalid id fails fast with a
  `ConfigError`, and
* at `NewTokenDiscovery` construction — an invalid id raises
  `DiscoveryConfigError`.

A program id that does not decode to exactly 32 bytes is rejected by JSON-RPC
with `-32602 Invalid param: WrongSize`; validating up-front prevents that error
from repeating every poll interval.

| Constant | Authoritative value | Source |
|---|---|---|
| `PUMP_FUN_PROGRAM` | `6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P` | on-chain verified; industry-standard Pump.fun program id |
| `RAYDIUM_V4_PROGRAM` | `675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8` | already present in this repo at `copy_trade.SWAP_PROGRAMS` |

### Request construction

`getSignaturesForAddress` is built by
`NewTokenDiscovery.build_signatures_request()`, which emits a well-formed
JSON-RPC request with the **full** base58 address and positional params
`[<program>, {"limit": N}]`. It refuses (raises) an invalid address rather than
sending it.

### Permanent vs transient failures

* **Permanent** (JSON-RPC `-32600/-32601/-32602`, or HTTP 4xx other than 429):
  not retried. The loop records `permanent_error` and slows to a ≥60 s interval,
  surfacing the configuration fault instead of repeating `WrongSize` every
  interval.
* **Transient** (timeout, transport error, 429, 5xx): retried with bounded
  attempts and exponential backoff + jitter; the poll interval backs off while
  failures accumulate.

### Cluster verification (`getGenesisHash`)

`rpc_health.check_rpc_cluster()` sends a read-only `getGenesisHash` and compares
it against `config.CLUSTER_GENESIS_HASHES[network]`:

| Verdict | Meaning |
|---|---|
| `healthy` | reachable and the genesis hash matches the configured network |
| `misconfigured` | reachable but the **wrong cluster** (e.g. a mainnet endpoint with `NETWORK=devnet`) |
| `unavailable` | no usable response (timeout, HTTP/RPC error, malformed body, unsupported method) |

The RPC URL is reduced to its **host** everywhere it is shown
(`rpc_health.redact_rpc_url`) so no API token leaks. An HTTP 200 is never treated
as proof of the intended cluster. The configured network/endpoint is **reported,
never silently changed**; `status()["provider"]` exposes the verdict plus any
advisory hostname mismatch warning.



## Data network vs execution mode

* `PAPER_SNIPER_EXECUTION_MODE` is **always `paper`** (the only accepted value);
  there is no live mode.
* `PAPER_SNIPER_DATA_NETWORK` (defaults to `NETWORK`) is the cluster the sniper
  **reads** data from. It is verified against the RPC endpoint's `getGenesisHash`
  at startup, and the **observed** cluster is what is reported as
  `status()["data_network"]` — the configured label is never used to relabel
  mainnet data as devnet. `data_network_verified` is `true` only when the observed
  genesis hash equals the expected hash for `PAPER_SNIPER_DATA_NETWORK`.
* A mismatch is reported loudly (banner + `provider.warning`) and never hidden or
  silently changed. Reading mainnet data with simulated execution is allowed, but
  is always labelled as mainnet data.

## Counters (each measures exactly one thing)

Discovery (`discovery.py`):

| Counter | Meaning |
|---|---|
| `signature_polls` | `getSignaturesForAddress` calls attempted |
| `tx_fetched` | `getTransaction` results that were JSON objects (parsed by `_classify`; `tx_onchain_errors` is a subset) |
| `tx_null` | `getTransaction` returned JSON `null` (a normal "not found") — **not** an error |
| `tx_parse_errors` | a non-null, non-object result (genuinely malformed) |
| `tx_onchain_errors` | the chain recorded `meta.err` (expected noise, not a discovery failure) |
| `candidates_found` | classified candidate mints produced |
| `rpc_errors` / `rpc_permanent_errors` / `rpc_error_reasons` | RPC failures by `method:reason` key |

Market data (`market_data.py`): `requests`, `errors`, `timeouts`, `rate_limited`,
`malformed`, `snapshots_ok`, `snapshots_unknown`.

Status aggregates real failures: `stats["provider_errors"] = rpc_errors +
market_data errors/timeouts/rate-limited/malformed`, so status can never report
zero errors after failures occurred. `stats["market_data_errors"]` counts
candidates rejected for missing/stale/unknown price; `stats["risk_errors"]` counts
audits that could not complete.

### `-32015` unsupported transaction version

Newer nodes reject versioned transactions when the request pins
`maxSupportedTransactionVersion` too low, returning JSON-RPC `-32015`
("Transaction version (N) is not supported"). `getTransaction` retries **once**
at version `1` — this is handled internally and is **not** counted as an error.

## Resource lifecycle (aiohttp)

Every HTTP client has one owner and deterministic async cleanup:

* Market-data adapter, discovery loop, risk engine, and the read-only chain
  client each own their own session/pool.
* `PaperSniper._shutdown()` closes **all four** (market, discovery, risk, chain)
  independently, each in a `try/except` so one failure cannot block the others.
* `run()` invokes `_shutdown()` from a `finally` block, so cleanup happens on
  every exit path: normal stop, the `--duration` timer, `Ctrl+C`/CancelledError,
  and unexpected exceptions.
* Regression tests assert closure after **normal** and **exceptional** shutdown
  (`test_discovery_shutdown_closes_sessions`).

No paid credential or subscription is required.
