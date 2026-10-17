# Engineering status

> Last updated for the persistent-idempotency / conflict-detection / tooling
> revision. This document describes the **actual** code, not intent.

## Feature status

| Feature | Status |
|---|---|
| `tx_validator.py` / `tx_gate.py` (validation, ALT, blockhash, simulation) | **Verified** (offline, mocked) |
| Risk engine `PASS`/`BLOCK`/`UNKNOWN` (fail-closed) | **Verified** (offline) |
| Cross-provider conflict detection (RugCheck vs on-chain) | **Verified** (offline); a third independent provider is **not** implemented |
| Persistent paper-trade idempotency | **Verified** (offline, incl. restart + concurrency) |
| Manual Telegram buy/sell (gate mandatory) | **Verified** (offline); live flow unverified |
| Sniper / copy-trade / limit-DCA / multi-wallet / web | **Notify-only**, gate-mandatory (verified offline; live unverified) |
| Web numeric-input validation (NaN/inf reject, slippage clamp) | **Verified** (offline; `test_web_numeric_input_validation`) |
| Copy-trade aggregate exposure cap | **Verified** (offline); **advisory** only (user signs externally) |
| Admin dashboard / export | **Partially verified** (authorization + refuse-without-key tested) |
| Local live-data **paper sniper** (market data → discovery → risk → paper) | **Verified** (offline, mocked providers); live-data run unverified in this environment |
| Read-only market-data adapter (`market_data.py`) | **Verified** (offline: parse, conflicts, NaN/inf, retries, staleness) |
| New-token discovery (`discovery.py`) | **Verified** (offline: classify, dedupe, malformed isolation); RPC coverage unverified live |
| Jito / Rust / autonomous execution | **Does not exist** (removed from docs) |
| Live Devnet end-to-end | **NOT RUN** (no funded devnet wallet / no Jupiter devnet route) |
| Third-party security audit | **NOT PERFORMED** |

## Tooling

| Tool | Command | Status |
|---|---|---|
| Lint (Ruff, `F`+`E9`) | `python -m ruff check .` | **Configured** (`pyproject.toml`) and **passing** (exit 0) |
| Formatter (Ruff) | `python -m ruff format --check .` | **Configured but NOT enforced** — 27 files would reformat; running it would be repo-wide churn, so it is intentionally left as an advisory check |
| Type check (mypy) | `python -m mypy paper_trading.py tx_gate.py analytics.py` | **Configured** (`pyproject.toml`); **passes** for the authored paper-trading module. Two pre-existing findings remain in `trading.py`/`tx_validator.py` (third-party-stub / `Json`-union false positives) — documented, not silenced. Phase-8 modules (`market_data.py`, `discovery.py`, `paper_sniper.py`, `paper_sniper_cli.py`) also check clean |
| Byte-compile | `python -m compileall . -x '\.venv'` | **passing** (exit 0) |
| Core tests | `python test_core.py` | **passing** (exit 0; +6 Phase-8 checks: market data, discovery, paper sniper, PAPER_ONLY) |
| Repo hygiene | `python check_repo.py` | **passing** (`CLEAN`) |
| Devnet synthetic harness | `python scripts/devnet_e2e.py --mode synthetic …` | **passing** (exit 0) |

Install dev tooling with `python -m pip install -r requirements-dev.txt`.

`check_repo.py` is **not** a full security audit. It checks exactly: (1) every
secret-bearing key in `.env.example` is a placeholder, (2) no Telegram-token /
Fernet / base58-private-key / Bearer patterns appear in tracked sources or local
`*.db`, and (3) no `.env`, `*.db`, or `paper_ledger*.json` artifact is tracked by
git.

## Known unresolved issues / limitations

1. **Live Devnet E2E — NOT RUN.** Blocker: no funded disposable devnet wallet and
   no Jupiter devnet route in this environment. See `docs/DEVNET_TEST.md`.
2. **No third-party audit.** Structural/destination checks only; token economic
   safety is the user's judgement.
3. **Risk data is provider/RPC-trusted.** LP lock/burn is not verified and is not
   claimed. Only RugCheck + on-chain authority are compared for conflicts; a
   third provider is not implemented.
4. **Copy-trade cap is advisory** — the follower signs externally.
5. **Paper-trade dedupe keys are caller-namespaced**; the engine does not enforce
   a naming scheme (it only bounds/validates the key).
6. **mypy** reports two pre-existing false positives (see Tooling).
7. **Ruff format** is not enforced (would be repo-wide churn).
8. **Paper sniper line is offline-verified, not live-verified.** The market-data
   and discovery providers require live network access; in this environment the
   pipeline is proven with deterministic mocks, so real end-to-end coverage and
   the provider's actual new-token coverage are **unverified**.
9. **Paper-sniper sellability is `UNKNOWN`.** A provider quote is not a verified
   sell test; a position can be left open when no usable exit price exists.
10. **Paper sniper is single-process.** One writer owns the ledger and JSONL
    logs; multi-process safety is not provided.

## Changes in the non-custodial review revision

* **`web_sync.py`** — the `/api/buy` and `/api/sell` endpoints now reject a
  non-finite (`NaN`/`inf`) or non-positive `sol` amount (previously `NaN`/`inf`
  slipped past `sol <= 0`) and clamp `slippage_bps` to the protocol-safe
  10–5000 bps range used by the Telegram flow (previously unbounded).
  Regression: `test_web_numeric_input_validation`.
* **`database.py`** — corrected a stale docstring that described a
  "Fernet-encrypted private key" column that does not exist (the schema is
  non-custodial).
* **`README.md`** — corrected "the bot broadcasts only what the user signed" to
  state the bot **never signs or broadcasts**; the user's wallet does.
* **`docs/NON_CUSTODIAL.md`** *(new)* — the verified capability boundary.

## Changes in the Phase-8 (local live-data paper sniper) revision

* **`market_data.py`** *(new)* — read-only Jupiter v2 + DexScreener adapter with
  `OK`/`DEGRADED`/`UNKNOWN` quality, conflict recording, bounded retries +
  jitter, and NaN/inf rejection. Never raises into the pricing path.
* **`discovery.py`** *(new)* — read-only RPC polling discovery loop
  (`getSignaturesForAddress` + `getTransaction`), seen-set dedupe, per-candidate
  error isolation, bounded queues.
* **`paper_sniper.py`** *(new)* — the PAPER_ONLY orchestrator: candidate
  lifecycle, strategy gates, latency-aware entry/exit, pause/resume, status and
  report, structured JSONL logs, and `assert_paper_only()` (runtime + source
  check).
* **`paper_sniper_cli.py`** *(new)* — the operator entry point
  (`python -m paper_sniper_cli --mode paper`).
* **`config.py` / `.env.example`** — optional `PAPER_SNIPER_*` settings with
  conservative defaults (Settings ↔ `.env.example` kept in exact sync).
* **`paper_trading.py`** — read-only accessors + backward-compatible `closed_trades`
  / `total_fees_sol` / `peak_balance_sol` accounting and an enriched `report()`.
* **`test_core.py`** — 6 new checks (market data, discovery, two paper-sniper
  suites, no-fabrication, PAPER_ONLY boundary).

Nothing in this revision adds a signing or broadcast call site.

## Changes in the RPC discovery WrongSize fix

* **`config.py`** — the two Solana program ids were replaced with authoritative
  values (Pump.fun `6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P`; Raydium v4
  `675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8`, matching
  `copy_trade.SWAP_PROGRAMS`). The previous values did not decode to 32 bytes, so
  every JSON-RPC call failed with `-32602 Invalid param: WrongSize`. Added
  `validate_solana_pubkey()`, `CLUSTER_GENESIS_HASHES`, `expected_genesis_for()`,
  and a fail-fast program-id check in `load_settings`.
* **`discovery.py`** — validates program ids at construction
  (`DiscoveryConfigError`); builds `getSignaturesForAddress` via
  `build_signatures_request()` (full base58 address, positional params); classifies
  RPC errors as **permanent** (`-32600/-32601/-32602`, 4xx) or **transient**
  (timeout/429/5xx) with bounded backoff + jitter; a permanent error sets
  `permanent_error` and slows the loop to ≥60 s instead of retrying forever;
  RPC host is redacted in logs (`health()`).
* **`rpc_health.py`** *(new)* — read-only `getGenesisHash` cluster check returning
  `healthy`/`misconfigured`/`unavailable` against `CLUSTER_GENESIS_HASHES`, plus
  `redact_rpc_url()` and a hostname mismatch heuristic. HTTP 200 is never treated
  as proof of the intended cluster.
* **`paper_sniper.py` / `paper_sniper_cli.py`** — startup config check reports a
  mainnet-RPC/devnet-network mismatch (without printing tokens) and never changes
  the user's endpoint; `status()["provider"]` now shows the real cluster-health
  verdict and discovery health.
* **`test_core.py`** — 4 new checks: program-id validation + request
  construction, config-id rejection, permanent-vs-transient error handling, and
  cluster-health/mismatch classification (with redaction).
* **`.env.example`** — documents the cluster-verification requirement.

Regression evidence (read-only, host redacted): with the fix, both
`getSignaturesForAddress` calls return signatures and `permanent_error` is `None`,
whereas the old ids produced `WrongSize` on every poll.

## Changes in the smoke-test-failure fix (network labelling, counters, aiohttp)

* **aiohttp lifecycle** — `PaperSniper._shutdown()` now closes the market-data
  adapter, discovery loop, **risk engine**, and **read-only chain client**
  (previously the last two leaked → `Unclosed client session` /
  `Unclosed connector`), each in its own `try/except`; `run()` calls it from a
  `finally` so it runs on stop, timeout, Ctrl+C, and exception.
* **Transaction-error diagnosis** — split the conflated `tx_errors` into distinct
  counters: `tx_fetched`, `tx_null` (normal "not found", **not** an error),
  `tx_parse_errors`, `tx_onchain_errors` (`meta.err`), plus categorized
  `rpc_errors`/`rpc_permanent_errors`/`rpc_error_reasons` keyed by `method:reason`.
  Fixed a double-count where an on-chain failure and an inspect failure could both
  increment the same counter.
* **`-32015` unsupported transaction version** — `getTransaction` now retries once
  with `maxSupportedTransactionVersion: 1`, so versioned transactions no longer
  produce a stream of errors.
* **Accurate status metrics** — `stats["provider_errors"]` is computed from the
  real RPC + market-data counters (was hard-coded `0`); added
  `stats["market_data_errors"]` and `stats["risk_errors"]`; market-data adapter
  exposes categorized `health()`.
* **Data network vs execution mode** — added `PAPER_SNIPER_DATA_NETWORK` and
  `PAPER_SNIPER_EXECUTION_MODE` (paper-only); status reports
  `data_network` (observed cluster, from `getGenesisHash`) and
  `data_network_verified`, and never relabels mainnet data as devnet.
* **`test_core.py`** — 4 new checks: session cleanup (normal + exceptional),
  discovery counter accuracy, RPC error categorization, market-data counter
  accuracy.

Observed before → after (60 s, host redacted): `tx_scanned 71 / tx_errors 101 /
provider_errors 0` → `tx_fetched 394 / tx_onchain_errors 123 / tx_null 50 /
tx_parse_errors 0 / rpc_errors 2 / provider_errors 2`, with **zero** `Unclosed`
warnings.

## Release decision

**LOCAL LIVE-DATA PAPER BETA CANDIDATE.**

Rationale: the offline/mocked test matrix is green (all core checks plus the six
Phase-8 checks pass), the mandatory transaction gate still covers every
presentation path, risk decisions fail closed, and the paper sniper reuses the
isolated ledger with persistent idempotency while enforcing a PAPER_ONLY boundary
(runtime assertion + source scan). It is **not** a DEVNET-VERIFIED build (no live
Devnet run), the paper-sniper line is **offline-verified against mocked
providers** (live-data coverage unverified here), and it is **not**
production-ready (no audit, advisory-only exposure cap, provider-trusted risk
data, `UNKNOWN` sellability). The decision is based on coverage of failure paths,
not on the raw count of passing tests.
