# Sniper pipeline audit (discovery, metrics, rate limits, timing)

> **PAPER_ONLY. Read-only.** No signing, broadcasting, or secret access. No risk
> thresholds changed.

## A. Implementation map (actual call graph)

```
paper_sniper_cli._build_engine
  ├─ discovery.NewTokenDiscovery(rpc_url=cfg.rpc_url, lookback_seconds=…)
  │     run_discovery_loop → poll_once()
  │        for program in programs:                       # Pump.fun, Raydium v4
  │          getSignaturesForAddress(program, {limit, commitment=confirmed})
  │          for entry in signatures (SEQUENTIAL):
  │            _inspect(sig, entry):                      # lookback → getTransaction
  │              _get_transaction()                       # jsonParsed, v0→v1 retry
  │              _classify(tx):                           # invocation + new-mint diff
  │        → list[DiscoveredToken] → on_candidates
  ├─ market_data.MarketDataAdapter(network=data_network)
  │     snapshot(mint) → _gather_providers → jupiter + dexscreener → _assemble
  ├─ analytics.RiskEngine(chain, jupiter=None).audit(mint)   # RugCheck + on-chain
  ├─ paper_trading.PaperTradingEngine  (ledger, buy/sell, idempotency)
  └─ paper_sniper.PaperSniper  (enrich → risk → gate → simulate entry / exits)
```

* **Config:** `config.settings` (validated) → `paper_sniper.config_from_settings`.
  `NETWORK` = execution label; `PAPER_SNIPER_DATA_NETWORK` = data cluster;
  `SOLANA_RPC_URL` ← `PAPER_SNIPER_RPC_URL` fallback.
* **Two classifiers exist** (`discovery.NewTokenDiscovery._classify` for the paper
  pipeline; `sniper.SniperEngine._classify` for the notify-only Telegram path).
  They share the heuristic but are separate code (see §G).
* **Dead code:** `discovery.DRC_TX_ERROR/DRC_NOT_CANDIDATE/DRC_RPC_ERROR/
  DRC_MALFORMED/DRC_CONFIG_ERROR/DRC_INVALID_PROGRAM` are defined but never used.
  Left in place (documented) rather than deleted to avoid churn.

## B. Discovery coverage

| Source | Program id | Support | Evidence | Limitations |
|---|---|---|---|---|
| Pump.fun bonding-curve | `6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P` | **Partial** | invokes-program + new-mint diff; live candidates labelled `NEW_TOKEN` | only "new mint in post-balances"; swap vs create disambiguated by the diff |
| Raydium v4 AMM | `675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8` | **Partial** | invokes-program + new-mint diff; `LIQUIDITY_ADD` | `getSignaturesForAddress` returns *references*; most are rejecting routes |
| Pump.fun AMM / Raydium CPMM | `6Vo3245…` / `pAMMBay6…` | **Not supported** | not in `programs` | post-migration swaps unseen |
| Bonding-curve→pool migration | — | **Heuristic only** | a new mint appearing in a Raydium v4 tx | not decoded; unverified instruction layout |

No protocol-specific instruction decoding is claimed. Classification is a
token-balance-diff heuristic, not an instruction decode.

## C. Timing / pipeline

Measured from real timestamps only:

* `launch_to_detection_s` = RPC `blockTime` → our first observation. Recorded
  **only** when `blockTime` is present; otherwise `null` (never fabricated).
* `discovery_to_price_s` = first observation → market snapshot assembled.
* `modeled_execution_latency_ms` = config (signal→modelled fill).

Bottlenecks: `poll_once` fetches transactions **sequentially** (one RTT each);
no true launch timestamp when the RPC omits `blockTime`; the enrichment and the
entry take **two** snapshots (both bounded by the cache TTL).

## D. Metrics / error diagnosis

* `tx_onchain_errors` = fetched, parseable, **chain-failed** (`meta.err` set): a
  subset of `tx_parsed_ok`. Live ≈32% — expected Pump.fun noise.
* `tx_parse_errors` = fetched but **not a JSON object** (malformed) only.
  `tx_inspect_errors` = an unexpected exception during classification (was
  previously conflated into `tx_parse_errors` — **fixed**).
* Denominators (exact): `tx_fetched = tx_parsed_ok + tx_malformed`;
  `tx_parsed_ok = tx_onchain_errors + tx_not_candidate + tx_classified`;
  `tx_classified == tx_new_mint_events`. Nulls and RPC-failed fetches are
  **outside** `tx_fetched`.
* `candidates_found == tx_classified` (two names for one event).
* Rate limits: live `rpc_error_reasons = {"getTransaction:rate_limited": N}`;
  `market_data` errors were 0. A **429 opens a cooperative breaker** so the tick
  stops instead of issuing N×3 retries (new `rate_limit_pauses` counter).
* `market_data.requests` = logical calls; new `http_attempts` = wire attempts
  (incl. retries). Error counters are per-attempt.
* A candidate is only priced after it is classified, so `market_data.requests=0`
  with `tx_classified=0` is expected, not a broken pipeline.

## E. Rejection reasons (all data-backed)

`NO_USABLE_PRICE` (quality UNKNOWN / no price), `STALE_MARKET_DATA`
(`is_stale`), `LIQUIDITY_BELOW_MINIMUM` (`liquidity` None or `< min`),
`ACTIVITY_BELOW_MINIMUM` (volume None or `< min`), `TOKEN_TOO_OLD`
(age > max), `CONFLICTING_MARKET_DATA` (`snap.conflicts`), `RISK_BLOCKED`/
`RISK_UNKNOWN` (RiskEngine), `MAX_CONCURRENT_POSITIONS`, `MAX_TOTAL_EXPOSURE`,
`MAX_DAILY_LOSS`, `COOLDOWN`, `PRICE_IMPACT_TOO_HIGH`,
`INSUFFICIENT_PAPER_BALANCE`, `INVALID_CANDIDATE`.
Each maps to a real check (`paper_sniper._strategy_gate` / `_process_one`); none
is a bare fallback.

## F. Fixes applied

See §E of the phase report. Summarised: rate-limit breaker; `tx_inspect_errors`
split; `tx_parsed_ok` only on completed classification; `http_attempts`;
`launch_to_detection_s`; report funnel/error wiring.
