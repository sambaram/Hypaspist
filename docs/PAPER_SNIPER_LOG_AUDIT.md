# Paper-sniper log audit (execution vs data cluster, counters, zero-candidate runs)

> **PAPER_ONLY.** Read-only audit. No signing, broadcasting, wallet, or secret
> access. No risk thresholds were changed.

## 1. Every read of NETWORK / PAPER_SNIPER_DATA_NETWORK / SOLANA_RPC_URL

| File:line | What is read | Value in this deployment |
|---|---|---|
| `config.py:547` | `_require_env("SOLANA_RPC_URL")` → `solana_rpc_url` | mainnet QuickNode (required) |
| `config.py:552-553` | scheme check | ok |
| `config.py:803` | `paper_sniper_rpc_url = PAPER_SNIPER_RPC_URL or solana_rpc_url` | inherits mainnet |
| `config.py:677` | `NETWORK` → `network` (**execution label**) | `devnet` (unset → default) |
| `config.py:816-817` | `PAPER_SNIPER_DATA_NETWORK` → `paper_sniper_data_network` (**data cluster**) | `mainnet` |
| `config.py:834/857/894` | assigned onto `Settings` | — |
| `paper_sniper.py:206` | `network=s.network` | execution label |
| `paper_sniper.py:231` | `data_network=s.paper_sniper_data_network` | data cluster |
| `paper_sniper_cli.py:92` | `network=cfg.data_network or cfg.network` | now data cluster (was `cfg.network`) |
| `paper_sniper_cli.py:120` | `data_network = cfg.data_network or cfg.network` | data cluster |
| `paper_sniper.py:1188-1189` | `check_rpc_cluster(..., network=data_network)` | data cluster (was `network`) |
| `paper_sniper.py:1078-1079` | `detect_network_mismatch(..., data_network)` | data cluster (was `network`) |

`bot.py` never calls `check_rpc_cluster`/`detect_network_mismatch`; the conflation
was isolated to the paper-sniper path.

### Root cause of the false `NETWORK=devnet` warning
`paper_sniper_cli._startup_config_check` and `paper_sniper.start()` compared the
**execution label** (`NETWORK=devnet`) against the **mainnet endpoint**, so a
correct `data_network=mainnet` run still warned that "data would come from the
wrong cluster". The health verdict used `check_rpc_cluster(network=NETWORK)`,
yielding `misconfigured` even though the data cluster matched.

### Fix
Execution mode and data cluster are now separate:
* `detect_network_mismatch` and `check_rpc_cluster` are compared against
  `data_network` (the cluster we actually read).
* `status()`/report expose `execution_network` (execution label) and
  `data_network` as distinct fields; `data_network_verified` reflects the
  data-cluster verdict.
* The banner prints "execution NETWORK … (execution label; irrelevant to data)"
  and "DATA cluster … (verified via getGenesisHash)".
* The hard fail on a genuine data-contradiction is preserved.

**[LIVE] verified:** `execution_network=devnet`, `data_network=mainnet`,
`data_network_verified=true`, `provider_health=healthy`, **no warning**.

## 2. `tx_onchain_errors` — exact semantics

`discovery._classify` increments `tx_onchain_errors` when `meta.err is not None`:
the **chain recorded the transaction as FAILED**. It is:
* a **subset of `tx_parsed_ok`** (and of `tx_fetched`);
* **not** a parser failure (that is `tx_parse_errors`, a non-object result);
* **not** an RPC error (transport/timeout/HTTP/RPC-error → `rpc_errors`).

### Denominators added
`tx_fetched = tx_parsed_ok + tx_malformed`; `tx_parsed_ok = tx_onchain_errors +
tx_not_candidate + tx_classified`; `tx_classified == tx_new_mint_events`. The
report surfaces these under `discovery_funnel` with `parse_ok_rate`,
`onchain_error_rate`, `classification_rate`, and `parser_defect`.

## 3. Why "N fetched → 0 candidates" (bounded live sample)

Real `poll_once` path, both programs, 50 signatures each **[LIVE]**:

```
tx_fetched=100  tx_parsed_ok=100  tx_malformed=0  tx_null=0
tx_onchain_errors=16  tx_not_candidate=83  tx_classified=1
tx_new_mint_events=1  parse_ok_rate=1.0  classification_rate=0.01  parser_defect=False
```

Of 100 fetched: **16 chain-failed**, **83 normal trades** (no new mint → not a
creation), **1 genuine creation → classified**. The parser missed **nothing**
(`tx_new_mint_events == tx_classified`). A window with zero candidates simply
contained zero creation events — this is coverage, not a defect. Corroborating
samples: 60+60 → on-chain errors 42/4, "no new mint" for all non-classified.

## 4. Why market-data requests can be zero

The adapter is called **only** for classified candidates (enrichment) and open
positions (exits). With `tx_classified=0`, `provider_health.market_data.requests`
is legitimately `0` — not a broken pipeline. When a candidate is emitted the
requests become non-zero (prior log: 10 requests / 5 snapshots). Verified by
comparing `market_data.requests` against `discovery_funnel.tx_classified` in the
durable report.

## 5. Regression tests added (deterministic, offline)

* `test_health_verdict_uses_data_cluster_not_execution_label`
* `test_startup_mismatch_warning_names_data_cluster`
* `test_discovery_denominator_counters`

## 6. Tests and exit codes

| Command | Result |
|---|---|
| `python test_core.py` | **exit 0** |
| `python -m ruff check .` | exit 0 |
| `python -m mypy discovery.py paper_sniper.py paper_sniper_cli.py` | exit 0 |
| `python -m paper_sniper_cli --mode paper --status` | exit 0 (healthy mainnet data) |
| `python -m paper_sniper_cli --mode paper --duration 20` (bounded smoke) | **exit 0** |

## 7. Changed files

`discovery.py`, `paper_sniper.py`, `paper_sniper_cli.py`, `test_core.py`,
`scripts/live_discovery_audit.py`, `scripts/live_funnel_probe.py` (new),
`docs/DISCOVERY_COVERAGE.md`.

## 8. Remaining uncertainties

1. `NETWORK=devnet` (execution label) is cosmetically stale for a mainnet
   endpoint; it no longer affects the data verdict, but setting
   `NETWORK=mainnet` + `MAINNET_ACK=yes` would remove ambiguity entirely.
2. Candidate yield is window-dependent; a bounded run can legitimately see zero.
3. Coverage still excludes Pump.fun AMM and Raydium CPMM.
4. No profitability claim; paper results do not predict real execution.
