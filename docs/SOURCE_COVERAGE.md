# Discovery source coverage: verified additions

> **PAPER_ONLY, read-only.** No signing, broadcasting, or secret access. No
> liquidity/risk threshold was changed.

## What was verified (authoritative sources)

| Program | ID | Evidence |
|---|---|---|
| Pump.fun bonding curve | `6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P` | `pump-fun/pump-public-docs` `idl/pump.json` `"address"` |
| Pump.fun PumpSwap (AMM) | `pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA` | `idl/pump_amm.json` `"address"` |
| Raydium CPMM | `CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C` | `raydium-io/raydium-cp-swap` `lib.rs` `declare_id!` |

Anchor **event discriminators** (verified from the IDL; first 8 bytes of a
`Program data:` log line) are stored in `config.PUMPFUN_EVENT_DISCRIMINATORS`:
`CreateEvent`, `CompleteEvent`, `CompletePumpAmmMigrationEvent`, `TradeEvent`,
`CreatePoolEvent`. Live mainnet logs decoded `TradeEvent` exactly, confirming the
table matches reality.

`jsonParsed` does **not** decode these Anchor programs (confirmed live: the
instruction `type` is `None`), so detection is
**event-discriminator + token-balance-diff** based — never a hand-rolled
instruction layout.

## What was implemented

* `config.py`: verified `PUMP_AMM_PROGRAM`, `RAYDIUM_CPMM_PROGRAM`,
  `PUMPFUN_EVENT_DISCRIMINATORS` (all validated to decode to 32 bytes).
* `discovery.py`:
  * `_decode_program_data_events()` — matches `Program data:` blobs to the
    verified discriminators; unrecognised/malformed blobs are ignored.
  * `_attribute_source()` — source/reason attribution: `CreateEvent` →
    `pumpfun_curve`/`NEW_TOKEN`; migration events → `pumpfun_amm`/`MIGRATION`;
    invocation-only fallbacks documented as heuristic.
  * Per-mint dedupe (`_seen_mints`) so a migrated token is not re-emitted; the
    first observation wins, later ones are counted (`tx_duplicate_events`).
  * Deterministic mint choice (sorted) instead of arbitrary set order.
  * Per-source metrics: `inspected_by_source`, `launches_by_source`,
    `duplicates_by_source`, `unsupported_by_source`, `events_by_source`.
  * Bounded concurrency (`fetch_concurrency`, default **1 = unchanged**) with a
    global pacing option (`min_request_interval_s`, default **0.0 = unchanged**).
* `paper_sniper.py`: per-source metrics surfaced in the durable report.
* `test_core.py`: two new deterministic tests.
* `scripts/live_bench_pipeline.py`, `scripts/live_audit_snapshot.py`: read-only
  diagnostics.

## Measured bottleneck (bounded live benchmark)

```
signatures listed: 20 in 0.25s
sequential getTransaction: 20 in 2.07s (~103 ms/tx)
fresh market snapshot: ~236-239 ms each (entry takes two, by design)
```

Concurrency was therefore added **but left default-OFF** (default 1) so no
request rate changes unless an operator opts in; the cooperative 429 breaker
still protects the endpoint (live: `rate_limit_pauses=1`).

## Still explicitly unsupported

* Raydium CPMM `initialize` (pool creation) is not decoded → a CPMM pool with no
  new mint in the same transaction is not detected as a launch.
* PumpSwap pool creation is only recognised via `CreatePoolEvent`.
* Instruction-level decoding for any program.
* Legacy `create`/`migrate` (v1) without a decodable event fall back to the
  invocation heuristic and are labelled accordingly.

## Tests

`python test_core.py` → exit 0 · `ruff check .` → clean ·
`mypy discovery.py config.py paper_sniper.py market_data.py paper_sniper_cli.py` →
clean. New: `test_discovery_source_attribution_and_events`,
`test_discovery_bounded_concurrency_and_pacing`.
