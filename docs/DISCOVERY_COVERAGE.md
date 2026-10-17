# Discovery coverage (exact programs and event types)

> **PAPER_ONLY, read-only.** Discovery polls a Solana JSON-RPC endpoint with
> `getSignaturesForAddress` + `getTransaction`. It never signs or broadcasts.

## Verified protocol evidence

Program IDs and Anchor event discriminators below are taken from the **official
vendor sources** (not inferred from configuration), and the discriminators were
additionally confirmed on live mainnet logs.

| Source | Program id | Verified from |
|---|---|---|
| Pump.fun bonding curve | `6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P` | `pump-fun/pump-public-docs` `idl/pump.json` (`"address"`) |
| Pump.fun PumpSwap (AMM) | `pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA` | `idl/pump_amm.json` (`"address"`) |
| Raydium v4 AMM | `675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8` | project's existing constant (unchanged) |
| Raydium CPMM | `CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C` | `raydium-io/raydium-cp-swap` `lib.rs` `declare_id!` |

Verified Anchor **event discriminators** (first 8 bytes of a `Program data:` log,
from the IDL; config `PUMPFUN_EVENT_DISCRIMINATORS`):

| Event | Discriminator | Meaning |
|---|---|---|
| `CreateEvent` | `[27,114,169,77,222,235,99,118]` | coin created on the bonding curve |
| `CompleteEvent` | `[95,114,97,156,212,46,152,8]` | bonding curve completed |
| `CompletePumpAmmMigrationEvent` | `[189,233,93,185,92,148,234,148]` | migrated to PumpSwap |
| `TradeEvent` | `[189,219,127,211,78,230,97,238]` | a trade (not a launch) |
| `CreatePoolEvent` | `[177,49,12,210,160,118,167,116]` | PumpSwap pool created (pump_amm) |

A live mainnet sample decoded `TradeEvent` exactly, confirming the table matches
reality. Unrecognised `Program data:` blobs are **ignored**, never guessed.

## Programs currently scanned (`getSignaturesForAddress`)

`PUMP_FUN_PROGRAM`, `PUMP_AMM_PROGRAM`, `RAYDIUM_V4_PROGRAM`, `RAYDIUM_CPMM_PROGRAM`
(all validated to decode to exactly 32 bytes at construction).

## Event types the classifier recognises

A transaction is classified **only** when both hold:

1. `meta.err is None` (the chain recorded success), and
2. at least one mint appears in `postTokenBalances` that is **absent** from
   `preTokenBalances` (excluding WSOL). That mint is the candidate.

Source attribution additionally uses the **verified Anchor event discriminators**
decoded from `meta.logMessages`:

* `CreateEvent` (Pump.fun) `+` bonding-curve invocation → `pumpfun_curve` / `NEW_TOKEN`.
* `CompletePumpAmmMigrationEvent` or `CreatePoolEvent` → `pumpfun_amm` / `MIGRATION`.
* Raydium v4 invocation (no creation event exists) → `raydium_v4` / `LIQUIDITY_ADD`.
* Raydium CPMM invocation → `raydium_cpmm` / `LIQUIDITY_ADD` (heuristic only; the
  CPMM program emits **no** pool-creation event — pool creation is the Anchor
  `initialize` instruction, which we do **not** decode).

Reason codes: `NEW_TOKEN`, `LIQUIDITY_ADD`, `MIGRATION`.

## Deduplication across launch and pool/migration events

The same mint can appear in a creation **and** a later migration/pool event. The
scanner keeps a bounded per-process set of emitted mints; the **first**
observation wins and later events for that mint are counted
(`tx_duplicate_events`, `duplicates_by_source`) but **never re-emitted**. The
paper ledger adds restart-safe idempotency on top.

## Known gaps (explicit)

* **`getSignaturesForAddress(<program>)` returns every transaction that
  *references* the address as any account — not only ones that *invoke* it.**
  Those transactions are fetched and correctly rejected (they do not invoke a
  recognised program, or introduce no new mint), so effective yield per window is
  far below the signature count. Such transactions are tallied per source in
  `unsupported_by_source`.
* **Raydium CPMM pool creation is NOT decoded (unsupported).** We recognise CPMM
  invocation and a new-mint diff, but we do **not** decode `initialize`; a CPMM
  pool with no new mint in the same transaction is therefore not detected as a
  launch. **Evidence (audited):** the Anchor instruction-discriminator convention
  (`sha256("global:<name>")[:8]`) was *confirmed live* — real CPMM instructions
  decoded to `swap_base_input`/`swap_base_output` from jsonParsed `data`. However
  a bounded search of **240 real CPMM transactions found no `initialize`**, so the
  account-index layout (which index is `token_0_mint`/`token_1_mint`) could **not**
  be validated against a confirmed example. Implementing it would rely on an
  unverified layout, so it is left explicitly **unsupported** until a confirmed
  `initialize` transaction is available.
* **PumpSwap pool creation is only recognised via `CreatePoolEvent`.** If a pool
  is created without that event being present/decodable, it is not classified.
* **Instruction-level decoding is not implemented.** `jsonParsed` does not decode
  these Anchor programs (confirmed live: instruction `type` is `None`), so
  detection is event-discriminator + token-balance-diff based, never a
  hand-rolled instruction layout.
* **Token creation is sparse.** In bounded recent windows the majority of events
  are trades/sells, and a large share of Pump.fun transactions fail on-chain. A
  short window can legitimately yield **zero** candidates.
* RPC retention means only signatures inside the provider's window are visible.

**No claim of comprehensive Solana token discovery is made.** Coverage is limited
to the two programs above and the invocation-plus-new-mint heuristic.

## Commitments

`getSignaturesForAddress` and `getTransaction` both use
`_DEFAULT_COMMITMENT = "confirmed"` (pinned equal). Mixed defaults would list a
## Denominators: why "N fetched, 0 candidates" is expected

The discovery health carries explicit **denominators** so a "0 candidates" run is
interpretable rather than alarming:

* `tx_fetched` = `tx_parsed_ok` + `tx_malformed`
* `tx_parsed_ok` = `tx_onchain_errors` + `tx_not_candidate` + `tx_classified`
* `tx_classified` = `tx_new_mint_events` (a divergence = parser defect)

Counter semantics:

| Counter | Meaning |
|---|---|
| `tx_fetched` | a non-null object was returned by `getTransaction` |
| `tx_parsed_ok` | fetched AND a JSON object → reached `_classify` (successful parse) |
| `tx_malformed` | fetched but NOT an object (malformed) |
| `tx_null` | `getTransaction` returned JSON `null` (not found) |
| `tx_onchain_errors` | **subset of `tx_parsed_ok`**: `meta.err` set — the chain recorded a FAILED transaction. NOT a parser failure, NOT an RPC error |
| `tx_not_candidate` | subset of `tx_parsed_ok`: succeeded but no new mint / no Pump-Raydium invocation |
| `tx_classified` | subset of `tx_parsed_ok`: heuristic matched → candidate |

### Live evidence (bounded, read-only mainnet, real `poll_once` path)

One tick, both programs, 50 signatures each:

```
tx_fetched=100  tx_parsed_ok=100  tx_malformed=0  tx_null=0
tx_onchain_errors=16   tx_not_candidate=83   tx_classified=1
tx_new_mint_events=1  parse_ok_rate=1.0  classification_rate=0.01  parser_defect=False
```

**Interpretation:** 100 fetched, 16 were chain-failed, 83 were normal trades
(no new mint), and exactly 1 was a genuine creation — and it *was* classified.
The parser missed nothing. A window with `tx_classified=0` simply contained no
creation events.

## Market data is only requested for classified candidates

`market_data` request counts are **0 whenever 0 candidates are emitted** — that
is expected, not a broken pipeline: the adapter is called only during candidate
enrichment (`_process_one` → `snapshot`) and exit management. When a candidate
is emitted, requests become non-zero. This is verifiable in the durable report
(`provider_health.market_data.requests` vs `discovery_funnel.tx_classified`).

freshly-confirmed signature and then return JSON `null` for it.
