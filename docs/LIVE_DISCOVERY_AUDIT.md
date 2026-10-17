# Live Discovery Validation Audit

> **PAPER_ONLY.** This audit performed read-only JSON-RPC / HTTP GET calls only.
> No wallet, key material, signing, transaction construction, or broadcast was
> involved. RPC credentials were never printed (hosts are redacted).

Date: 2026-10-14 · Repo: `c:\Users\Adm\Desktop\HypaspistBot`

## 1. Scope and method

Traced and validated the pipeline:

```
getSignaturesForAddress → getTransaction → discovery._classify →
mint/pool identification → market_data.MarketDataAdapter.snapshot →
analytics.RiskEngine.audit → paper_sniper strategy gates → candidate decision
```

Live validation used a **bounded** sample against the configured
**mainnet-beta** RPC. Every observation below is tagged **[LIVE]** (real network
data) or **[MOCK]** (deterministic offline test).

## 2. Files and lines reviewed

| File | Lines | Role |
|---|---|---|
| `config.py` | 36-104, 296-354, 676-828 | Program ids, genesis hashes, network/data-network, `validate_solana_pubkey` |
| `discovery.py` | 1-646 | Signature listing, `getTransaction`, `_classify`, counters, error categorization |
| `rpc_health.py` | 1-185 | `getGenesisHash` cluster verification, redaction, hostname heuristic |
| `market_data.py` | 1-666 | Jupiter v2 + DexScreener legs, `_assemble`, conflicts, staleness |
| `analytics.py` | 1-431 | `RiskEngine.audit` (fail-closed PASS/BLOCK/UNKNOWN) |
| `paper_sniper.py` | 1-1057 | Enrich → risk → strategy gate → paper fill/exit |
| `paper_sniper_cli.py` | 1-175 | Operator entry point (PAPER_ONLY) |
| `test_core.py` | 4211-4310, 4574-5060, +new | Existing + new regression tests |
| `.env` / `.env.example` | keys only | Confirmed no `NETWORK`/`PAPER_SNIPER_*` keys set in `.env` |

## 3. Cluster / network truthfulness **[LIVE]**

* Configured `NETWORK`: **devnet** (default — `.env` contains **no** `NETWORK`
  key; `config.py:677` defaults to `devnet`).
* RPC host (redacted): a private QuickNode mainnet endpoint. The concrete
  hostname is intentionally **omitted** from this committed document (it
  identifies an operator deployment); only the provider class is recorded.
* Observed genesis: `5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d` → **mainnet**.
* `rpc_health.check_rpc_cluster` verdict: **`misconfigured`** (endpoint is
  genuinely mainnet while `NETWORK=devnet`).
* `paper_sniper.status()` reports `data_network = "mainnet"` (derived from the
  observed genesis hash) with `data_network_verified = false` and an explicit
  WARNING; it does **not** relabel mainnet as devnet. Execution stays
  `PAPER_ONLY`.

**Conclusion:** the cluster is truthful and separated from execution mode,
exactly as required. The configured `NETWORK=devnet` is stale relative to the
mainnet endpoint — reported, not silently changed.

## 4. Bounded live sample and per-transaction results **[LIVE]**

Bounded sample: `--sample 25 --max-tx 25` per program (50 transactions max).

| Program | Sig window | fetched | null | parsed | classified | on-chain err | skipped |
|---|---|---|---|---|---|---|---|
| Pump.fun `6EF8…F6P` | 25 | 25 | 0 | 25 | 1 | 19 | 5 |
| Raydium v4 `675k…1Mp8` | 25 | 25 | 0 | 25 | 0 | 1 | 24 |

The one classified candidate:

* Signature `48L24EtBnd6vP3joJhpk…`, slot `456832417`.
* Parsed OK; `_classify` returned mint `5KrpkY55bgbAkVggzV2YY6dsVYJyGvBpBdNzX97ypump`,
  source `pumpfun`, reason `NEW_TOKEN`.
* Evidence: mint present in `postTokenBalances`, absent from
  `preTokenBalances`, and the transaction invokes `PUMP_FUN_PROGRAM`.

Market-data result for that mint **[LIVE]**: `quality=OK`,
`price_usd≈3.28e-06`, `liquidity_usd≈3365.19`, `source=jupiter` (DexScreener
returned 0 pairs — token too new), no conflicts.

### Why transactions were skipped/rejected

* **on-chain error** — the chain recorded `meta.err` set (expected noise;
  counted separately, never a parse error).
* **did not invoke Pump.fun or Raydium v4** — the address appeared in the tx's
  account list but was not the executing program (see §5).
* **no new mint in post-token-balances** — a trade/sell: the mint is present in
  **both** pre- and post-balances, so it is not a new token/pool.

## 5. Discovery coverage gaps (finding)

**`getSignaturesForAddress(<program>)` returns every transaction that references
the address as *any* account — not only those that *invoke* the program.**

**[LIVE] Evidence:** 5/5 Raydium-v4 signatures probed invoked neither program;
the actual swap was executed by the **Pump.fun AMM** (`6Vo3245…`,
`pAMMBay6…`), while `RAYDIUM_V4_PROGRAM` appeared only in the transaction's
`accountKeys`. Across a 100-signature window:

| Program | window | on-chain err | actually invokes program | new-mint events |
|---|---|---|---|---|
| Pump.fun | 100 | 58 | 32 | 0 |
| Raydium v4 | 100 | 12 | 38 | 0 |

**Unsupported / uncovered event types (stated plainly):**

* **Pump.fun AMM (`6Vo3245…` / `pAMMBay6…`) and Pump.fun fee (`pfeeUxB6…`)**
  are not in the program list, so post-migration Pump swaps are not scanned.
* **Raydium CPMM (`pAMMBay6…`)** and other Raydium programs are not scanned;
  only Raydium **v4 AMM** is.
* **Token creation coverage is window-dependent and sparse.** In bounded recent
  windows most events are trades/sells; creations are comparatively rare, so a
  small window can legitimately yield **zero** candidates. This matches the
  "no verified end-to-end candidate" smoke-test symptom.

No claim of complete coverage is made anywhere; the module docstring now states
these limitations explicitly.

## 6. Market-data matching audit (finding + fix)

**Defect found (deterministic, reproduced offline):** `_fetch_dexscreener`
selected the deepest Solana pair **without verifying the requested mint was the
pair's `baseToken`.** DexScreener's `/tokens/<mint>` returns pairs where the
mint is *either* side; a pair whose base is a **different** token would leak
that token's `priceUsd` / `symbol` / `fdv` / `liquidity` into the candidate
snapshot as a fully `OK`, conflict-free record. Reproduced: requested mint as
**quote** only → snapshot returned the other token's price/symbol and
`quality=OK` with no reasons.

**Fix (`market_data.py:462-483`):** only pairs with
`baseToken.address == mint` are considered; otherwise the pair is discarded and
`wrong_token_pairs` is incremented. If no Solana pair has the mint as base, the
leg returns `None` (→ treated as no data), never the other token's data. New
reason code `RC_WRONG_TOKEN`.

**Other market-data rules verified:** Jupiter leg already matches `id == mint`
(`market_data.py:408`); missing liquidity is never read as zero
(`liquidity_usd=None` ⇒ `REJ_LOW_LIQUIDITY`, `paper_sniper.py:497-499`);
material provider disagreement is recorded as a conflict (`_CONFLICT_REL_TOL`)
and blocks the candidate via `REJ_CONFLICT` (`paper_sniper.py:507`); stale data
is rejected via `snap.is_stale` (`paper_sniper.py:486`). Candidates stay blocked
whenever required safety data is unknown (`require_safe` + fail-closed
`RiskEngine`).

**Residual note:** on a genuine price/liquidity conflict the adapter keeps
`max(...)` of the two liquidity readings. This is bounded by `REJ_CONFLICT`
(a conflicting snapshot cannot produce a fill), but taking the *maximum* on
disagreement is optimistic; flagging for future hardening.

## 7. Discovery liveness defect (finding + fix)

**Defect:** `getSignaturesForAddress` defaults to `confirmed` while
`getTransaction` defaults to `finalized`. A freshly-confirmed signature is
listed by the former and then resolves to JSON **`null`** from the latter.

**[LIVE] Evidence:** `--sample 25` produced `fetched=0 null=25` for Pump.fun
(entire window null). A commitment probe confirmed the same signature is `OK`
at `confirmed` and `null` at `finalized`.

**Fix (`discovery.py`):** added `_DEFAULT_COMMITMENT = "confirmed"`, pinned in
**both** `build_signatures_request` and `_get_transaction`. `processed` is
rejected by several providers, so `confirmed` is the safe common denominator.

**Effect [LIVE]:** re-running the same bounded sample after the fix gave
`fetched=25 null=0 parsed=25 classified=1`.

## 8. Tests and exit codes

| Command | Result |
|---|---|
| `python test_core.py` | **exit 0** (all tests pass, incl. 2 new) |
| `python -m ruff check discovery.py market_data.py test_core.py scripts/` | exit 0, "All checks passed!" |
| `python -m mypy discovery.py market_data.py` | exit 0, "Success: no issues found" |

New deterministic regression tests (offline, **[MOCK]**):

* `test_market_data_rejects_wrong_token_pair` — quote-only pairs are never
  attributed; a shallow correct-base pair beats a deeper wrong-base pair.
* `test_discovery_commitment_is_consistent` — listing and fetch pin the **same**
  commitment.

Existing tests updated only to reflect **real** provider shapes (DexScreener
pairs now include `baseToken.address`, as the live API does) and the pinned
commitment in request construction.

## 9. Live vs mocked — explicit distinction

* **[LIVE]** cluster genesis check; signature listings; `getTransaction`
  fetches; `_classify` outcomes; market-data snapshots for real mints; the
  commitment-null gap and its fix; the Raydium-v4-reference coverage gap.
* **[MOCK]** all `test_core.py` cases (including the two new regressions) use
  scripted responses; they assert behavior, not live coverage.
* No **mocked** result was presented as live verification, and no live result
  was fabricated.

## 10. Unresolved issues / limitations

1. `NETWORK=devnet` is stale vs the mainnet endpoint. Reported as
   `misconfigured`; **not** silently changed.
2. Coverage is limited to Pump.fun bonding-curve + Raydium v4 invocation;
   Pump.fun-AMM, Raydium CPMM, and other venues are unscanned.
3. Effective discovery yield per window is low; creation events are sparse.
4. Conflict-time liquidity uses `max(...)` (bounded by `REJ_CONFLICT`).
5. Live validation is inherently time-bounded; it demonstrates the pipeline on
   real data but does **not** assert sustained candidate throughput.

## 11. Read-only audit tooling added (no secrets, no signing)

`scripts/live_discovery_audit.py` (main bounded audit), plus focused read-only
probes: `live_probe_tx.py`, `live_commitment_probe.py`, `live_finalized_scan.py`,
`live_newmint_probe.py`, `live_find_sig.py`, `live_market_probe.py`.
