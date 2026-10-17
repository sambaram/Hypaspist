# Risk model, pre-signing gate, and paper trading

> Hypaspist is **not production-ready**. This document describes the *actual*
> behaviour of the current code, including its limits.

## 1. Risk decision model (`analytics.RiskReport`)

Every token audit returns a `RiskReport` with a three-state decision:

| Decision  | Meaning | Trade allowed? |
|-----------|---------|----------------|
| `PASS`    | Every mandatory check completed and met policy. | YES |
| `BLOCK`   | A mandatory check positively identified a prohibited condition. | NO |
| `UNKNOWN` | Required data is missing, stale, contradictory, malformed, or unavailable. | **NO** |

**`BLOCK` and `UNKNOWN` are both refusals for transaction authorization.** The
backward-compatible `safe` field is exactly `decision == PASS`, so missing data
can never become `safe == True`. `RiskReport.authorizes_trade()` returns `True`
only for `PASS` (the `override=True` argument exists **only** for explicitly
scoped research/paper simulations and is never passed on a real transaction
path).

### Fields
`decision`, `reasons` (stable machine-readable codes), `warnings` (non-blocking),
`checked_at`, `data_sources` (sources actually queried), `data_freshness`,
`failed_checks` (checks that could not complete), `conflicts` (structured
cross-provider disagreements), `provider_values` (per-provider provenance), plus
the legacy numeric fields.

### Mandatory checks and reason codes
| Check | BLOCK code | UNKNOWN code |
|-------|------------|--------------|
| Mint authority (active → BLOCK) | `MINT_AUTHORITY_ACTIVE` | `MINT_AUTHORITY_UNKNOWN` |
| Freeze authority (active → BLOCK) | `FREEZE_AUTHORITY_ACTIVE` | `FREEZE_AUTHORITY_UNKNOWN` |
| Top-10 holder concentration > 60% → BLOCK | `HOLDER_CONCENTRATION_HIGH` | `HOLDER_CONCENTRATION_UNKNOWN` |
| Liquidity < `_MIN_SAFE_LIQUIDITY_USD` ($3,000) → BLOCK | `LIQUIDITY_BELOW_MINIMUM` | `LIQUIDITY_UNKNOWN` |
| No source returned any signal | — | `NO_RISK_DATA` |

A **null** authority field from a provider means “not reported”, never
“renounced”. Only an explicit non-null value updates the authority flag.

### Thresholds
`_MIN_SAFE_LIQUIDITY_USD` and `_MAX_TOP10_CONCENTRATION` are conservative module
defaults, not universal “safe token” thresholds. A known value below/above the
threshold BLOCKs; an unknown value is UNKNOWN (refused). They fail **safe**
(refuse) on unknown input.

### Cross-provider conflict detection
The engine compares two **genuinely independent** signals for the mandatory
authority checks: the **RugCheck** provider assertion vs. the **on-chain**
mint-account read. Only semantically-equivalent **boolean** fields are compared
(`mint_authority_active`, `freeze_authority_active`), so units/timestamps are
compatible by construction.

* **Agreement** → no conflict recorded. *Agreement is not proof of safety* — the
  mandatory-check policy still applies.
* **Disagreement** (both sides report, values differ) → `CONFLICTING_PROVIDER_DATA`
  is added to `reasons`, the decision becomes **`UNKNOWN`** (never `PASS`), and a
  structured entry is recorded in `RiskReport.conflicts`
  (`{"check", "a", "a_value", "b", "b_value"}`). We do not know which source is
  correct, so we refuse.
* **Missing on either side** → *not* a conflict (it is missing data, handled by
  the UNKNOWN codes above).
* Provider provenance for the compared fields is retained in
  `RiskReport.provider_values` (per-provider values + `fetched_at`).

A transient difference therefore cannot become a permanent cached `PASS` (only
fresh `PASS` is cached). Provider response content is treated strictly as
**untrusted data**, never as executable instructions.

> **No second independent provider was added.** RugCheck and the on-chain read
> are the only two sources the code actually uses; inventing a third provider,
> its endpoint, or its schema is out of scope. The conflict-detection abstraction
> (`analytics.detect_authority_conflict`) is unit-tested directly, and the
> remaining provider limitation is documented rather than papered over.

### Caching and freshness
* A **fresh `PASS`** (`RISK_CACHE_TTL_SECONDS`, default 120s) may be reused.
* A non-`PASS` decision is **never** cached as reusable — a transient outage
  cannot pin a token as safe.
* A cached `PASS` older than the TTL is discarded (token state can change
  quickly).
* The cache is bounded (5,000 entries; oldest half evicted).

### What is approximated vs unavailable
* **Implemented:** mint/freeze authority, holder concentration, liquidity (with
  a Jupiter cross-check), provider health (exceptions/failed checks are recorded
  in `failed_checks`, not silently treated as safe).
* **Approximated:** liquidity and concentration depend on the provider's schema;
  a provider that omits a field yields UNKNOWN, not a guess.
* **Not verified:** LP lock/burn status is **not** claimed. The engine does not
  independently verify a pool's LP token, locker, or burn destination, so it
  must not be reported as “verified”.

## 2. The mandatory pre-signing gate (`tx_gate.validate_and_simulate`)

**Every** transaction-presentation path calls `SwapEngine.gate()`:

manual buy/sell · sniper · copy-trade · limit/TP-SL/DCA · multi-wallet bundle ·
web gateway.

The gate runs, in order:

1. Decode the exact Base64 payload (malformed → refuse).
2. Resolve address-lookup-tables (`AltResolver`; fetch/decode failure → refuse).
3. `validate_unsigned_tx` — program + instruction allow-lists, exactly one fee
   transfer to `OWNER_FEE_WALLET` at the exact lamport amount sourced from the
   user, the signer/fee-payer lock, the ALT allow-list, and no unexplained SOL
   outflow.
4. `check_blockhash_freshness`.
5. Fail-closed simulation: RPC error / timeout / on-chain error / missing
   `err` field / missing pre+post balances / negative outflow / outsized SOL
   drain / output-token shortfall → refuse.

The transaction validated is the **exact** transaction presented (rebuilt from
the same payload bytes). A `TxGateError` is a hard stop: no signing link.

## 3. Paper trading (`paper_trading.PaperTradingEngine`)

A deterministic simulator that **cannot sign or broadcast**:

* Its own JSON ledger (separate from the real wallet DB), written atomically
  (temp file + `os.replace`), quarantined if corrupted (never silently trusted).
* Conservative execution: a configurable `latency_ms`, and fee+slippage applied
  against the taker, so a **flat round-trip loses money** (never break-even).
* Explicit failure semantics: a buy/sell with no price is recorded as
  `price_unavailable`; a sell with no position as `no_position`; an overspend as
  `insufficient_paper_balance`.
* Partial fills are modelled **only** when the caller passes `fill_fraction`.
* Realized and unrealized PnL are reported separately; positions with no
  supplied price appear under `unvalued_positions` (never assumed sellable at
  spot). Failed fills and rejected signals appear in the report (no survivorship
  bias).
* Restart-safe: reloading the ledger neither duplicates fills nor corrupts
  balances.
* **Input hardening:** a non-finite price/amount (`NaN`, `±inf`), a negative or
  absurd magnitude (>1e15), or a missing price is refused as
  `price_unavailable` / `invalid_input` — never coerced into a fill. A loaded
  ledger with a non-finite balance/PnL is quarantined, not trusted.
* **Idempotent requests (persistent):** passing the same `dedupe_key` to
  `buy`/`sell` returns the *original* fill instead of executing twice — and this
  holds **across process restarts** because the idempotency records are stored
  inside the ledger. The same key with a *different* payload raises
  `PaperIdempotencyConflict`. See `docs/PAPER_TRADING.md`.
* **Concurrency-safe:** all ledger mutations run under a re-entrancy lock, so
  concurrent identical requests produce exactly one fill and cannot corrupt
  balances.
* Every `report()` carries `mode == "PAPER_ONLY"` so simulated balances/PnL can
  never be mistaken for real funds.

Run it offline via the tests: `python test_core.py` exercises buy→sell,
rejected trades, unavailable price, NaN/inf rejection, dedupe idempotency,
slippage/fee accounting, restart recovery, concurrent updates, and asserts the
module contains no signing/broadcast call.

## 3b. Copy-trading and sniper safeguards

* Both are **notify-only**: they build an unsigned transaction, run the
  mandatory gate, and hand the user a link. They never execute.
* Copy-trading enforces a per-follower **aggregate exposure cap** (default
  `10 × MAX_SINGLE_BUY_SOL`): the cap is **checked and reserved atomically**
  under a lock *before* the transaction is built, so two concurrent replications
  cannot both pass the check. The reservation is **released** if the build or the
  mandatory gate fails, so a rejected buy never consumes budget. Sells reduce the
  tracked exposure. The cap can be lowered by lowering `MAX_SINGLE_BUY_SOL`.
  It is **advisory** — the follower signs externally, so it is not an enforced
  on-chain limit.
* Duplicate detection: the copy monitor de-duplicates on transaction signature
  (bounded seen-set) and never replicates its own handed-out signatures.

## 4. Honest status
* Unit / fixture / offline differential tests pass (`python test_core.py`).
* **No live Devnet end-to-end run has been recorded** in this environment (no
  funded devnet wallet / no Jupiter devnet route — see `docs/DEVNET_TEST.md`).
* No third-party security, financial, or legal audit. The validator checks
  **structure and destinations**, not whether a token is economically safe.
