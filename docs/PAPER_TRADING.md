# Paper trading (`paper_trading.py`)

> **PAPER ONLY.** Paper-trading state is entirely separate from the real wallet.
> This module never signs, never broadcasts, and holds no key material. A fill is
> a *simulation*; it is **not** proof that a real trade would execute at that
> price.

## Ledger and storage

* One JSON ledger file per engine instance (default `paper_ledger.json`). It is
  **separate** from the real SQLite DB (`database.py`).
* Writes are atomic: a temp file is written, `fsync`-ed, then `os.replace`-d over
  the target. A crash mid-write cannot corrupt the previous ledger.
* A corrupt/unreadable ledger (bad JSON, non-finite balance/PnL, wrong version)
  is **quarantined** to `paper_ledger.json.corrupt-<ts>` and a fresh ledger is
  started. The original is preserved for recovery; the engine exposes
  `recovered_from` so callers can report the recovery state.

### Schema

```jsonc
{
  "version": 1,
  "balance_sol": 9.0,
  "positions": { "<mint>": { "mint", "amount_raw", "cost_sol", "entry_price", "opened_at" } },
  "fills": [ { "ts", "mint", "side", "requested_amount", "filled_amount",
               "fill_fraction", "price", "fee_sol", "slippage_bps", "latency_ms",
               "ok", "note" } ],
  "realized_pnl_sol": 0.0,
  "created_at": 0.0,
  "idempotency": { "<key>": { "fingerprint": "<sha256>", "fill": { ... } } }
}
```

## Persistent idempotency

A caller may pass `dedupe_key="<scope>:<id>"` to `buy`/`sell`. Semantics:

* **Same key + same payload** → the original fill is returned; **no** second
  fill, and balances/positions/fees/PnL are unchanged. This holds **across
  process restarts** because the idempotency records live inside the ledger.
* **Same key + a *different* payload** → :class:`PaperIdempotencyConflict` is
  raised and the ledger is left unchanged (a reused key must not silently return
  a misleading result).
* **Absent key** → dedup is disabled for that call.

### Key validation

:func:`validate_dedupe_key` rejects ``None``-ok but raises ``ValueError`` for a
non-string, an empty/whitespace-padded key, a key containing control characters,
or a key longer than :data:`MAX_DEDUPE_KEY_LEN` (200). The key is only ever used
as a **dict key inside the JSON ledger** — never as a filesystem path — so path
traversal is structurally impossible.

### Scope

The key is opaque to the engine; a caller namespaces it (e.g. `"userA:req-1"`,
`"userB:req-1"`) so unrelated users/operations never collide. The payload
fingerprint binds the key to the **operation** (`op`, `mint`, `price`, amounts),
so the same key with a different request is a conflict, not a duplicate.

### Atomicity & concurrency

* The whole check → mutate → persist sequence runs under a re-entrancy lock, so
  concurrent identical requests (threads or `asyncio` via `run_in_executor`)
  produce **exactly one** fill.
* The idempotency record is written in the **same** atomic ledger write as the
  fill, so a crash cannot persist the fill without its record (or vice-versa).
* Records are bounded (10,000; oldest evicted) so the ledger cannot grow
  unbounded.

### Migration

A ledger written before this feature has **no** `idempotency` key.
`PaperLedger.from_json` defaults it to `{}` — a backward-compatible migration
that preserves balances, positions, fills, and PnL exactly. The version stays
`1`; the new field is optional. A future incompatible change would bump
`PAPER_LEDGER_VERSION` (an unknown version is rejected → quarantined).

## Simulation model

* Configurable `latency_ms` is recorded per fill; fee (`fee_bps`) and slippage
  (`slippage_bps`) are applied against the taker, so a flat round-trip **loses**
  money.
* Non-finite / negative / absurd inputs (`NaN`, `±inf`, `>1e15`) are refused as
  `price_unavailable` / `invalid_input` — never coerced into a fill.
* A buy/sell with no price is `price_unavailable`; a sell with no position is
  `no_position`; an overspend is `insufficient_paper_balance`.
* Partial fills are modelled **only** when the caller passes `fill_fraction`.
* Realized and unrealized PnL are reported separately; positions without a
  supplied price appear under `unvalued_positions` (never assumed sellable at
  spot). Failed fills and rejected signals appear in the report (no survivorship
  bias).
* `report()["mode"] == "PAPER_ONLY"` marks every report as simulated.

## Tests

`python test_core.py` covers: `test_paper_trading`, `test_paper_trading_hardening`
and `test_persistent_idempotency` (restart, concurrency, conflict, malformed
keys, corrupt-ledger quarantine, legacy migration, and "no signing/broadcast").

## Phase 8 additions (live-data paper sniper accounting)

The ledger gained three **backward-compatible** accounting fields (still schema
version `1`; a legacy ledger loads with these defaulted to empty/zero):

* `closed_trades` — one record per exit: `{ts, mint, pnl_sol, fee_sol, closed,
  exit_reason}`. Powers win/loss, win rate, and average win/loss.
* `total_fees_sol` — total simulated fees charged across all fills.
* `peak_balance_sol` — balance high-water mark, for `drawdown_sol()`
  (`peak − balance`).

New read-only accessors: `fills`, `positions`, `closed_trades`,
`total_fees_sol`, `peak_balance_sol`, `drawdown_sol()`, `win_rate()`.

`report()` now additionally returns `total_fees_sol`, `peak_balance_sol`,
`drawdown_sol`, `closed_trades`, `wins`, `losses`, `win_rate`,
`average_win_sol`, and `average_loss_sol`. Fees are still charged **once per
side**; the new fields only *report* them.

These are exercised by `test_paper_sniper_gates_and_accounting` and remain
subject to the same PAPER_ONLY guarantees above. See
`docs/LOCAL_PAPER_SNIPER.md` for the engine that drives this ledger on real
market data.

