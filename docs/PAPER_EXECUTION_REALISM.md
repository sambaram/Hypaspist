# Paper execution realism audit

> **PAPER_ONLY.** Simulated fills only. This document audits what the paper
> ledger actually models. It is **not** a claim that paper results predict real
> execution, and **not** a profitability claim.

## Entry price selection (`paper_sniper._simulate_entry`)

* The signal time is `cand.detected_at`; the modelled execution time is
  `signal_time + latency_ms/1000`.
* The entry fill uses the first **usable** snapshot at or after that time
  (`snapshot(use_cache=False, now=max(now, exec_time))`). It is **never** the
  pre-signal price and never a future price (no look-ahead).
* If no usable price exists then, the order is recorded **UNFILLED**
  (`REJ_NO_PRICE`), never fabricated.

## Exit price selection (`manage_positions`, `_exit_reason`)

* Exits require a **later, fresh** observation. Missing / stale / UNKNOWN prices
  leave the position **open** and log it — a position is never assumed sellable
  at a displayed spot price.
* Exit reasons: `MAX_HOLD`, `TAKE_PROFIT`, `STOP_LOSS`.
* Every exit is logged with `sellability=UNKNOWN` (a provider quote is not a
  verified sell test).

## Fees and slippage (`paper_trading._penalised`, `buy`, `sell`)

* **Slippage** works against the taker: buys fill at `price·(1+slippage_bps)`,
  sells at `price·(1−slippage_bps)`.
* **Fee** is charged **once per side**, explicitly: `fee = notional·fee_bps`.
* A prior version folded `fee_bps + slippage_bps` into the price *and* charged
  the fee, double-counting the fee. This was corrected so the model matches its
  documentation ("fees charged once per side").

## Latency

* `latency_ms` models the delay between signal and modelled execution; it is
  stored on each fill (`latency_ms`) and reported.
* **Discovery-to-price latency** is measured live (wall-clock gap between
  `detected_at` and the snapshot's `fetched_at`) and written to the
  observations JSONL and the durable report.

## Missed fills / balance accounting

* A buy fails explicitly (`ok=False`) on: unavailable/non-finite price, invalid
  spend, zero amount, insufficient paper balance, or fee ≥ spend. Failures are
  persisted and counted (no survivorship bias).
* A sell fails explicitly on: no position, unavailable price, or zero amount.
* Balance: buys subtract `spend`; sells add `net = proceeds − fee`. Realized PnL
  is `net − cost_removed` (average-cost basis). Peak balance and drawdown are
  tracked.

## What is NOT modelled (honest limitations)

* **Not every detected token can be bought or sold.** Liquidity, sellability,
  routing, and MEV/sandwich effects are *not* simulated; the strategy only
  requires a provider price + liquidity floor.
* **No on-chain fee/rent/priority-fee modelling** beyond the flat `fee_bps`.
* **No partial fills, queue position, or block-space contention.**
* **Provider price ≠ executable price.** Paper results therefore **cannot** be
  assumed to predict real execution, positively or negatively.
