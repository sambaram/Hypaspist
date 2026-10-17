# Transaction security: gate boundaries and path inventory

> The bot is **non-custodial and unsigned-only**. It never signs and never
> broadcasts. Every path that can hand a user a transaction goes through the
> single mandatory gate below.

## The mandatory gate (`tx_gate.validate_and_simulate`)

`SwapEngine.gate(unsigned)` runs, in order:

1. Decode the exact Base64 payload → `VersionedTransaction` (malformed → refuse).
2. Resolve address-lookup-tables via `AltResolver` (fetch/decode failure →
   refuse). A legacy message has no lookups.
3. `tx_validator.validate_unsigned_tx`:
   * program allow-list (program ids must come from **static** keys),
   * Token/Token-2022 instruction allow-list (transfer/sync-native only;
     Approve/SetAuthority/Burn/MintTo/Revoke/CloseAccount rejected),
   * System program: plain SOL transfer only,
   * ALT allow-list + **resolved** account list,
   * signer / fee-payer lock (only the user may be a required signer; no extra
     signer flags),
   * exactly one fee transfer to `OWNER_FEE_WALLET` at the exact lamport amount,
     sourced from the user, to a **writable** destination,
   * no unexplained SOL outflow from the user.
4. `check_blockhash_freshness`.
5. `run_simulation_gate` — **fail-closed**: RPC error / timeout / connection
   failure / on-chain `err` / missing `err` field / missing fee-payer pre+post
   balances / negative outflow / outsized SOL drain / missing or short
   output-token delivery → refuse.

The transaction validated is the **exact** transaction presented (the gate
re-derives it from the same payload bytes). A raised `TxGateError` is a hard
stop: no signing link is issued.

**Simulation is one signal, not proof of safety.** It cannot authorize a
transaction when a structural check fails, and it does not prove economic safety
or future execution success.

## Transaction-path inventory

| Entry point | Source | Gate applied | ALT | Blockhash | Simulation | Sign | Broadcast |
|---|---|---|---|---|---|---|---|
| `bot.py::_present_sign_request` (manual buy/sell) | `SwapEngine.buy/sell` | **Yes** (`engine.gate`) | resolved | freshness checked | fail-closed | user's wallet | user's wallet |
| `sniper.py::_enqueue_snipe` | `engine.buy` | **Yes** (`engine.gate`) | resolved | yes | fail-closed | user | user |
| `copy_trade.py::_execute_replication` | `engine.buy/sell` | **Yes** (`engine.gate`) | resolved | yes | fail-closed | user | user |
| `advanced_trading.py::_execute` (limit/TP-SL/DCA) | `engine.buy/sell` | **Yes** (`engine.gate`) | resolved | yes | fail-closed | user | user |
| `multi_wallet.py::bundle_buy/bundle_sell` | `engine.buy/sell` | **Yes** (`engine.gate`) | resolved | yes | fail-closed | user | user |
| `web_sync.py::_buy/_sell` | `engine.buy/sell` | **Yes** (`engine.gate`) | resolved | yes | fail-closed | wallet adapter | user |

A regression test (`test_gate_is_mandatory_on_all_paths`) asserts each of these
source files still contains the mandatory gate call, so a bypass cannot silently
return.

## Failure paths (mocked-RPC tests)

`test_gate_rpc_failure_paths` (MOCKED RPC — not a live Devnet test) asserts the
gate **fails closed** on: on-chain error, timeout, connection failure, rate
limit, malformed response, missing balances, negative outflow, missing output
delivery, and a `None` result.

## ALT handling

* Lookup contents are resolved and the **owner must be the Address Lookup Table
  program** — otherwise the data is untrusted and the gate fails closed.
* `decompile_message` accepts the resolved ALT contents and resolves ALT-region
  indices exactly; without them it fails closed (never guesses).
* The resolver is the **only** place ALT contents are trusted. What it does
  *not* establish: that the returned address list is the true on-chain contents
  or that the table is active (RPC could lie). Hence the simulation gate and the
  documented need for post-hoc on-chain confirmation.

## What is NOT claimed

* No signing or broadcast method exists in production code (verified by grep and
  asserted in tests).
* The current Jupiter route is **not** claimed live-compatible — no live Devnet
  integration test has been run in this environment (`docs/DEVNET_TEST.md`).
* LP lock/burn, holder distribution and authority renunciation are not claimed
  "verified" beyond what `analytics.py` actually checks.
