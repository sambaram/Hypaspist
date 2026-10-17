# Known Errors, Root Causes & Resolutions

Operator-facing triage log for production incidents. Every entry names the exact
symptom, the *root cause in this codebase* (with file anchors), and the
resolution that is now enforced by code **and** by an offline regression test.
Nothing here is a workaround: a resolution is only recorded once the failing
path can no longer be constructed.

---

## E-001 — `Fee destination (OWNER_FEE_WALLET) is not a writable static account (rc=4)`

### Symptom

A swap is rejected on-chain / by the validator with:

```
Transaction simulation failed: Error processing Instruction N:
custom program error: 0x4   (or)  rc=4
validator rejected: Fee destination (OWNER_FEE_WALLET) is not a writable static account
```

The user sees a failed /buy, /sell, quick-buy or auto-TP-SL execution even
though the same wallet traded successfully moments earlier.

### Root cause

The Solana runtime requires every account **credited** by
`system_program.transfer` to be **writable**. Our 1% fee transfer
(`trading.build_fee_transfer_instruction`) *does* set `is_writable=True` on the
`AccountMeta` — but a v0 `MessageV0` assigns **one fixed privilege per account
key**, derived from its `MessageHeader` block layout. A key that already appears
in the inbound (Jupiter-compiled) message as **readonly** cannot be referenced as
writable by our appended instruction.

Jupiter shares accounts across routes, and `OWNER_FEE_WALLET` is a regular wallet
that can legitimately appear as a readonly route participant. When that happens:

1. `_AccountKeyTable.__init__` (`trading.py`) copies the inbound header verbatim.
2. `_AccountKeyTable.index_of` correctly **refuses** to reuse a readonly slot for
   a writable account and raises `TradeError`.
3. The caller falls through to the `decompile_message` -> `MessageV0.try_compile`
   **fallback**. `try_compile` *usually* upgrades the privilege and re-partitions
   the header — but when the key is deduplicated through an address-lookup-table,
   or the ALT contents were only partially resolved, the recomputed header can
   still place the fee destination in the readonly block. The transaction is then
   serialized and handed to the user, who signs a transaction that **cannot
   succeed**.

So the bug is not a missing `is_writable=True`; it is that the requirement was
enforced only by **rejection** (raise -> fallback) and never by **repair**, and
the fallback had no pre-flight proof.

### Resolution (fail-safe, not fail-open)

Three layers now make the invalid transaction *unconstructable*:

1. **Canonical builder.** `trading._owner_fee_meta()` is the single place that
   mints the fee-destination `AccountMeta`, always with
   `is_signer=False, is_writable=True`. Every fee path funnels through it, so a
   future refactor cannot emit a readonly fee destination.

2. **In-place header promotion.** `_AccountKeyTable` records
   `writable_promotions`; `_is_writable` treats a promoted key as writable and
   `to_message` recomputes the header
   (`num_readonly_unsigned_accounts = len(keys) - writable_unsigned_end`) and
   **remaps every existing compiled instruction index**. The readonly -> writable
   transition is now *repaired* deterministically in place instead of relying on
   the fallback.

3. **Pre-flight proof on the fallback.** Before `append_fee_transfers_unsigned`
   returns, `_assert_fee_destination_writable` decodes the **emitted** message and
   independently proves the fee destination is a static, writable account. If it
   is not, we raise `TradeError` and the UI surfaces a controlled error — we never
   hand out a payload the user would pay fees on and watch revert.

`tx_validator._check_fee_destination_writable` keeps its own independent check as
defence-in-depth: it is the gate that would have caught this on the simulated
path, and it must never be relaxed.

### Regression tests

* `test_core.py::test_fee_destination_is_writable` — the builder's `AccountMeta`
  is `(is_signer=False, is_writable=True)`.
* `test_core.py::test_fee_append_promotes_readonly_destination` — a message whose
  fee destination sits in the readonly block yields a writable destination in the
  emitted transaction (promotion, not rejection).
* `test_core.py::test_validator_rejects_readonly_fee_destination` (pre-existing)
  — the negative control: a hand-forged readonly fee destination is rejected.
* `scripts/devnet_e2e.py --mode synthetic` — the policy harness now runs this
  against a real validator policy (read-only when a public RPC URL is present,
  offline policy check otherwise).

---

## E-002 — a slow or 429-throttled RPC freezes a Telegram command

### Symptom

A user taps **Refresh** (or `/wallet`, `/positions`, `/balance`) and the loading
spinner never clears; other users' commands queue behind it. Logs show a hung
`getBalance` / `getTokenAccountsByOwner`.

### Root cause

Solana RPC transports (aiohttp / solana-py) have no interactive ceiling. A
throttled provider (HTTP 429) or a half-open socket can hold the await open
indefinitely, and the handler's `await` blocks that update's task.

### Resolution

Every interactive RPC call is wrapped in `bot._rpc_guard`, a hard
`RPC_UI_TIMEOUT_SECONDS = 4.0` ceiling (inside the required 3–4s band) returning
`(None, False)` on timeout / `RpcUnavailableError` / transport error. The caller
then renders **cached DB state** with a non-intrusive
`⚠️ Freshness warning — cached data` line (`bot.FRESHNESS_WARNING_PREFIX`)
instead of hanging or fabricating a zero. Background workers keep their own, more
patient timeouts.

### Regression tests

* `tests/test_commands.py::test_rpc_guard_timeout_and_error`
* `tests/test_commands.py::test_interactive_rpc_timeout_is_bounded` (asserts the
  3–4s ceiling)
* `tests/test_commands.py::test_wallet_hub_degrades_on_slow_rpc`
* `tests/test_commands.py::test_freshness_warning_is_non_intrusive`

---

## E-003 — a duplicated button tap spams the chat with copies of the card

### Symptom

Tapping a button twice (or tapping a button that would render identical text)
posts a second copy of the card, or raises `telegram.error.BadRequest: Message is
not modified` into the logs.

### Root cause

`query.message.reply_text` always creates a new message, so a rapid double-tap
produced two cards with two live keyboards.

### Resolution

All button handlers go through `bot._edit_card`, which (a) answers the callback
immediately so the spinner clears before any slow work, (b) edits the existing
message in place, (c) treats `MessageNotModified` as a successful no-op
(`_is_not_modified`), and (d) only falls back to a fresh send when the edit
failed for a *real* reason — so navigation never silently dead-ends.

### Regression test

* `tests/test_commands.py::test_edit_card_in_place_and_noop`

---

## E-004 — an SPL-token fee destination would need the same writable guarantee

### Symptom

Routing a fee in an SPL token (rather than native SOL) fails with an invalid
account error at instruction level.

### Root cause / status

`trading` deliberately implements **only** the native-SOL fee transfer
(`build_fee_transfer_instruction`); there is no SPL-token fee path in the
codebase, so this class of bug cannot occur today. If an SPL fee path is ever
added it MUST use `solders.token.instructions.transfer` — which already emits
`is_writable=True` for the destination ATA — and MUST be covered by an
`_owner_fee_meta`-equivalent helper. Recorded here so the invariant is explicit
rather than folklore.
