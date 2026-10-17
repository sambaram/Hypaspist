# Non-custodial boundary (verified)

> This document states what HypaspistBot **actually does today**, verified by
> reading the code. It is **not** a third-party audit and makes no absolute
> safety claims.

## What "non-custodial" means here

The bot **never** generates, receives, stores, decrypts, or transmits a private
key or seed phrase. There is no wallet material to protect, so there is no
encryption-at-rest of wallet material. Every transaction it produces is
**unsigned**; the user signs and submits it in their own wallet.

## Capability classification

| Capability | Status | Evidence |
|---|---|---|
| 1. Read-only public-chain data | **Present** | `wallet.ChainClient` (`get_sol_balance`, `get_token_holdings`, `get_token_balance`, `simulate_transaction`); `trading.JupiterClient`; `analytics.RiskEngine` |
| 2. Unsigned transaction construction | **Present** | `trading.SwapEngine.buy/sell` → `UnsignedSwap` (Base64) |
| 3. Presentation for external signing | **Present** | `wallet_link` deep links; `web_sync` `/sign/{nonce}` nonce-gated page |
| 4. Transaction signing | **ABSENT** | No `Keypair`, `.sign(`, `sign_transaction` in production; `Keypair` appears only in `test_core.py` |
| 5. Submission / broadcasting | **ABSENT** | No `send_transaction` / `send_raw_transaction` / `sendBundle` anywhere in production |
| 6. Wallet custody / secret storage | **ABSENT** | `users` table has no private-key/ciphertext column; `wallet.py` is public-address only |
| 7. Paper-only simulation | **Present** | `paper_trading.PaperTradingEngine` (isolated JSON ledger) |

## What the bot stores, and what it never requests

**Stores:** Telegram ids, external **public** wallet addresses (linked via a
`/wallet <public address>` handshake), per-user slippage, copy-trade targets,
referral logs, trade logs, hashed single-session web tokens, and nonces.
`OWNER_FEE_WALLET` and `BACKUP_KEY` are configuration (the latter only for
encrypted DB backups/exports).

**Never requests:** private keys, seed phrases, mnemonics, keystore files, or any
browser/extension secret. The `/wallet` prompt explicitly says so, and
`config.py` rejects a private-key-looking `OWNER_FEE_WALLET`.

## Wallet-interaction surfaces

| Surface | Input | Secret material accessible? |
|---|---|---|
| `/wallet <addr>` (`bot.py`) | public address, validated by `Pubkey.from_string` | No |
| `/wallets` matrix (`bot.py`) | none (reads stored addresses) | No |
| Web `/api/*` (`web_sync.py`) | Bearer token (hashed); mint/sol/percent/slippage | No |
| Web `/sign/{nonce}` | one-time identity code | No (returns unsigned tx + summary) |
| Web `/sign/{nonce}/result` | client-submitted signature string (base58, ≤88 chars) | No — recorded once, never treated as proof; `verified_on_chain: false` |
| Copy-trade target (`copy_trade.py`) | public wallet address | No |

## Unsigned vs. simulated vs. executed

* **Unsigned** — a `VersionedTransaction` (Base64) the bot built but did **not**
  sign. The user's wallet may sign and submit it.
* **Simulated** — an RPC `simulateTransaction` result used only as one
  fail-closed signal; it is **not** execution.
* **Executed** — a transaction that landed on-chain. **The bot never observes
  or claims this itself.** `/sign/{nonce}/result` records a client-supplied
  signature string and explicitly returns `verified_on_chain: false`; on-chain
  confirmation is a separate read the caller must perform.

## Fee disclosure

The 1% fee is an explicit `system_program.transfer` to `OWNER_FEE_WALLET`
appended inside the same transaction (`trading.build_fee_transfers`). It is
validated by `tx_validator` (exactly one fee transfer, exact amount, user-sourced,
writable destination) and shown to the user in the pre-signing summary. It is
**not hidden**.

## What is NOT claimed

* No third-party security/financial/legal audit.
* No live Devnet end-to-end verification in this environment.
* The validator checks **structure and destinations**, not token economic safety.
* Copy-trade exposure caps are **advisory** (the user signs externally).
