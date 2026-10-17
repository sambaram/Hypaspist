# Devnet manual test — non-custodial signing flow

> Hypaspist is **not production-ready**. This is a devnet-only, manual test of the
> signing handshake. It never signs or broadcasts server-side; you sign in your
> own Phantom devnet wallet.

## Test taxonomy (read this first)

Hypaspist tests fall into three clearly-separated classes — never conflate them:

| Class | What it is | Examples | Network |
|---|---|---|---|
| **Offline unit/regression** | Pure/offline logic, mocked providers & RPC | `python test_core.py` | none |
| **Synthetic integration** | Builds a mock transaction and runs the *real* validator (no RPC) | `scripts/devnet_e2e.py --mode synthetic` | none |
| **Live Devnet** | Real RPC + a funded disposable devnet wallet | `scripts/devnet_e2e.py --mode jupiter` | devnet |

**Status in this environment:** the first two classes **PASS**; the **live
Devnet** class has **NOT RUN** (see the limitation note under 1b). No live result
is claimed.

## What you need
- Python 3.11+ and the repo installed (`pip install -r requirements.txt`).
- A **devnet** RPC/WS endpoint (Helius/QuickNode devnet, or a public devnet RPC).
- Phantom (mobile or browser) switched to **Devnet**.
- `.env` with: `TELEGRAM_BOT_TOKEN`, `SOLANA_RPC_URL`, `SOLANA_WSS_URL`,
  `OWNER_FEE_WALLET` (a devnet public address you control), `NETWORK=devnet`.
  `MAINNET_ACK` must be **unset/no** — mainnet is refused.

## Step 1 — harness (`scripts/devnet_e2e.py`) has two modes

The harness is split into **two accurately-named checks**. Both keep every
transaction **unsigned** and never broadcast.

### 1a. `synthetic` — validator-policy check (offline, default)
```powershell
$env:NETWORK="devnet"
python scripts/devnet_e2e.py --mode synthetic --pubkey <DEVNET_PUBKEY> --sol 0.001
```
Builds a **mock** swap-shaped transaction whose user-sourced SOL transfers go
**only** to the two destinations the validator permits: the wallet's own
**wrapped-SOL ATA** (the swap input) and `OWNER_FEE_WALLET` (the 1% fee). It then
runs the real validator. It also asserts the negative control: a transfer to an
**arbitrary** address is rejected. This tests the validator's *policy*; it is
**not** a real swap and never sends SOL to an arbitrary address.

Expected:
```
synthetic policy check: mock swap-shaped tx (WSOL-ATA input + owner fee)
  [OK] validator accepted the policy-compliant mock
  [OK] validator rejected an arbitrary-destination transfer (expected)
```

### 1b. `jupiter` — genuine Jupiter swap integration (needs a funded wallet)
```powershell
python scripts/devnet_e2e.py --mode jupiter --pubkey <DEVNET_PUBKEY> --mint <TOKEN_MINT> --sol 0.001
```
Builds an **unsigned** swap through the real engine (`SwapEngine.buy`:
quote → Jupiter `/swap` → append 1% fee) and runs the same validator +
fail-closed simulation gates.

> **Limitation (reported, never faked):** Jupiter's public aggregator serves
> **mainnet** liquidity — there is no devnet Jupiter route. Against a devnet RPC
> the *quote* can still succeed (mainnet route), but a devnet simulation of a
> mainnet route will not confirm; the harness prints `[LIMIT] …` and exits
> non-zero. With an unfunded wallet the engine's balance guard reports
> `[LIMIT] Jupiter flow unavailable: Insufficient SOL …`. Both are honest
> limitations, not passes.

### Manual signing proof (optional)
To exercise the full handshake you sign in Phantom, use the Telegram flow in
Step 2 — the harness does not wait for or broadcast a signature.


## Step 2 — full Telegram flow
1. Fund your Phantom devnet wallet with devnet SOL (Solana faucet).
2. `python bot.py`, open the bot in Telegram, `/start`, accept the Terms.
3. `/wallet <YOUR_DEVNET_PUBKEY>` to link the public address.
4. `/buy <a devnet token mint> 0.001` (or the quick-buy buttons).
5. The bot validates + simulates the **exact bytes** and shows the summary + a
   **nonce-only** signing link. Tap **Sign with Phantom**.
6. Phantom opens, shows the transaction preview, you approve; Phantom broadcasts.
7. The bot records the trade as `pending` and reconciles later.

## Signing handshake — protocol choice & limits

**Choice: the official Phantom/Solflare deeplink protocol, via a server-side
nonce-gated resolver.** The bot's Telegram message carries a link to
`GET /sign/{nonce}` (plus a one-time **identity code** shown only in the chat).
The resolver:

1. requires the one-time identity code (possession of the URL is *not* enough),
2. re-reads the stored tx bytes and **recomputes `sha256(tx_bytes)`**, refusing
   on mismatch,
3. returns only the unsigned transaction + a human-readable summary,
4. never returns a key, and never signs or submits.

The page then hands the unsigned transaction to the wallet via the **documented
Phantom/Solflare `signAndSendTransaction` universal link** — the wallet shows its
own preview and the *user* approves and broadcasts. `POST /sign/{nonce}/result`
only **records** the signature the wallet reports; the bot reads chain state to
confirm and never submits anything itself.

## What `GET /sign/{nonce}` serves

It serves **JSON**, not HTML and not a deeplink redirect:
`{"ok": true, "data": {"nonce", "tx_b64", "tx_sha256", "expires_at", "summary"}}`
— the unsigned transaction plus an advisory summary, and **never** a key. The
*client* (the Telegram button, or a small page the operator hosts) takes `tx_b64`
and builds the Phantom/Solflare `signAndSendTransaction` deeplink itself; the bot
does not host a signing UI. `/sign/{nonce}/result` returns
`{"ok": true, "data": {"recorded": true}}`.

Every response from `/sign/{nonce}` and `/sign/{nonce}/result` carries hardening
headers:

| Header | Value |
|--------|-------|
| `Content-Security-Policy` | `default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` |
| `X-Frame-Options` | `DENY` |
| `Cache-Control` | `no-store` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` |

`test_sign_route` asserts these headers are present.

**Limits (documented honestly):**
- The `/sign/{nonce}` resolver is served by `web_sync` and is **disabled unless
  `WEB_ENABLED=true`**; it binds to loopback unless `WEB_BEHIND_TLS=yes` (the
  same rule as the rest of the gateway). When the gateway is off, the bot falls
  back to the plain Base64 payload so a desktop wallet can sign it.
- The one-time identity code is 8 digits; it is short-lived (55 s) and rate
  limited per IP **and** per nonce, but it is a *shared-secret convenience*, not
  a cryptographic proof of Telegram identity (that would need Telegram
  `initData`/Login Widget). Treat it as defence-in-depth, not authentication.
- The signature-recording endpoint trusts the client-supplied signature string;
  confirmation is the caller's job (read chain state). The bot never verifies by
  submitting.
- The rate limiters are in-memory / per-process.

## Which checks need independent on-chain verification

The pre-signing checks (validator + simulation) are **advisory and RPC-trusted**.
Treat these as requiring independent confirmation before believing a trade
happened:

1. **The transaction actually landed** — `/sign/{nonce}/result` only *records* a
   client-supplied signature; it is **not** proof of an on-chain transaction.
   Confirm by reading `getTransaction(signature)` on a trusted RPC.
2. **The output-token balance delta** — the simulation's `min_out` check reads
   RPC-provided `accounts`/`preTokenBalances`. Confirm the delivered amount from
   chain state (or the wallet) after the fact.
3. **Address-lookup-table contents** — the validator verifies the ALT account's
   *owner* is the Address Lookup Table program, but the address list itself is
   RPC-provided. A malicious RPC could still lie about the addresses.
4. **The fee transfer** — the validator checks exactly one fee transfer to
   `OWNER_FEE_WALLET` at the exact lamport amount, but confirmation is the
   on-chain check in "What to verify on Solscan" below.

`scripts/devnet_e2e.py` performs (1) and (4) on-chain after you sign.

## What to verify on Solscan (devnet)
Open the signature on `https://solscan.io` (switch to **Devnet**):

- **Exactly one** `system_program.transfer` to `OWNER_FEE_WALLET`.
- The fee amount equals the **1% fee shown in the summary** (lamport-exact:
  `fee + trade == gross`).
- The fee source is **your** pubkey (the fee payer / only signer).
- The only signer is your wallet (no server key, no extra signer).
- The transaction was broadcast by **your** wallet (the signature is yours).
- Amounts (SOL in, token out, min-out) match the on-screen summary.

## Failure drills (do these too)
- **Tamper**: change one byte of the Base64 payload before signing → the wallet
  shows a different transaction; the bot's nonce hash no longer matches → the
  signing page refuses (`Transaction bytes do not match the nonce`).
- **Reuse**: try the same signing link twice → the second use is rejected
  (`already been used`).
- **Wrong user**: open someone else's signing link → rejected
  (`belongs to a different user`).
- **Expiry**: wait > 55s, then open the link → rejected (`expired; rebuild`).
- **RPC down**: point `SOLANA_RPC_URL` at a dead host → the buy is **blocked**
  (fail-closed simulation) with a retry message; no signing link is issued.
