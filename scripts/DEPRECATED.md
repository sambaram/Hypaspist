# Deprecated scripts (non-custodial pivot)

The following operator scripts are **removed / deprecated** as part of the
custodial → non-custodial architectural pivot. They no longer exist in this
repository, and any external copy must NOT be used — they operated on server-held
private keys, which Hypaspist no longer generates, stores, decrypts, or signs
with.

| Script | Status | Reason |
|--------|--------|--------|
| `scripts/export_wallet.py` | **Removed** | Exported a user's decrypted private key/seed. Under the non-custodial model there is no server-held key to export; users own their keys in their external wallet. |
| `scripts/rotate_keys.py` | **Removed** | Rotated the at-rest wallet-encryption key over stored wallet secrets. No encrypted private keys are stored any more, so there is nothing to rotate. (Its modern replacement rotates `BACKUP_KEY` for admin DB backups — see `scripts/rotate_keys.py`.) |

## What replaced them

* **Wallet onboarding** → the `/wallet <public_address>` handshake in `bot.py`,
  which records a *public* address only (`database.link_wallet`).
* **Key custody** → the user's own wallet (Phantom/Solflare deep link on mobile,
  Solana Wallet Adapter in the browser via `web_sync.py`).
* **Signing** → `trading.SwapEngine.buy` / `sell` now build **unsigned**
  `VersionedTransaction`s and return a Base64 payload (`trading.UnsignedSwap`).
