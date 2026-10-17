# Hypaspist — Go-Live Checklist

> **Status:** NOT production-ready. Hypaspist is a non-custodial tool that builds
> **unsigned** transactions for users to sign in their own wallets. It has NOT
> been through a security audit, financial review, or legal review. Treat every
> deployment as an experiment until each box below is ticked **and signed off by
> a human**.

## 1. Legal & compliance
- [ ] **Legal review completed** by counsel for every jurisdiction you serve
      (Terms & Risk text in `terms.py`, `TERMS_VERSION` bumped).
- [ ] Confirm the **non-custodial model**: you never hold, accept, or transmit
      private keys / seed phrases. If this is ever violated, STOP.
- [ ] Fee collection / money-transmission licensing assessed (you collect a 1%
      fee to `OWNER_FEE_WALLET`).
- [ ] Data-protection review of what you store (Telegram ids, public addresses,
      trade logs, agreements) and a retention policy.
- [ ] Sanctions / geo screening decision recorded (the bot only has an 18+ /
      jurisdiction self-attestation checkbox — not real screening).

## 2. Secrets & key management
- [ ] All secrets rotated from any dev/example values.
- [ ] `BACKUP_KEY` generated and stored in a password manager; `BACKUP_KEY_OLD`
      set only during an active rotation.
- [ ] `.env` is git-ignored and absent from the built image (`.dockerignore`).
- [ ] Admin DB export verified to **refuse** when `BACKUP_KEY` is unset.

## 3. Devnet soak test (minimum 7 days)
- [ ] Run on `NETWORK=devnet` with a throwaway `OWNER_FEE_WALLET` for 7 days.
- [ ] Exercise: `/start` + Terms gate, `/wallet` link, buy/sell sign handshake,
      copy-trade, limit/TP-SL/DCA, sniper, referral, `/web` Bearer auth, `/health`.
- [ ] Confirm the **tx validator** never rejects a legitimate tx and that a
      deliberately tampered tx IS rejected (send yourself a test case).
- [ ] Confirm backups are produced every `BACKUP_INTERVAL_HOURS` and pruned to
      `BACKUP_KEEP`.

## 4. Mainnet dry run (small value)
- [ ] `NETWORK=mainnet` **and** `MAINNET_ACK=yes` explicitly set.
- [ ] First mainnet trade is **≤ 0.05 SOL** total.
- [ ] Verify the 1% fee lands in `OWNER_FEE_WALLET` in the same transaction.
- [ ] Verify `MAX_SINGLE_BUY_SOL` warning-threshold confirmation appears.

## 5. Backup & restore drill
- [ ] `python scripts/restore_db.py --out /tmp/restored.db` succeeds.
- [ ] Row counts in the restored DB match the live DB.
- [ ] `python scripts/rotate_keys.py` (dry-run) then `--apply` verified.
- [ ] Backups stored on a **separate volume / host** from the live DB.

## 6. Monitoring & incident response
- [ ] `/health` wired to an external uptime monitor (DB / RPC / queue checks).
- [ ] Admin Telegram alerts verified for: repeated task failures, backup failure,
      validator self-rejection.
- [ ] Incident plan documented: who is paged, how to engage the global pause
      (`/admin` → Emergency Pause), how to restore from backup.
- [ ] Kill switch verified to halt new unsigned-tx building across Telegram,
      sniper, copy-trade, limit orders, and the web gateway.

## 7. Deployment hygiene
- [ ] Container runs as **non-root** with the DB/backups on a mounted volume.
- [ ] `WEB_ENABLED=false` unless a TLS reverse proxy fronts the gateway
      (`WEB_BEHIND_TLS=yes` + non-loopback `WEB_HOST`).
- [ ] Rate limits (`RATE_LIMIT_*`, `WEB_RATE_LIMIT_PER_MIN`) tuned and tested.
- [ ] `python test_core.py` and `python check_repo.py` both pass on the release
      commit.

## Known limitations (do not tick these away — design constraints)
- The rate limiter is **in-memory / per-process**; a multi-instance deploy needs
  Redis or similar.
- There is **no** Rust/`hypaspist-quic-core` TPU-direct path in this repository;
  the bot never signs or broadcasts, so no such path can exist.
- `?token=` web auth was removed; older dashboards must send `Authorization:
  Bearer`.
- The tx validator checks structure and destinations, not whether a token is
  economically safe (that remains a user judgement).
