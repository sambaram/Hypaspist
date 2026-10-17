# tests/fixtures

`jupiter_swap_real.json` is a **sanitized real Jupiter `/swap` response** used by
`test_core.test_jupiter_real_fixture` to exercise the validator against a real
transaction (a SOL→USDC route).

## How it was obtained (read-only, no secrets)
* `GET  https://lite-api.jup.ag/swap/v1/quote` — a route quote.
* `POST https://lite-api.jup.ag/swap/v1/swap` — returns an **unsigned** base64
  `VersionedTransaction` (this is a *request*, not a transaction: nothing is
  signed, submitted, or funded).
* `getAccountInfo` (read-only) to resolve each referenced address-lookup-table.

The `userPublicKey` used is a **throwaway** public key (a fresh random keypair's
pubkey). No private key, seed phrase, or signature is present anywhere in the
fixture.

## Shape
```json
{
  "swapTransaction": "<base64 of the unsigned VersionedTransaction>",
  "_meta": {
    "user_public_key": "<fee payer base58>",
    "owner_fee_wallet": "<OWNER_FEE_WALLET base58>",
    "fee_lamports": 0,
    "gross_lamports": 10000000,
    "input_mint": "<base58>",
    "output_mint": "<base58>",
    "alts": {
      "<ALT account base58>": {
        "owner": "AddressLookupTab1e1111111111111111111111111",
        "addresses": ["<base58>", "..."]
      }
    }
  }
}
```

The `alts` block is **required** for any real swap that references a lookup
table: the validator fails closed on an unresolved ALT, so the test feeds these
captured addresses to `validate_unsigned_tx(..., alt_accounts=...)`.

## What the test asserts
1. the legitimate response **passes** the validator (with ALTs resolved);
2. a copy with an extra `SystemProgram.transfer` is **rejected**;
3. a copy with a Token `Approve` is **rejected**.

If the file is absent the test prints `[SKIP]` and returns (it is **not** counted
as a pass).

## Hygiene
`check_repo.py` skips only the base58 heuristic for `tests/fixtures/*.json`
(those files legitimately contain base58/base64 transaction blobs); the Telegram
token, Fernet, and Bearer patterns still apply. Do not put a real key here.

