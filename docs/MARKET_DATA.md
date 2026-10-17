# Market data (`market_data.py`)

> **Read-only.** This module performs public HTTP `GET`s only. It imports no
> signing or broadcast API and never constructs a transaction. Missing,
> contradictory, or stale data is **never** treated as zero risk or as a
> trustworthy price.

## Providers actually used

| Provider | Endpoint | Key required? | Evidence in this repo |
|---|---|---|---|
| Jupiter Token API v2 | `GET https://lite-api.jup.ag/tokens/v2/search?query=<mint>` | No | Already parsed by `trading.JupiterClient.search_tokens_v2` / `_parse_v2_token` |
| DexScreener | `GET https://api.dexscreener.com/latest/dex/tokens/<mint>` | No | Base already used by `trading.JupiterClient` (`_DEXSCREENER_BASE`) |

Both bases are overridable (`PAPER_SNIPER_DEXSCREENER_BASE`); the Jupiter leg
reuses an injected `trading.JupiterClient` when supplied, otherwise it issues the
documented v2 search request directly.

## Fields consumed (and their limits)

* **Jupiter v2** — `id`, `symbol`, `name`, `decimals`, `usdPrice`, `liquidity`,
  `mcap`/`fdv`, `stats5m.priceChange`, `isVerified` (+ `audit`). No 24h volume,
  no pool address, no pool-creation time.
* **DexScreener** — from the deepest Solana `pairs[]`: `chainId`, `dexId`,
  `pairAddress`, `baseToken.symbol`, `priceUsd`, `liquidity.usd`, `fdv`,
  `volume.h24`/`volume.h1`, `pairCreatedAt` (ms epoch → seconds).

Anything a provider does not expose stays `None`. That is meaningful: `None`
means *unobserved*, never *zero*.

## Data-quality model

Each observation is a `MarketSnapshot` with one of:

| Quality | Meaning |
|---|---|
| `OK` | A finite positive price **and** a liquidity observation were obtained. |
| `DEGRADED` | A price exists, but liquidity is missing **or** the two providers disagree materially (>25% spread → recorded as a structured conflict). |
| `UNKNOWN` | No usable price, or nothing was returned. The sniper will not fill. |

Reason codes: `NO_PRICE`, `NO_LIQUIDITY`, `NO_PROVIDER_DATA`, `PRICE_CONFLICT`,
`LIQUIDITY_CONFLICT`, `MALFORMED_RESPONSE`, `PROVIDER_ERROR`, `DATA_STALE`.

A price conflict is **recorded, never averaged**, and the sniper rejects a
conflicting snapshot rather than picking whichever price looks more profitable.

## Robustness

* Requests retry on timeout, transport error, HTTP 429, and 5xx, with bounded
  attempts (`_MAX_ATTEMPTS = 3`) and **exponential backoff + full jitter**
  (capped at 8 s). A 4xx (other than 429) is treated as definitive "no data"
  and is **not** retried.
* All provider failures are converted to an `UNKNOWN` snapshot — `snapshot()`
  never raises into the pricing path.
* A short-lived cache (≤30 s, and never longer than the staleness window) avoids
  excessive polling; it is bypassed for execution-price lookups.

## What is explicitly NOT claimed

* A provider "quote" is **not** proof a token is sellable. Sellability is
  reported as `UNKNOWN`; this module performs **no** sell test.
* Coverage: Jupiter/DexScreener index pools they know about. This is **not** a
  claim of complete new-token coverage.
* No paid subscriptions or credentials are required to run the local paper
  engine.

## Tests

`python test_core.py` → `test_market_data_adapter` and
`test_market_data_snapshot_never_fabricates` cover valid/malformed responses,
NaN/inf rejection, retry bounds, staleness, conflicts, and the
"no quote → UNKNOWN" guarantee.
