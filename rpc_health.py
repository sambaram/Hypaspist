"""
rpc_health.py
=============
Read-only Solana RPC **health / cluster-verification** check.

Why this exists
---------------
A configured RPC endpoint can:
  * be unreachable (transient network failure),
  * answer HTTP 200 while pointing at a *different cluster* than intended
    (e.g. ``NETWORK=devnet`` paired with a mainnet endpoint), or
  * point at the intended cluster.

An HTTP 200 response is **not** proof of the intended cluster. We therefore ask
the endpoint for its genesis hash (``getGenesisHash``) and compare it against
the expected hash for the configured network
(:data:`config.CLUSTER_GENESIS_HASHES`).

Classification
--------------
* ``healthy``      — reachable **and** the genesis hash matches the configured
                     network's expected hash.
* ``misconfigured``— reachable, but the genesis hash does **not** match (the
                     endpoint is a different cluster than configured). This is a
                     configuration error, not a transient one.
* ``unavailable``  — no usable response (timeout, transport error, HTTP error,
                     malformed body, or the method is unsupported).

Hard guarantees
---------------
* **Read-only.** Only ``getGenesisHash`` is sent. No transaction is built, signed,
  or broadcast; no wallet or key material is touched.
* Never prints the full RPC URL or any token: :func:`redact_rpc_url` keeps only
  the host.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Any, Final

import aiohttp

from config import CLUSTER_GENESIS_HASHES, detect_network_mismatch, expected_genesis_for

log = logging.getLogger(__name__)

#: Health verdicts (stable, machine-readable).
HEALTH_HEALTHY: Final[str] = "healthy"
HEALTH_MISCONFIGURED: Final[str] = "misconfigured"
HEALTH_UNAVAILABLE: Final[str] = "unavailable"


def redact_rpc_url(url: str) -> str:
    """Return only the host of an RPC URL (drops scheme, path, query, token).

    ``https://host/?api-key=SECRET`` -> ``host``. Never returns credentials.
    """
    if not url:
        return ""
    without_scheme = url.split("://", 1)[-1]
    return without_scheme.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]


@dataclass(slots=True)
class RpcHealth:
    """Result of a read-only genesis/cluster check."""

    status: str
    network: str
    host: str
    expected_genesis: str | None = None
    observed_genesis: str | None = None
    detail: str = ""

    @property
    def is_healthy(self) -> bool:
        return self.status == HEALTH_HEALTHY

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "network": self.network,
            "host": self.host,
            "expected_genesis": self.expected_genesis,
            "observed_genesis": self.observed_genesis,
            "detail": self.detail,
        }


async def check_rpc_cluster(
    rpc_url: str,
    *,
    network: str,
    session: aiohttp.ClientSession | None = None,
    timeout: float = 10.0,
) -> RpcHealth:
    """Return an :class:`RpcHealth` verdict for ``rpc_url`` (read-only).

    Never raises: every failure is classified as ``unavailable`` with a short
    reason. The RPC URL is redacted to its host in the result.
    """
    host = redact_rpc_url(rpc_url)
    expected = expected_genesis_for(network)
    if not rpc_url:
        return RpcHealth(HEALTH_UNAVAILABLE, network, host, expected, None,
                         "no RPC URL configured")

    own_session = session is None or session.closed
    sess = session
    try:
        if sess is None or sess.closed:
            sess = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=timeout, connect=5)
            )
        body = {"jsonrpc": "2.0", "id": 1, "method": "getGenesisHash", "params": []}
        async with sess.post(rpc_url, json=body) as resp:
            if resp.status >= 400:
                return RpcHealth(HEALTH_UNAVAILABLE, network, host, expected, None,
                                 f"HTTP {resp.status}")
            data = await resp.json(content_type=None)
    except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
        return RpcHealth(HEALTH_UNAVAILABLE, network, host, expected, None,
                         f"transport error: {type(exc).__name__}")
    except Exception as exc:  # noqa: BLE001 - never raise into the status path
        return RpcHealth(HEALTH_UNAVAILABLE, network, host, expected, None,
                         f"error: {type(exc).__name__}")
    finally:
        if own_session and sess is not None and not sess.closed:
            await sess.close()

    if not isinstance(data, dict):
        return RpcHealth(HEALTH_UNAVAILABLE, network, host, expected, None,
                         "malformed JSON-RPC response")
    if data.get("error"):
        # e.g. a method the endpoint does not support.
        return RpcHealth(HEALTH_UNAVAILABLE, network, host, expected, None,
                         "RPC error from getGenesisHash")
    observed = data.get("result")
    if not isinstance(observed, str) or not observed:
        return RpcHealth(HEALTH_UNAVAILABLE, network, host, expected, None,
                         "no genesis hash returned")

    if expected is None:
        # Unknown network: we cannot assert a mismatch, so report it plainly.
        return RpcHealth(HEALTH_UNAVAILABLE, network, host, None, observed,
                         "no expected genesis for this network")
    if observed == expected:
        return RpcHealth(HEALTH_HEALTHY, network, host, expected, observed,
                         "genesis hash matches the configured cluster")
    # Reachable but the wrong cluster — a *configuration* error, not transient.
    matched = next(
        (net for net, gh in CLUSTER_GENESIS_HASHES.items() if gh == observed), None
    )
    detail = f"endpoint is cluster '{matched}'" if matched else "unknown cluster"
    return RpcHealth(HEALTH_MISCONFIGURED, network, host, expected, observed, detail)


# ``detect_network_mismatch`` now lives in ``config`` (imported above) so the
# startup fail-safe check and the advisory health check share ONE implementation.
__all__ = [
    "HEALTH_HEALTHY",
    "HEALTH_MISCONFIGURED",
    "HEALTH_UNAVAILABLE",
    "RpcHealth",
    "check_rpc_cluster",
    "detect_network_mismatch",
    "redact_rpc_url",
]

