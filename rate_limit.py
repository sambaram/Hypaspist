"""
rate_limit.py
=============
Simple in-memory, per-user sliding-window rate limiter (Phase 7).

Telegram handlers call :meth:`RateLimiter.allow` before doing work. When a user
exceeds ``actions`` within ``window_seconds`` the caller returns a polite
message instead of processing the action — no exception, no crash.

This is intentionally in-memory (per-process): the bot is single-process, and a
restart clearing counters is acceptable. For multi-instance deployments this
would move to Redis; noted as a known limitation in the go-live checklist.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Final

#: Maximum tracked users before we evict the oldest windows (memory guard).
_MAX_TRACKED_USERS: Final[int] = 100_000


class RateLimiter:
    """Fixed-config sliding-window limiter keyed by user id."""

    def __init__(self, *, actions: int, window_seconds: int) -> None:
        self._actions = max(1, int(actions))
        self._window = max(1, int(window_seconds))
        self._hits: dict[int, deque[float]] = defaultdict(deque)

    def allow(self, user_id: int, *, now: float | None = None) -> bool:
        """Return ``True`` if the action is allowed, recording the hit."""
        ts = now if now is not None else time.monotonic()
        window = self._hits[user_id]
        cutoff = ts - self._window
        while window and window[0] < cutoff:
            window.popleft()
        if len(window) >= self._actions:
            return False
        window.append(ts)
        # Coarse memory guard: never grow unbounded.
        if len(self._hits) > _MAX_TRACKED_USERS:
            for key in list(self._hits.keys())[: _MAX_TRACKED_USERS // 10]:
                if not self._hits[key]:
                    del self._hits[key]
        return True

    def retry_after(self, user_id: int, *, now: float | None = None) -> float:
        """Seconds until the next action is allowed (0 if currently allowed)."""
        ts = now if now is not None else time.monotonic()
        window = self._hits.get(user_id)
        if not window:
            return 0.0
        cutoff = ts - self._window
        recent = [t for t in window if t >= cutoff]
        if len(recent) < self._actions:
            return 0.0
        return max(0.0, self._window - (ts - recent[0]))
