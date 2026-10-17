"""
supervisor.py
=============
Supervised background tasks (Phase 8).

Long-lived background loops (sniper listener, copy-trade monitor, limit-order
poller, web gateway, backup scheduler) must survive a transient exception without
taking the process down, and must be observable. :class:`SupervisedTask` wraps a
factory coroutine with:

* **Supervised restart** — an unhandled exception is logged, counted, and the
  task is restarted after an **exponential backoff** (capped).
* **Error counter** — surfaced to ``/admin`` via :meth:`stats`.
* **Clean cancellation** — :meth:`stop` cancels and awaits the task.

The module is import-safe (stdlib only) so it can be unit-tested offline.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Awaitable, Callable

log = logging.getLogger(__name__)

#: A task factory returns a fresh coroutine each restart (coroutines are
#: single-use, so we must be able to rebuild the loop body).
TaskFactory = Callable[[], Awaitable[None]]

#: Backoff schedule bounds (seconds).
_BACKOFF_BASE = 1.0
_BACKOFF_MAX = 60.0


@dataclass(slots=True)
class SupervisorStats:
    """Point-in-time view of one supervised task."""

    name: str
    running: bool
    restarts: int
    errors: int
    last_error: str | None


#: A failure hook receives ``(name, consecutive_errors, exc)``.
FailureHook = Callable[[str, int, BaseException], None]


class SupervisedTask:
    """Run ``factory`` forever, restarting on failure with backoff."""

    def __init__(
        self,
        name: str,
        factory: TaskFactory,
        *,
        on_failure: FailureHook | None = None,
        alert_after: int = 3,
    ) -> None:
        self._name = name
        self._factory = factory
        self._task: asyncio.Task[None] | None = None
        self._restarts = 0
        self._errors = 0
        self._consecutive = 0
        self._last_error: str | None = None
        self._stopping = False
        self._on_failure = on_failure
        self._alert_after = max(1, alert_after)

    @property
    def name(self) -> str:
        return self._name

    def start(self) -> None:
        """Start (or restart) the supervised loop as a background task."""
        self._stopping = False
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run(), name=f"supervised:{self._name}")

    async def _run(self) -> None:
        """The supervisor loop: run the body, restart on error with backoff."""
        while not self._stopping:
            try:
                await self._factory()
                # A clean return means the body decided to exit (e.g. disabled).
                log.info("Supervised task %r exited cleanly.", self._name)
                return
            except asyncio.CancelledError:
                log.info("Supervised task %r cancelled.", self._name)
                raise
            except Exception as exc:  # noqa: BLE001 - one loop must not kill the bot
                self._errors += 1
                self._consecutive += 1
                self._last_error = str(exc)
                log.exception("Supervised task %r crashed; restarting.", self._name)
                if self._on_failure is not None and self._consecutive >= self._alert_after:
                    try:
                        self._on_failure(self._name, self._consecutive, exc)
                    except Exception:  # noqa: BLE001 - hook must not break the loop
                        log.debug("supervisor failure hook raised", exc_info=True)
                delay = min(_BACKOFF_MAX, _BACKOFF_BASE * (2 ** min(self._restarts, 6)))
                self._restarts += 1
                try:
                    await asyncio.sleep(delay)
                except asyncio.CancelledError:
                    raise

    async def stop(self, *, timeout: float = 5.0) -> None:
        """Cancel and await the task, bounded by ``timeout``."""
        self._stopping = True
        if self._task is None:
            return
        self._task.cancel()
        try:
            await asyncio.wait_for(self._task, timeout=timeout)
        except (asyncio.CancelledError, asyncio.TimeoutError):
            pass
        except Exception:  # noqa: BLE001
            log.debug("Supervised task %r stop raised.", self._name, exc_info=True)
        self._task = None

    def stats(self) -> SupervisorStats:
        """Return the current health snapshot for the admin dashboard."""
        running = self._task is not None and not self._task.done()
        return SupervisorStats(
            name=self._name,
            running=running,
            restarts=self._restarts,
            errors=self._errors,
            last_error=self._last_error,
        )


class Supervisor:
    """Registry of supervised background tasks."""

    def __init__(self, on_failure: FailureHook | None = None) -> None:
        self._tasks: dict[str, SupervisedTask] = {}
        self._on_failure = on_failure

    def add(self, name: str, factory: TaskFactory) -> SupervisedTask:
        """Register and start a supervised task."""
        task = SupervisedTask(name, factory, on_failure=self._on_failure)
        self._tasks[name] = task
        task.start()
        return task

    async def stop_all(self, *, timeout: float = 5.0) -> None:
        """Stop every supervised task concurrently."""
        await asyncio.gather(
            *(t.stop(timeout=timeout) for t in self._tasks.values()),
            return_exceptions=True,
        )

    def stats(self) -> list[SupervisorStats]:
        """Return health snapshots for every registered task."""
        return [t.stats() for t in self._tasks.values()]
