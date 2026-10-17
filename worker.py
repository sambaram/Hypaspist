"""
worker.py
=========
High-performance async task worker pool with strict priority scheduling.

The problem
-----------
When 500 users tap "Buy" in the same second, the naive design — doing the whole
quote → build → sign → broadcast chain inside the Telegram callback — starves
the event loop and the ``Updater``'s polling loop. Every user's UI freezes while
one trade unwinds its RPC round-trips, and the bot silently drops updates.

The design
----------
A bounded **priority queue** (``asyncio.PriorityQueue``) drained by a
configurable pool of worker coroutines. Callbacks return instantly (after
enqueuing), the workers do the heavy, I/O-bound work concurrently, and a
completion callback pushes the result back to Telegram.

Priorities
----------
``HIGH``   — anything that moves money or races a block: buys, sells, snipes.
``MEDIUM`` — wallet scans, SPL-token listings, balance reads.
``LOW``    — trade-log writes, metrics aggregation, admin analytics.

Why a numeric ``priority`` + monotonic ``sequence`` tuple?
----------------------------------------------------------
``asyncio.PriorityQueue`` pops the *lowest* value first, so a **lower number**
means **higher priority** (HIGH=0). Because two jobs can share a priority, we
tie-break on a monotonically increasing sequence number so FIFO order holds
within a priority class and the heap never tries to compare job callables.

Back-pressure
-------------
The queue is bounded. On overflow we do **not** block the caller (that would
freeze the Telegram callback — exactly what we are avoiding). Instead
:meth:`submit` raises :class:`QueueFull` for HIGH-priority jobs so the UI can
tell the user "system busy, retry", and silently drops LOW/MEDIUM jobs (they are
safe to lose — a log write can be retried).

Graceful shutdown
-----------------
:meth:`stop` cancels in-flight jobs, awaits worker exit with a timeout, and
drains the queue, so ``post_shutdown`` returns promptly.
"""

from __future__ import annotations

import asyncio
import itertools
import logging
import time
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Awaitable, Callable

log = logging.getLogger(__name__)

#: A job is any zero-argument coroutine function. It owns its own error handling
#: or lets the worker log failures; either way the pool never dies from one job.
JobCallable = Callable[[], Awaitable[Any]]


class JobPriority(IntEnum):
    """Job priorities. **Lower value = higher priority** (heap semantics)."""

    CRITICAL = -1  # sub-ms snipe fire: races a specific block slot
    HIGH = 0       # money-moving: buy / sell / snipe
    MEDIUM = 1     # read-only chain work: scans, balances, token lists
    LOW = 2        # housekeeping: logging, metrics, analytics


class QueueFull(RuntimeError):
    """Raised when a *high-priority* job cannot be enqueued (back-pressure)."""


class PoolState(IntEnum):
    """Lifecycle state of the pool (exposed for the admin dashboard)."""

    STOPPED = 0
    RUNNING = 1
    DRAINING = 2


@dataclass(slots=True)
class Job:
    """A single unit of work sitting in the priority queue.

    The ``(priority, sequence)`` tuple defines the heap order. ``created_at`` and
    ``label`` are diagnostics only — the admin dashboard and the "queue latency"
    metric read them.

    ``__lt__`` is required because :class:`asyncio.PriorityQueue` orders its
    items with ``<`` directly (it does *not* accept a key function). Ordering
    primarily by priority and secondarily by the FIFO sequence gives strict
    priority execution with stable FIFO within each class — and guarantees the
    heap never attempts to compare two ``Job`` objects field-by-field.
    """

    priority: int
    sequence: int
    label: str
    run: JobCallable
    created_at: float = field(default_factory=time.monotonic)

    def sort_key(self) -> tuple[int, int]:
        """Heap key: primary = priority, secondary = FIFO sequence."""
        return (self.priority, self.sequence)

    def __lt__(self, other: "Job") -> bool:
        """Priority-then-FIFO ordering (required by ``asyncio.PriorityQueue``)."""
        return self.sort_key() < other.sort_key()


@dataclass(slots=True)
class PoolStats:
    """Snapshot of pool activity, used by ``/admin``."""

    state: str
    workers: int
    queued: int
    active: int
    completed: int
    failed: int
    rejected: int
    dropped: int


# --------------------------------------------------------------------------- #
# Worker pool
# --------------------------------------------------------------------------- #
class WorkerPool:
    """Bounded priority queue + a pool of concurrent worker coroutines.

    Lifecycle::

        pool = WorkerPool(size=20, maxsize=10_000)
        await pool.start()
        await pool.submit(my_coro_fn, priority=JobPriority.HIGH, label="buy")
        ...
        await pool.stop()

    Thread-safety note: ``asyncio`` primitives are *not* thread-safe, and they do
    not need to be here — every submission originates from a coroutine running on
    the single event-loop thread (the Telegram handlers), so plain ``asyncio``
    synchronisation is correct and far cheaper than locks.
    """

    def __init__(self, size: int = 20, maxsize: int = 10_000) -> None:
        if size < 1:
            raise ValueError("Worker pool size must be >= 1.")
        self._size = size
        self._queue: asyncio.PriorityQueue[Job] = asyncio.PriorityQueue(maxsize=maxsize)
        self._sequence = itertools.count()
        self._workers: list[asyncio.Task[None]] = []
        self._state = PoolState.STOPPED
        # Counters for the dashboard. Plain ints are safe: single-threaded loop.
        self._active = 0
        self._completed = 0
        self._failed = 0
        self._rejected = 0
        self._dropped = 0
        # Optional observability hook (set by bot.py).
        self._on_job_error: Callable[[Job, BaseException], None] | None = None

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #
    async def start(self) -> None:
        """Spin up the worker coroutines. Idempotent."""
        if self._state is PoolState.RUNNING:
            return
        self._state = PoolState.RUNNING
        self._workers = [
            asyncio.create_task(self._worker_loop(i), name=f"hypaspist-worker-{i}")
            for i in range(self._size)
        ]
        log.info("Worker pool started with %d workers.", self._size)

    async def stop(self, *, drain: bool = False, timeout: float = 5.0) -> None:
        """Stop the pool: cancel workers, optionally draining first.

        ``drain=True`` waits for the queue to empty (bounded by ``timeout``)
        before cancelling. During a hard shutdown we cancel immediately so
        ``post_shutdown`` stays snappy.
        """
        if self._state is PoolState.STOPPED:
            return
        self._state = PoolState.DRAINING if drain else PoolState.STOPPED

        if drain:
            try:
                await asyncio.wait_for(self._queue.join(), timeout=timeout)
            except asyncio.TimeoutError:
                log.warning("Worker pool drain timed out; cancelling remaining jobs.")

        for task in self._workers:
            task.cancel()
        # Await cancellations so we do not leak tasks past shutdown.
        await asyncio.gather(*self._workers, return_exceptions=True)
        self._workers.clear()
        self._state = PoolState.STOPPED
        log.info(
            "Worker pool stopped. completed=%d failed=%d rejected=%d dropped=%d",
            self._completed, self._failed, self._rejected, self._dropped,
        )

    @property
    def state(self) -> PoolState:
        return self._state

    def set_error_hook(self, hook: Callable[[Job, BaseException], None]) -> None:
        """Register a callback invoked when a job raises (for alerting)."""
        self._on_job_error = hook


    # ------------------------------------------------------------------ #
    # Submission
    # ------------------------------------------------------------------ #
    async def submit(
        self,
        run: JobCallable,
        *,
        priority: JobPriority = JobPriority.MEDIUM,
        label: str = "job",
    ) -> bool:
        """Enqueue a coroutine function for execution.

        Returns ``True`` if accepted. Raises :class:`QueueFull` when a
        HIGH-priority job cannot be queued (the UI should surface back-pressure).

        Overflow policy (deliberate, documented):
          * CRITICAL/HIGH -> raise :class:`QueueFull` so the user is told to
            retry; these move money and must never be silently lost;
          * MEDIUM/LOW -> drop (increment ``dropped``) and return ``False``,
            because losing a balance scan or a log write is acceptable and
            blocking the caller is not.
        """
        job = Job(
            priority=int(priority),
            sequence=next(self._sequence),
            label=label,
            run=run,
        )
        try:
            self._queue.put_nowait(job)
            return True
        except asyncio.QueueFull:
            # Anything at least as urgent as HIGH moves money and must be
            # surfaced to the caller rather than dropped (CRITICAL < HIGH).
            if priority <= JobPriority.HIGH:
                self._rejected += 1
                log.error("Queue full: rejecting %s job %r.", priority.name, label)
                raise QueueFull(
                    "System is at capacity right now — please retry in a moment."
                ) from None
            self._dropped += 1
            log.warning("Queue full: dropping %s job %r.", priority.name, label)
            return False

    async def join(self) -> None:
        """Block until every currently-queued job has been processed."""
        await self._queue.join()

    # ------------------------------------------------------------------ #
    # Worker loop
    # ------------------------------------------------------------------ #
    async def _worker_loop(self, worker_id: int) -> None:
        """Continuously pop and execute jobs until cancelled.

        A single job must never kill a worker, so every exception is caught,
        counted, and reported through the error hook. ``task_done`` is always
        called in a ``finally`` so :meth:`join`/drain cannot deadlock.
        """
        log.debug("Worker %d online.", worker_id)
        while True:
            job = await self._queue.get()
            self._active += 1
            started = time.monotonic()
            try:
                await job.run()
                self._completed += 1
            except asyncio.CancelledError:
                # Propagate cancellation (shutdown) but mark the job done first.
                log.debug("Worker %d cancelled mid-job %r.", worker_id, job.label)
                raise
            except Exception as exc:  # noqa: BLE001 - one bad job must not stop the pool
                self._failed += 1
                log.exception("Job %r failed in worker %d.", job.label, worker_id)
                if self._on_job_error is not None:
                    try:
                        self._on_job_error(job, exc)
                    except Exception:  # noqa: BLE001 - hook must not break the loop
                        log.exception("Worker error hook raised.")
            finally:
                self._active -= 1
                self._queue.task_done()
                latency_ms = (time.monotonic() - started) * 1000
                if latency_ms > 2_000:
                    log.warning("Slow job %r took %.0f ms.", job.label, latency_ms)

    # ------------------------------------------------------------------ #
    # Observability
    # ------------------------------------------------------------------ #
    def stats(self) -> PoolStats:
        """Return a point-in-time snapshot for the admin dashboard."""
        return PoolStats(
            state=self._state.name,
            workers=self._size,
            queued=self._queue.qsize(),
            active=self._active,
            completed=self._completed,
            failed=self._failed,
            rejected=self._rejected,
            dropped=self._dropped,
        )

