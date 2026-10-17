"""conftest.py — make the standalone suites runnable under ``pytest -v``.

``test_core.py`` and ``tests/*.py`` are **shippable standalone harnesses**: each
file has its own ``main()`` that calls ``asyncio.run`` for its async cases, so
``python test_core.py`` is the authoritative, dependency-free entry point on a
production host. Several of those async cases are plain ````async def
test_*()`` functions, which pytest collects but cannot run without an async
plugin — it would fail them with *"async def functions are not natively
supported"*.

Rather than pull a runtime dependency (anyio/pytest-asyncio) into the deploy
image, this hook runs a collected coroutine on a fresh event loop, exactly as the
suite's own runner does. Synchronous tests are untouched.
"""

from __future__ import annotations

import asyncio
import inspect

import pytest


@pytest.hookimpl(tryfirst=True)
def pytest_pyfunc_call(pyfuncitem: pytest.Function) -> bool | None:
    """Run a coroutine test function on a private event loop.

    Returning ``True`` tells pytest the call was handled; returning ``None`` lets
    the normal synchronous path proceed.
    """
    func = pyfuncitem.obj
    if not inspect.iscoroutinefunction(func):
        return None

    # Only forward the fixtures the function actually declares.
    kwargs = {
        name: pyfuncitem.funcargs[name]
        for name in pyfuncitem._fixtureinfo.argnames
        if name in pyfuncitem.funcargs
    }
    asyncio.run(func(**kwargs))
    return True
