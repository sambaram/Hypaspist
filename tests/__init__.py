"""
tests package
=============

Marks ``tests/`` as an importable package so the offline suites can be launched
either as a script or as a module::

    python tests/test_automated_flow.py
    python -m tests.test_automated_flow

Both forms must work identically (they are invoked by CI and by
``check_repo.py``-adjacent tooling), which is why this file exists even though
it is otherwise empty.

The suites intentionally install their own environment variables **before**
importing :mod:`config`; see ``_install_test_env`` in each test module. Nothing
here should import application code, so importing the package stays cheap and
side-effect free.
"""

from __future__ import annotations

__all__: list[str] = []
