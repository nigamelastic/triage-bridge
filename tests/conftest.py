"""Test configuration.

Safety guard: no test should open a network socket. This enforces the
project's offline-by-default rule (SPEC G6, AGENTS.md §5.3).
"""

from __future__ import annotations

import socket
from typing import Any

import pytest


@pytest.fixture(autouse=True)
def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail fast if any code attempts a real network connection."""

    def _blocked_connect(self: socket.socket, *args: Any, **kwargs: Any) -> None:
        raise RuntimeError(
            "Network access is disabled in tests. "
            "Set --allow-network only in explicitly opted-in code paths."
        )

    monkeypatch.setattr(socket.socket, "connect", _blocked_connect)
