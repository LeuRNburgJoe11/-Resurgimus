"""Shared fixtures. Synthetic data and temporary directories only.

Tests that need the database use the real Relate engine (never a mock).
If the native engine cannot be loaded (e.g. Windows Smart App Control
blocking the unsigned ``_native`` extension), those tests are reported as
SKIPPED with the reason, not as passed.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

try:
    import relate  # noqa: F401

    RELATE_ERROR: str | None = None
except ImportError as exc:  # pragma: no cover - environment dependent
    RELATE_ERROR = str(exc)

requires_relate = pytest.mark.skipif(
    RELATE_ERROR is not None, reason=f"Relate native engine unavailable: {RELATE_ERROR}"
)


class FakeClock:
    def __init__(self) -> None:
        self.now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: float) -> None:
        self.now += timedelta(**kwargs)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def keystore(tmp_path: Path):  # type: ignore[no-untyped-def]
    from resurgimus.keystore import KeyStore

    return KeyStore(tmp_path / "keys")


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "test.rl"


@pytest.fixture
def graph(db_path: Path) -> Iterator[object]:
    if RELATE_ERROR is not None:
        pytest.skip(f"Relate native engine unavailable: {RELATE_ERROR}")
    from resurgimus.graph import GraphStore

    store = GraphStore(db_path)
    yield store
    store.close()


@pytest.fixture
def service(graph, keystore, clock):  # type: ignore[no-untyped-def]
    from resurgimus.memory import MemoryService

    return MemoryService(graph, keystore, clock=clock)
