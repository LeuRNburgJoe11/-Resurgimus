"""Relate database integration.

Only trusted application code should hold a :class:`GraphStore`. Agents get a
:class:`resurgimus.agent.MemoryAgent`, which never exposes Cypher.

Relate facts this module relies on (verified against relate-db 1.5.0):

* ``relate.connect(path)`` opens or creates a single-file ``.rl`` store;
  ``read_only=True`` refuses to create a missing one.
* One writer process per store: a second writer gets ``OperationalError``
  ("storage locked").
* ``Connection.execute(cypher, params)`` with ``$name`` parameters; one
  statement per call (``;``-separated batches are a syntax error).
* ``autocommit = False`` + ``commit()`` / ``rollback()`` for transactions.
* ``CREATE CONSTRAINT ... IF NOT EXISTS ... IS UNIQUE`` and
  ``CREATE INDEX ... IF NOT EXISTS`` are supported.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .errors import DatabaseLocked, DatabaseNotFound, StorageError
from .queries import SCHEMA_STATEMENTS

log = logging.getLogger(__name__)

MEMORY = ":memory:"


def _import_relate() -> Any:
    try:
        import relate
    except ImportError as exc:  # includes a native DLL blocked by OS policy
        raise StorageError(f"Relate SDK (relate-db) could not be loaded: {exc}") from None
    return relate


class GraphStore:
    """A thin, typed wrapper around a Relate connection."""

    def __init__(self, database: str | Path, *, create: bool = True, ensure_schema: bool = True):
        relate = _import_relate()
        self._relate = relate
        self.database = str(database)
        is_memory = self.database == MEMORY
        if not is_memory:
            path = Path(self.database)
            if not path.exists() and not create:
                raise DatabaseNotFound(
                    f"no database at {path}; run 'python -m resurgimus init' first"
                )
            path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._conn = relate.connect(self.database)
        except relate.Error as exc:
            message = str(exc)
            if "locked" in message.lower():
                raise DatabaseLocked(
                    "database is in use by another process (Relate allows one writer)"
                ) from None
            raise StorageError(f"cannot open database: {message}") from None
        self._in_tx = False
        if ensure_schema:
            self.ensure_schema()

    # --- schema ---------------------------------------------------------------

    def ensure_schema(self) -> None:
        """Create uniqueness constraints and indexes (idempotent)."""
        for statement in SCHEMA_STATEMENTS:
            self.execute(statement)

    # --- queries --------------------------------------------------------------

    def execute(self, query: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        """Run one parameterized statement and return rows as plain dicts."""
        try:
            cursor = self._conn.execute(query, params or {})
            return [dict(row) for row in cursor]
        except self._relate.IntegrityError as exc:
            raise StorageError(f"constraint violation: {exc}") from None
        except self._relate.Error as exc:
            # Engine messages describe the query/parameters, never values bound to them.
            raise StorageError(f"query failed: {type(exc).__name__}: {exc}") from None

    def one(self, query: str, params: dict[str, Any] | None = None) -> dict[str, Any] | None:
        rows = self.execute(query, params)
        return rows[0] if rows else None

    @contextmanager
    def transaction(self) -> Iterator[GraphStore]:
        """Group statements atomically. Nested use joins the outer transaction."""
        if self._in_tx:
            yield self
            return
        self._conn.autocommit = False
        self._in_tx = True
        try:
            yield self
            self._conn.commit()
        except BaseException:
            try:
                self._conn.rollback()
            except self._relate.Error:
                log.exception("rollback failed")
            raise
        finally:
            self._in_tx = False
            self._conn.autocommit = True

    # --- inspection (non-sensitive) -------------------------------------------

    def label_counts(self) -> dict[str, int]:
        rows = self.execute("MATCH (n) RETURN labels(n)[0] AS label, count(*) AS n")
        return {str(r["label"]): int(r["n"]) for r in rows}

    def relationship_counts(self) -> dict[str, int]:
        rows = self.execute("MATCH ()-[r]->() RETURN type(r) AS type, count(*) AS n")
        return {str(r["type"]): int(r["n"]) for r in rows}

    # --- lifecycle --------------------------------------------------------------

    def close(self) -> None:
        if not self._conn.closed:
            self._conn.close()

    @property
    def closed(self) -> bool:
        return bool(self._conn.closed)

    def __enter__(self) -> GraphStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
