"""Fail-closed consent and scope-based authorization.

Authorization model
-------------------
A scope may read a fact only through the graph path::

    (:AgentScope {scope_id})-[:HAS_GRANT]->(:Consent {active: true})-[:PERMITS]->(:Fact)

where the consent is unexpired and the fact is neither forgotten nor past
its retention time. The check happens twice:

1. In Cypher (``AUTHORIZED_FACTS``): the database only returns ciphertext for
   facts on such a path. Python never loads all facts and filters them.
2. In Python (:func:`revalidate`): every returned row is re-checked before
   the trusted gateway decrypts it. A row failing re-validation is dropped.

Trust boundary
--------------
``scope_id`` is an *authorization context* asserted by trusted calling code
(the CLI operator, or the host that constructs a ``MemoryAgent``). It is not
an authenticated identity. A local user with direct access to the ``.rl``
file and the keystore directory is outside this prototype's boundary.
"""

from __future__ import annotations

import logging
import re
import secrets
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from .errors import FactForgotten, FactNotFound, ValidationError
from .graph import GraphStore
from .models import ConsentGrant
from .queries import AUTHORIZED_FACTS, CREATE_CONSENT, FACT_STATE, REVOKE_CONSENT

log = logging.getLogger(__name__)

Clock = Callable[[], datetime]

_SCOPE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_FACT_RE = re.compile(r"^fact_[0-9a-f]{16}$")


def utc_now() -> datetime:
    return datetime.now(UTC)


def validate_scope_id(scope_id: str) -> str:
    if not isinstance(scope_id, str) or not _SCOPE_RE.match(scope_id):
        raise ValidationError(
            "scope id must be 1-64 chars of lowercase letters, digits, '.', '_' or '-'"
        )
    return scope_id


def validate_fact_id(fact_id: str) -> str:
    if not isinstance(fact_id, str) or not _FACT_RE.match(fact_id):
        raise ValidationError("malformed fact id (expected fact_ followed by 16 hex digits)")
    return fact_id


def require_aware(value: datetime | None, name: str) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValidationError(f"{name} must be timezone-aware (UTC)")
    return value.astimezone(UTC)


def new_fact_id() -> str:
    return f"fact_{secrets.token_hex(8)}"


def new_consent_id() -> str:
    return f"cns_{secrets.token_hex(8)}"


def revalidate(row: dict[str, Any], scope_id: str, now: datetime) -> bool:
    """Defence in depth: re-check an AUTHORIZED_FACTS row in Python."""
    consent_exp = row.get("consent_expires_at")
    fact_exp = row.get("fact_expires_at")
    return (
        row.get("scope_id") == scope_id
        and row.get("consent_active") is True
        and row.get("forgotten") is False
        and (consent_exp is None or consent_exp > now)
        and (fact_exp is None or fact_exp > now)
        and bool(row.get("ciphertext"))
        and bool(row.get("nonce"))
    )


class PolicyEngine:
    def __init__(self, graph: GraphStore, clock: Clock = utc_now):
        self._graph = graph
        self._clock = clock

    def now(self) -> datetime:
        return require_aware(self._clock(), "clock") or utc_now()

    # --- grants ----------------------------------------------------------------

    def grant_access(
        self, scope_id: str, fact_id: str, expires_at: datetime | None = None
    ) -> ConsentGrant:
        validate_scope_id(scope_id)
        validate_fact_id(fact_id)
        expires_at = require_aware(expires_at, "expires_at")
        now = self.now()
        if expires_at is not None and expires_at <= now:
            raise ValidationError("expires_at must be in the future")
        state = self.fact_state(fact_id)
        if state is None:
            raise FactNotFound(f"no fact {fact_id}")
        if state["forgotten"]:
            raise FactForgotten(f"fact {fact_id} has been forgotten; it cannot be granted")
        consent_id = new_consent_id()
        row = self._graph.one(
            CREATE_CONSENT,
            {
                "fact_id": fact_id,
                "scope_id": scope_id,
                "consent_id": consent_id,
                "now": now,
                "expires_at": expires_at,
            },
        )
        if row is None:  # forgotten between the state check and the write
            raise FactForgotten(f"fact {fact_id} has been forgotten; it cannot be granted")
        log.info("granted %s -> %s (%s)", scope_id, fact_id, consent_id)
        return ConsentGrant(consent_id, scope_id, fact_id, True, now, expires_at)

    def revoke_access(self, scope_id: str, fact_id: str) -> int:
        """Deactivate every active grant of ``scope_id`` on ``fact_id``. Keys are kept."""
        validate_scope_id(scope_id)
        validate_fact_id(fact_id)
        row = self._graph.one(
            REVOKE_CONSENT, {"scope_id": scope_id, "fact_id": fact_id, "now": self.now()}
        )
        revoked = int(row["revoked"]) if row else 0
        log.info("revoked %d grant(s) %s -> %s", revoked, scope_id, fact_id)
        return revoked

    # --- checks ----------------------------------------------------------------

    def check_access(self, scope_id: str, fact_id: str) -> bool:
        return bool(self.list_authorized_facts(scope_id, fact_id=fact_id))

    def list_authorized_facts(
        self, scope_id: str, *, topic_id: str | None = None, fact_id: str | None = None
    ) -> list[dict[str, Any]]:
        """Encrypted rows the scope may decrypt, one per fact, re-validated."""
        validate_scope_id(scope_id)
        if fact_id is not None:
            validate_fact_id(fact_id)
        now = self.now()
        rows = self._graph.execute(
            AUTHORIZED_FACTS,
            {"scope_id": scope_id, "now": now, "topic_id": topic_id, "fact_id": fact_id},
        )
        by_fact: dict[str, dict[str, Any]] = {}
        for row in rows:
            if not revalidate(row, scope_id, now) or (fact_id and row["fact_id"] != fact_id):
                log.warning("dropping row for %s that failed re-validation", row.get("fact_id"))
                continue
            current = by_fact.get(row["fact_id"])
            # Several active grants for one fact: report the longest-lived one.
            if current is None or _later(row["consent_expires_at"], current["consent_expires_at"]):
                by_fact[row["fact_id"]] = row
        return list(by_fact.values())

    def fact_state(self, fact_id: str) -> dict[str, Any] | None:
        validate_fact_id(fact_id)
        return self._graph.one(FACT_STATE, {"fact_id": fact_id, "now": self.now()})


def _later(a: datetime | None, b: datetime | None) -> bool:
    if a is None:
        return b is not None
    return b is not None and a > b
