"""The trusted memory gateway: remember, recall, grant, revoke, forget.

What is stored where
--------------------
Relate graph (``.rl``): opaque ids, AES-GCM ciphertext + nonce, timestamps,
consent state, and an HMAC-derived ``topic_id``. No plaintext memory text
and no plaintext topic names.

Keystore directory: one 256-bit key per fact, plus the HMAC index key.

Ordering and atomicity
----------------------
There is no transaction spanning the graph and the keystore, so operations
are ordered to fail closed:

* ``remember``: key is written first, then the fact (and any initial
  grants) in one graph transaction. If the graph write fails, the key is
  deleted. A crash in between can leave an orphan key with no ciphertext,
  which is harmless.
* ``forget``: the graph is updated first, in one transaction (consents
  deactivated, fact marked forgotten, ciphertext removed from the live
  graph), *then* the key is destroyed. If key deletion fails the fact is
  already unreachable, the result reports ``key_destroyed=False`` and
  ``forget`` can be retried: it is idempotent and keeps the opaque
  ``key_id`` for exactly this purpose.

Cryptographic erasure makes ciphertext that still exists elsewhere (old
``.rl`` copies, backups) undecryptable through this application. It cannot
recall plaintext that was already shown to a person or an LLM, printed,
logged, or copied, nor a key that was copied before deletion.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
from datetime import datetime, timedelta
from typing import Any

from .crypto import b64decode, build_aad, decrypt, encrypt
from .errors import (
    AccessDenied,
    DecryptionError,
    FactNotFound,
    KeyCorrupted,
    KeyNotFound,
    KeystoreError,
    ValidationError,
)
from .graph import GraphStore
from .keystore import KeyStore
from .models import (
    ConsentGrant,
    FactStatus,
    ForgetResult,
    MemoryRecord,
    MemoryRequest,
    RecallResult,
    RevokeResult,
)
from .policy import (
    Clock,
    PolicyEngine,
    new_fact_id,
    require_aware,
    utc_now,
    validate_fact_id,
    validate_scope_id,
)
from .queries import (
    CREATE_FACT,
    DEACTIVATE_FACT_CONSENTS,
    MARK_FORGOTTEN,
    SCOPE_OVERVIEW,
    TOPIC_OVERVIEW,
)

__all__ = ["AccessDenied", "MemoryService"]

log = logging.getLogger(__name__)

MAX_TEXT_CHARS = 10_000
MAX_TOPIC_CHARS = 64
PAYLOAD_VERSION = 1


def new_session_id() -> str:
    return f"ses_{secrets.token_hex(8)}"


def _validate_request(req: MemoryRequest) -> None:
    if not isinstance(req.text, str) or not req.text.strip():
        raise ValidationError("memory text must be a non-empty string")
    if len(req.text) > MAX_TEXT_CHARS:
        raise ValidationError(f"memory text exceeds {MAX_TEXT_CHARS} characters")
    if not isinstance(req.topic, str) or not req.topic.strip():
        raise ValidationError("topic must be a non-empty string")
    if len(req.topic.strip()) > MAX_TOPIC_CHARS or not req.topic.isprintable():
        raise ValidationError(f"topic must be printable and at most {MAX_TOPIC_CHARS} characters")
    for scope in req.scopes:
        validate_scope_id(scope)
    require_aware(req.grant_expires_at, "grant_expires_at")
    require_aware(req.retain_until, "retain_until")


class MemoryService:
    """Trusted gateway. Holds the graph and the keystore; never hand it to an agent."""

    def __init__(
        self,
        graph: GraphStore,
        keys: KeyStore,
        *,
        clock: Clock | None = None,
        session_id: str | None = None,
        default_grant_ttl: timedelta | None = None,
    ):
        self.graph = graph
        self.keys = keys
        self.clock: Clock = clock or utc_now
        self.session_id = session_id or new_session_id()
        self.default_grant_ttl = default_grant_ttl
        self.policy = PolicyEngine(graph, clock=lambda: self.clock())

    # --- helpers -----------------------------------------------------------------

    def now(self) -> datetime:
        return self.policy.now()

    def topic_id(self, topic: str) -> str:
        """Opaque, stable reference for a topic name (HMAC-SHA256 with a local key)."""
        normalized = " ".join(topic.split()).casefold().encode("utf-8")
        digest = hmac.new(self.keys.index_key(), normalized, hashlib.sha256).hexdigest()
        return f"tpc_{digest[:32]}"

    def _default_expiry(self, expires_at: datetime | None) -> datetime | None:
        if expires_at is None and self.default_grant_ttl is not None:
            return self.now() + self.default_grant_ttl
        return expires_at

    # --- remember ------------------------------------------------------------------

    def remember(
        self,
        text: str,
        topic: str,
        *,
        scopes: tuple[str, ...] | list[str] = (),
        grant_expires_at: datetime | None = None,
        retain_until: datetime | None = None,
    ) -> str:
        """Encrypt and store a memory. Grants only the scopes explicitly listed."""
        req = MemoryRequest(
            text=text,
            topic=topic,
            scopes=tuple(dict.fromkeys(scopes)),
            grant_expires_at=grant_expires_at,
            retain_until=retain_until,
        )
        _validate_request(req)
        now = self.now()
        retain = require_aware(req.retain_until, "retain_until")
        if retain is not None and retain <= now:
            raise ValidationError("retain_until must be in the future")
        grant_expiry = self._default_expiry(require_aware(req.grant_expires_at, "grant_expires_at"))

        fact_id = new_fact_id()
        topic_name = " ".join(req.topic.split())
        topic_id = self.topic_id(topic_name)
        key_id, key = self.keys.create_key()
        try:
            aad = build_aad(fact_id, key_id, topic_id, self.session_id)
            payload = json.dumps(
                {"v": PAYLOAD_VERSION, "topic": topic_name, "text": req.text},
                ensure_ascii=False,
            )
            ciphertext, nonce = encrypt(payload, key, aad).encoded()
            with self.graph.transaction():
                self.graph.execute(
                    CREATE_FACT,
                    {
                        "topic_id": topic_id,
                        "session_id": self.session_id,
                        "fact_id": fact_id,
                        "key_id": key_id,
                        "ciphertext": ciphertext,
                        "nonce": nonce,
                        "now": now,
                        "retain_until": retain,
                    },
                )
                for scope in req.scopes:
                    self.policy.grant_access(scope, fact_id, grant_expiry)
        except BaseException:
            self.keys.delete_key(key_id)
            raise
        log.info("remembered %s in %s", fact_id, self.session_id)
        return fact_id

    # --- recall -----------------------------------------------------------------------

    def recall(
        self, scope_id: str, *, topic: str | None = None, fact_id: str | None = None
    ) -> RecallResult:
        """Return every memory ``scope_id`` is currently authorized to read."""
        validate_scope_id(scope_id)
        topic_id = self.topic_id(topic) if topic else None
        rows = self.policy.list_authorized_facts(scope_id, topic_id=topic_id, fact_id=fact_id)
        memories: list[MemoryRecord] = []
        unavailable = 0
        for row in rows:
            record = self._decrypt_row(row)
            if record is None:
                unavailable += 1
            else:
                memories.append(record)
        return RecallResult(scope_id, tuple(memories), unavailable)

    def recall_fact(self, scope_id: str, fact_id: str) -> MemoryRecord:
        """Recall one fact or raise :class:`AccessDenied`.

        The denial is identical whether the fact never existed, was never
        granted, was revoked, expired, or was forgotten.
        """
        validate_fact_id(fact_id)
        result = self.recall(scope_id, fact_id=fact_id)
        if not result.memories:
            raise AccessDenied("this scope has no active consent for the requested memory")
        return result.memories[0]

    def _decrypt_row(self, row: dict[str, Any]) -> MemoryRecord | None:
        fact_id = row["fact_id"]
        try:
            key = self.keys.get_key(row["key_id"])
            aad = build_aad(fact_id, row["key_id"], row["topic_id"], row["session_id"])
            plaintext = decrypt(b64decode(row["ciphertext"]), b64decode(row["nonce"]), key, aad)
            payload = json.loads(plaintext.decode("utf-8"))
            if payload.get("v") != PAYLOAD_VERSION:
                raise DecryptionError("unsupported payload version")
            text, topic = payload["text"], payload["topic"]
        except (KeyNotFound, KeyCorrupted):
            log.warning("withholding %s: key unavailable", fact_id)
            return None
        except (DecryptionError, ValueError, KeyError, TypeError):
            log.warning("withholding %s: ciphertext failed authentication", fact_id)
            return None
        return MemoryRecord(
            fact_id=fact_id,
            topic=topic,
            text=text,
            created_at=row.get("created_at"),
            session_id=row["session_id"],
            consent_expires_at=row.get("consent_expires_at"),
        )

    # --- consent ----------------------------------------------------------------------

    def grant(
        self, scope_id: str, fact_id: str, *, expires_at: datetime | None = None
    ) -> ConsentGrant:
        return self.policy.grant_access(scope_id, fact_id, self._default_expiry(expires_at))

    def revoke(self, scope_id: str, fact_id: str) -> RevokeResult:
        """Deactivate consent. The key is kept, so access can be granted again."""
        return RevokeResult(scope_id, fact_id, self.policy.revoke_access(scope_id, fact_id))

    # --- forget -------------------------------------------------------------------------

    def forget(self, fact_id: str) -> ForgetResult:
        """Cryptographically erase a fact (owner operation; see module docstring)."""
        validate_fact_id(fact_id)
        state = self.policy.fact_state(fact_id)
        if state is None:
            raise FactNotFound(f"no fact {fact_id}")
        key_id = state["key_id"]
        already = bool(state["forgotten"])
        deactivated = 0
        if not already:
            now = self.now()
            with self.graph.transaction():
                row = self.graph.one(DEACTIVATE_FACT_CONSENTS, {"fact_id": fact_id, "now": now})
                deactivated = int(row["deactivated"]) if row else 0
                self.graph.execute(MARK_FORGOTTEN, {"fact_id": fact_id, "now": now})
        try:
            self.keys.delete_key(key_id)
        except KeystoreError:
            log.error("fact %s is forgotten in the graph but its key could not be deleted", fact_id)
        destroyed = not self.keys.key_exists(key_id)
        log.info("forgot %s (key destroyed: %s)", fact_id, destroyed)
        return ForgetResult(fact_id, already, deactivated, destroyed)

    # --- owner inspection (non-sensitive) ------------------------------------------------

    def status(self, fact_id: str) -> FactStatus:
        state = self.policy.fact_state(fact_id)
        if state is None:
            raise FactNotFound(f"no fact {fact_id}")
        return FactStatus(
            fact_id=fact_id,
            forgotten=bool(state["forgotten"]),
            created_at=state.get("created_at"),
            forgotten_at=state.get("forgotten_at"),
            key_present=self.keys.key_exists(state["key_id"]),
            active_scopes=tuple(sorted(state.get("active_scopes") or [])),
        )

    def overview(self) -> dict[str, Any]:
        """Counts and opaque ids only: no ciphertext, no plaintext, no topic names."""
        now = self.now()
        return {
            "nodes": self.graph.label_counts(),
            "relationships": self.graph.relationship_counts(),
            "scopes": self.graph.execute(SCOPE_OVERVIEW, {"now": now}),
            "topics": self.graph.execute(TOPIC_OVERVIEW),
        }
