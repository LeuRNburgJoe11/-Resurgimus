"""Typed data structures shared by the memory, policy, agent and CLI layers.

Plaintext fields are excluded from ``repr`` so that accidentally logging a
model does not leak memory content.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


@dataclass(frozen=True, slots=True)
class MemoryRequest:
    """Input to :meth:`MemoryService.remember`."""

    text: str = field(repr=False)
    topic: str = field(repr=False)
    scopes: tuple[str, ...] = ()
    grant_expires_at: datetime | None = None
    retain_until: datetime | None = None


@dataclass(frozen=True, slots=True)
class MemoryRecord:
    """A decrypted memory returned to an authorized scope."""

    fact_id: str
    topic: str = field(repr=False)
    text: str = field(repr=False)
    created_at: datetime | None
    session_id: str
    consent_expires_at: datetime | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "fact_id": self.fact_id,
            "topic": self.topic,
            "text": self.text,
            "created_at": _iso(self.created_at),
            "session_id": self.session_id,
            "consent_expires_at": _iso(self.consent_expires_at),
        }


@dataclass(frozen=True, slots=True)
class ConsentGrant:
    consent_id: str
    scope_id: str
    fact_id: str
    active: bool
    granted_at: datetime
    expires_at: datetime | None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["granted_at"] = _iso(self.granted_at)
        data["expires_at"] = _iso(self.expires_at)
        return data


@dataclass(frozen=True, slots=True)
class RecallResult:
    scope_id: str
    memories: tuple[MemoryRecord, ...]
    # Authorized rows whose key was missing or whose ciphertext failed
    # authentication. They are withheld (fail closed), never returned raw.
    unavailable: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "scope_id": self.scope_id,
            "memories": [m.to_dict() for m in self.memories],
            "unavailable": self.unavailable,
        }


@dataclass(frozen=True, slots=True)
class RevokeResult:
    scope_id: str
    fact_id: str
    revoked: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ForgetResult:
    fact_id: str
    already_forgotten: bool
    consents_deactivated: int
    key_destroyed: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class FactStatus:
    """Owner-only, non-sensitive structural view of a fact."""

    fact_id: str
    forgotten: bool
    created_at: datetime | None
    forgotten_at: datetime | None
    key_present: bool
    active_scopes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "fact_id": self.fact_id,
            "forgotten": self.forgotten,
            "created_at": _iso(self.created_at),
            "forgotten_at": _iso(self.forgotten_at),
            "key_present": self.key_present,
            "active_scopes": list(self.active_scopes),
        }


@dataclass(frozen=True, slots=True)
class ErrorResponse:
    """Machine-readable error emitted by the CLI. Never contains plaintext."""

    code: str
    message: str
    exit_code: int

    def to_dict(self) -> dict[str, Any]:
        return {"error": {"code": self.code, "message": self.message}}
