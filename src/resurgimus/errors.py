"""Structured exceptions.

Messages never contain plaintext memory content, key material, or topic names.
They may contain opaque identifiers (fact_id, scope_id, consent_id).
Each error carries a stable ``code`` and a CLI ``exit_code``.
"""

from __future__ import annotations


class ResurgimusError(Exception):
    """Base class for all application errors."""

    code = "error"
    exit_code = 1


class ValidationError(ResurgimusError, ValueError):
    """Caller supplied invalid input (bad scope id, empty text, ...)."""

    code = "invalid_input"
    exit_code = 2


class AccessDenied(ResurgimusError):
    """The scope has no active, unexpired consent for the requested memory.

    Deliberately does not reveal whether the fact exists, was revoked,
    expired, or was forgotten: a scope learns nothing it is not entitled to.
    """

    code = "access_denied"
    exit_code = 3


class FactNotFound(ResurgimusError):
    """Owner-level operation referenced an unknown fact id."""

    code = "not_found"
    exit_code = 4


class FactForgotten(ResurgimusError):
    """Owner-level operation referenced a fact that was cryptographically erased."""

    code = "forgotten"
    exit_code = 5


class StorageError(ResurgimusError):
    """The graph database could not be opened or a query failed."""

    code = "storage_error"
    exit_code = 6


class DatabaseNotFound(StorageError):
    """The database file does not exist and creation was not requested."""

    code = "database_not_found"


class DatabaseLocked(StorageError):
    """Another process holds the single-writer lock on the database."""

    code = "database_locked"


class KeystoreError(ResurgimusError):
    """Base class for keystore failures."""

    code = "keystore_error"
    exit_code = 7


class KeyNotFound(KeystoreError):
    """No key is stored under the requested key id (e.g. it was destroyed)."""

    code = "key_not_found"


class KeyCorrupted(KeystoreError):
    """A key file exists but does not contain a valid 256-bit key."""

    code = "key_corrupted"


class DecryptionError(ResurgimusError):
    """Authenticated decryption failed (wrong key, tampered data or metadata)."""

    code = "decryption_failed"
    exit_code = 8
