"""AES-256-GCM authenticated encryption (via the ``cryptography`` package).

* Keys are 256-bit and come from ``AESGCM.generate_key`` (OS CSPRNG).
* Every encryption uses a fresh random 96-bit nonce from ``os.urandom``.
  With a unique key per fact and few encryptions per key, random-nonce
  collision risk is negligible.
* Associated data binds the ciphertext to immutable metadata (fact id, key
  id, topic reference, session id), so ciphertext copied onto another fact
  node fails authentication.
* No custom primitives; no key or plaintext is ever logged or put in an
  exception message.
"""

from __future__ import annotations

import base64
import binascii
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import DecryptionError, ValidationError

KEY_BYTES = 32
NONCE_BYTES = 12
AAD_VERSION = "resurgimus/v1"


@dataclass(frozen=True, slots=True)
class EncryptedPayload:
    ciphertext: bytes  # includes the 16-byte GCM tag
    nonce: bytes

    def encoded(self) -> tuple[str, str]:
        """Return ``(ciphertext_b64, nonce_b64)`` for storage as graph properties."""
        return b64encode(self.ciphertext), b64encode(self.nonce)


def generate_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def _check_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_BYTES:
        raise ValidationError("encryption key must be exactly 32 bytes (AES-256)")


def encrypt(plaintext: str | bytes, key: bytes, associated_data: bytes) -> EncryptedPayload:
    _check_key(key)
    data = plaintext.encode("utf-8") if isinstance(plaintext, str) else bytes(plaintext)
    nonce = os.urandom(NONCE_BYTES)
    return EncryptedPayload(AESGCM(bytes(key)).encrypt(nonce, data, associated_data), nonce)


def decrypt(ciphertext: bytes, nonce: bytes, key: bytes, associated_data: bytes) -> bytes:
    _check_key(key)
    if len(nonce) != NONCE_BYTES:
        raise DecryptionError("invalid nonce length")
    try:
        return AESGCM(bytes(key)).decrypt(nonce, ciphertext, associated_data)
    except InvalidTag:
        raise DecryptionError("authentication failed: wrong key or tampered data") from None


def build_aad(fact_id: str, key_id: str, topic_ref: str, session_id: str) -> bytes:
    """Canonical associated data for a fact. All parts are opaque identifiers."""
    for part in (fact_id, key_id, topic_ref, session_id):
        if "|" in part:
            raise ValidationError("identifiers must not contain '|'")
    return "|".join((AAD_VERSION, fact_id, key_id, topic_ref, session_id)).encode("ascii")


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(data: str) -> bytes:
    try:
        return base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError, TypeError):
        raise DecryptionError("stored ciphertext is not valid base64") from None


# --- Backwards-compatible helpers from the original starter ------------------


def seal(plaintext: str, fact_id: str) -> tuple[bytes, str, str]:
    """Generate a key and encrypt; returns ``(key, nonce_b64, ciphertext_b64)``."""
    key = generate_key()
    payload = encrypt(plaintext, key, fact_id.encode("utf-8"))
    ciphertext_b64, nonce_b64 = payload.encoded()
    return key, nonce_b64, ciphertext_b64


def unseal(key: bytes, nonce: str, ciphertext: str, fact_id: str) -> str:
    return decrypt(b64decode(ciphertext), b64decode(nonce), key, fact_id.encode("utf-8")).decode(
        "utf-8"
    )
