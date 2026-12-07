import pytest

from resurgimus.crypto import (
    b64decode,
    build_aad,
    decrypt,
    encrypt,
    generate_key,
    seal,
    unseal,
)
from resurgimus.errors import DecryptionError, ValidationError

AAD = build_aad("fact_0123456789abcdef", "a" * 32, "tpc_x", "ses_y")


def test_round_trip():
    key = generate_key()
    payload = encrypt("private memory", key, AAD)
    assert decrypt(payload.ciphertext, payload.nonce, key, AAD) == b"private memory"


def test_generated_keys_are_256_bit_and_unique():
    keys = {generate_key() for _ in range(100)}
    assert len(keys) == 100
    assert all(len(k) == 32 for k in keys)


def test_wrong_key_rejected():
    payload = encrypt("private memory", generate_key(), AAD)
    with pytest.raises(DecryptionError):
        decrypt(payload.ciphertext, payload.nonce, generate_key(), AAD)


def test_tampered_ciphertext_rejected():
    key = generate_key()
    payload = encrypt("private memory", key, AAD)
    tampered = bytes([payload.ciphertext[0] ^ 0x01]) + payload.ciphertext[1:]
    with pytest.raises(DecryptionError):
        decrypt(tampered, payload.nonce, key, AAD)


def test_tampered_nonce_rejected():
    key = generate_key()
    payload = encrypt("private memory", key, AAD)
    with pytest.raises(DecryptionError):
        decrypt(payload.ciphertext, bytes(12), key, AAD)


def test_associated_data_is_authenticated():
    key = generate_key()
    payload = encrypt("private memory", key, AAD)
    other = build_aad("fact_fedcba9876543210", "a" * 32, "tpc_x", "ses_y")
    with pytest.raises(DecryptionError):
        decrypt(payload.ciphertext, payload.nonce, key, other)


def test_nonce_is_fresh_for_every_encryption():
    key = generate_key()
    payloads = [encrypt("same text", key, AAD) for _ in range(1000)]
    assert len({p.nonce for p in payloads}) == 1000
    assert all(len(p.nonce) == 12 for p in payloads)
    assert len({p.ciphertext for p in payloads}) == 1000


@pytest.mark.parametrize("bad", [b"", b"x" * 16, b"x" * 24, b"x" * 31, b"x" * 33, "k" * 32])
def test_invalid_key_length_rejected(bad):
    with pytest.raises(ValidationError):
        encrypt("x", bad, AAD)


def test_invalid_nonce_length_rejected():
    key = generate_key()
    payload = encrypt("x", key, AAD)
    with pytest.raises(DecryptionError):
        decrypt(payload.ciphertext, payload.nonce[:8], key, AAD)


def test_failure_message_does_not_leak_plaintext():
    payload = encrypt("TOP-SECRET-PLAINTEXT", generate_key(), AAD)
    with pytest.raises(DecryptionError) as info:
        decrypt(payload.ciphertext, payload.nonce, generate_key(), AAD)
    assert "TOP-SECRET" not in str(info.value)


def test_base64_round_trip_and_invalid_input():
    payload = encrypt("x", generate_key(), AAD)
    ct, nonce = payload.encoded()
    assert b64decode(ct) == payload.ciphertext and b64decode(nonce) == payload.nonce
    with pytest.raises(DecryptionError):
        b64decode("not base64!!")


def test_aad_rejects_separator_injection():
    with pytest.raises(ValidationError):
        build_aad("fact|x", "k", "t", "s")


def test_legacy_seal_unseal_still_work():
    key, nonce, cipher = seal("private memory", "fact-1")
    assert unseal(key, nonce, cipher, "fact-1") == "private memory"
    with pytest.raises(DecryptionError):
        unseal(key, nonce, cipher, "fact-2")
