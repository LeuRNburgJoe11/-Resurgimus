import os
import stat

import pytest

from resurgimus.errors import KeyCorrupted, KeyNotFound, ValidationError
from resurgimus.keystore import KeyStore


def test_create_and_get(keystore):
    key_id, key = keystore.create_key()
    assert len(key) == 32
    assert keystore.get_key(key_id) == key
    assert keystore.key_exists(key_id)


def test_every_key_is_unique(keystore):
    created = [keystore.create_key() for _ in range(50)]
    assert len({kid for kid, _ in created}) == 50
    assert len({k for _, k in created}) == 50


def test_delete_key(keystore):
    key_id, _ = keystore.create_key()
    assert keystore.delete_key(key_id) is True
    assert not keystore.key_exists(key_id)
    with pytest.raises(KeyNotFound):
        keystore.get_key(key_id)
    assert keystore.delete_key(key_id) is False  # idempotent


def test_missing_key(keystore):
    with pytest.raises(KeyNotFound):
        keystore.get_key("0" * 32)
    assert not keystore.key_exists("0" * 32)


def test_corrupted_key(keystore):
    key_id, _ = keystore.create_key()
    (keystore.directory / f"{key_id}.key").write_bytes(b"short")
    with pytest.raises(KeyCorrupted):
        keystore.get_key(key_id)


@pytest.mark.parametrize("bad", ["../secret", "..\\x", "/etc/passwd", "ABC", "", "0" * 31, None])
def test_malformed_key_ids_rejected(keystore, bad):
    with pytest.raises(ValidationError):
        keystore.get_key(bad)


def test_existing_key_is_never_overwritten(keystore):
    key_id, key = keystore.create_key()
    with pytest.raises(FileExistsError):
        keystore.put(key_id, os.urandom(32))
    assert keystore.get_key(key_id) == key


def test_no_temp_files_left_behind(keystore):
    keystore.create_key()
    assert not [p for p in keystore.directory.iterdir() if p.suffix == ".tmp"]


def test_index_key_is_stable_across_instances(tmp_path):
    first = KeyStore(tmp_path / "k").index_key()
    assert KeyStore(tmp_path / "k").index_key() == first


def test_keystore_has_gitignore(keystore):
    assert (keystore.directory / ".gitignore").read_text().strip() == "*"


def test_keys_live_outside_database(tmp_path):
    store = KeyStore(tmp_path / "keys")
    key_id, _ = store.create_key()
    assert (tmp_path / "keys" / f"{key_id}.key").is_file()


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions only")
def test_restrictive_permissions(keystore):
    key_id, _ = keystore.create_key()
    assert stat.S_IMODE(keystore.directory.stat().st_mode) == 0o700
    assert stat.S_IMODE((keystore.directory / f"{key_id}.key").stat().st_mode) == 0o600
