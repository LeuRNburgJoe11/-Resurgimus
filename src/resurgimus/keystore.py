"""Filesystem-backed key storage, deliberately separate from the ``.rl`` graph.

Layout::

    <keystore_dir>/
        .gitignore          contains "*" so keys are never committed by accident
        index.key           HMAC key used to derive opaque Topic references
        <key_id>.key        one raw 32-byte AES-256 key per fact

Security notes (prototype):

* Not an HSM or OS keychain. Anyone who can read this directory can decrypt
  every non-forgotten fact whose ciphertext they also hold.
* On POSIX the directory is ``0700`` and key files ``0600``. On Windows the
  files inherit the ACL of the parent folder (normally only the current user
  under the user profile); no extra ACL is applied.
* ``delete_key`` overwrites the file with random bytes, fsyncs, then unlinks.
  This is best effort only: SSD wear levelling, copy-on-write filesystems,
  cloud-sync folders (e.g. OneDrive), backups, snapshots and any previously
  copied key file can still retain the old key. Cryptographic erasure is
  only as strong as your control over copies of the key.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import secrets
from pathlib import Path

from .crypto import KEY_BYTES, generate_key
from .errors import KeyCorrupted, KeyNotFound, KeystoreError, ValidationError

log = logging.getLogger(__name__)

_KEY_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_INDEX_KEY_NAME = "index.key"


class KeyStore:
    def __init__(self, directory: str | Path):
        self.directory = Path(directory)
        try:
            self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            if os.name == "posix":
                self.directory.chmod(0o700)
            gitignore = self.directory / ".gitignore"
            if not gitignore.exists():
                gitignore.write_text("*\n", encoding="ascii")
        except OSError as exc:
            raise KeystoreError(f"cannot initialise keystore directory: {exc.strerror}") from None

    # --- public API ----------------------------------------------------------

    def create_key(self) -> tuple[str, bytes]:
        """Generate and persist a fresh 256-bit key. Returns ``(key_id, key)``."""
        key_id = secrets.token_hex(16)
        key = generate_key()
        self._write_atomic(self._path(key_id), key)
        return key_id, key

    def get_key(self, key_id: str) -> bytes:
        return self._read(self._path(key_id))

    def key_exists(self, key_id: str) -> bool:
        return self._path(key_id).is_file()

    def delete_key(self, key_id: str) -> bool:
        """Destroy a key. Returns True if a key was removed, False if none existed."""
        path = self._path(key_id)
        if not path.exists():
            return False
        try:
            size = path.stat().st_size
            with open(path, "r+b") as handle:  # best-effort overwrite before unlink
                handle.write(secrets.token_bytes(max(size, KEY_BYTES)))
                handle.flush()
                os.fsync(handle.fileno())
        except OSError:
            log.warning("could not overwrite key %s before deletion", key_id)
        try:
            path.unlink()
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise KeystoreError(f"failed to delete key {key_id}: {exc.strerror}") from None
        return True

    def index_key(self) -> bytes:
        """Return the HMAC key for opaque topic references, creating it once."""
        path = self.directory / _INDEX_KEY_NAME
        if not path.exists():
            with contextlib.suppress(FileExistsError):
                self._write_atomic(path, generate_key())
        return self._read(path)

    # --- original starter API (kept for compatibility) -----------------------

    def put(self, key_id: str, key: bytes) -> None:
        if len(key) != KEY_BYTES:
            raise ValidationError("key must be 32 bytes")
        self._write_atomic(self._path(key_id), key)

    def get(self, key_id: str) -> bytes:
        return self.get_key(key_id)

    def destroy(self, key_id: str) -> None:
        self.delete_key(key_id)

    # --- internals -----------------------------------------------------------

    def _path(self, key_id: str) -> Path:
        if not isinstance(key_id, str) or not _KEY_ID_RE.match(key_id):
            # Also blocks path traversal ("../x") and absolute paths.
            raise ValidationError("malformed key id")
        return self.directory / f"{key_id}.key"

    def _read(self, path: Path) -> bytes:
        try:
            data = path.read_bytes()
        except FileNotFoundError:
            raise KeyNotFound("key not present in keystore") from None
        except OSError as exc:
            raise KeystoreError(f"cannot read key: {exc.strerror}") from None
        if len(data) != KEY_BYTES:
            raise KeyCorrupted("key file has an invalid length")
        return data

    def _write_atomic(self, path: Path, data: bytes) -> None:
        """Write to a temp file in the same directory, fsync, then link into place.

        ``os.link`` fails if the destination exists, so an existing key is
        never silently replaced.
        """
        tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
        try:
            fd = os.open(
                tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600
            )
            with os.fdopen(fd, "wb") as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            try:
                os.link(tmp, path)
            except FileExistsError:
                raise
            except OSError:
                # Filesystems without hard links: fall back to an exclusive rename.
                if path.exists():
                    raise FileExistsError(str(path)) from None
                os.replace(tmp, path)
        except FileExistsError:
            raise
        except OSError as exc:
            raise KeystoreError(f"failed to write key: {exc.strerror}") from None
        finally:
            with contextlib.suppress(FileNotFoundError):
                tmp.unlink()
