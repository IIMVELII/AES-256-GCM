from __future__ import annotations

import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


MAGIC = b"AESFILE1"

SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16

HEADER_SIZE = len(MAGIC) + SALT_SIZE + NONCE_SIZE

MAX_PLAINTEXT_SIZE = 62 * 1024 * 1024 # limiting file size due to file loading into memory

SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1

class FileCryptoError(Exception):
    """Expected Failure in file encryption or decryption."""

class AuthenticationError(FileCryptoError):
    """Password is incorrect or encrypted file was changed."""


def _derive_key(password: str, salt: bytes) -> bytes:

    if not isinstance(password, str) or not password:
        raise ValueError("A non-empty password is required.")

    kdf = Scrypt(
        salt=salt,
        length=32,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
    )

    return kdf.derive(password.encode("utf-8"))

def _read_limited(path: Path, max_bytes: int) -> bytes:

    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)

    if len(data) > max_bytes:
        raise FileCryptoError("File is too large for this version (64 Mib plaintext limit).")

    return data

def _check_distinct_paths(source: Path, destination: Path) -> None:
    if source.resolve() == destination.resolve():
        raise FileCryptoError("Input and output paths must be different.")

def _write_new_file(destination: Path, data: bytes) -> None:

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_BINARY", 0)

    fd = os.open(destination, flags, 0o600)

    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())

    except Exception:
        destination.unlink(missing_ok=True)
        raise


def encrypt_file(source:str | Path, destination: str | Path, password:str) -> None:
    source = Path(source)
    destination = Path(destination)

    _check_distinct_paths(source, destination)

    plaintext = _read_limited(source, MAX_PLAINTEXT_SIZE)

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    header = MAGIC + salt + nonce

    key = _derive_key(password, salt)

    ciphertext_and_tag = AESGCM(key).encrypt(
        nonce,
        plaintext,
        header
    )

    _write_new_file(
        destination,
        header + ciphertext_and_tag )

def decrypt_file(source: str | Path, destination:str | Path, password: str ) -> None:
    
    source = Path(source)
    destination = Path(destination)
    _check_distinct_paths(source, destination)

    payload = _read_limited(source, MAX_PLAINTEXT_SIZE + HEADER_SIZE + TAG_SIZE)

    if len(payload) < HEADER_SIZE + TAG_SIZE or payload[:len(MAGIC)] != MAGIC:
        raise FileCryptoError(
            "Unrecognized or cut short."
        )

    header = payload[:HEADER_SIZE]
    salt = header [len(MAGIC):len(MAGIC) + SALT_SIZE]
    nonce = header[len(MAGIC) + SALT_SIZE:]
    ciphertext_and_tag = payload[HEADER_SIZE:]
    key = _derive_key(password, salt)

    try:
        plaintext = AESGCM(key).decrypt(
            nonce,
            ciphertext_and_tag,
            header
        )
    except InvalidTag as exc:
        raise AuthenticationError(
            "DDecryption failed: wrong password or file was modified."
        ) from exc

    _write_new_file(destination, plaintext)
