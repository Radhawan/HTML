"""Encryption at rest: AES-256-GCM with key identifiers, so keys can be rotated.

Record: 1 byte version | 4 byte key id | 12 byte nonce | ciphertext+tag. The associated data binds a
value to its column, so a ciphertext cannot be moved to another place in the database.
"""
from __future__ import annotations

import hashlib
import json
import os
import zlib
from functools import lru_cache
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import LargeBinary
from sqlalchemy.types import TypeDecorator

from .config import settings


class DecryptError(RuntimeError):
    pass


@lru_cache
def _ring() -> tuple[bytes, dict[bytes, AESGCM]]:
    keys = settings().keys()
    ids = [hashlib.sha256(b"fwa-key-id" + k).digest()[:4] for k in keys]
    return ids[0], {i: AESGCM(k) for i, k in zip(ids, keys)}


def encrypt(data: bytes, label: str) -> bytes:
    kid, ring = _ring()
    nonce = os.urandom(12)
    return b"\x01" + kid + nonce + ring[kid].encrypt(nonce, zlib.compress(data, 6), label.encode())


def decrypt(blob: bytes, label: str) -> bytes:
    _, ring = _ring()
    if len(blob) < 33 or blob[0] != 1 or blob[1:5] not in ring:
        raise DecryptError("unknown key or format")
    try:
        return zlib.decompress(ring[blob[1:5]].decrypt(blob[5:17], blob[17:], label.encode()))
    except (InvalidTag, zlib.error):
        raise DecryptError("integrity check failed") from None


def current_key_id() -> bytes:
    return _ring()[0]


class EncryptedBytes(TypeDecorator):
    impl = LargeBinary
    cache_ok = True

    def __init__(self, label: str):
        super().__init__()
        self.label = label

    def process_bind_param(self, value: bytes | None, dialect: Any) -> bytes | None:
        return None if value is None else encrypt(value, self.label)

    def process_result_value(self, value: bytes | None, dialect: Any) -> bytes | None:
        return None if value is None else decrypt(bytes(value), self.label)


class EncryptedJSON(EncryptedBytes):
    cache_ok = True

    def process_bind_param(self, value: Any, dialect: Any) -> bytes | None:
        return None if value is None else encrypt(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode(), self.label)

    def process_result_value(self, value: bytes | None, dialect: Any) -> Any:
        return None if value is None else json.loads(decrypt(bytes(value), self.label))
