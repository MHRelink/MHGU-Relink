# SPDX-License-Identifier: GPL-3.0-only
# Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

"""Ed25519 server identity and the ed25519:<fingerprint> id."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .protocol import CODE_ALPHABET, FED_ID_PREFIX


def identity_id(public: bytes) -> str:
    digest = hashlib.sha256(public).digest()
    return FED_ID_PREFIX + "".join(chr(CODE_ALPHABET[digest[i] % 32]) for i in range(16))


@dataclass
class Identity:
    private: Ed25519PrivateKey
    public: bytes
    id: str

    @classmethod
    def load(cls, path: str) -> "Identity":
        if not path:
            seed = os.urandom(32)
        else:
            try:
                data = open(path, "rb").read()
            except FileNotFoundError:
                seed = os.urandom(32)
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(seed)
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    pass
            else:
                if len(data) != 32:
                    raise ValueError(f"{path}: an identity file must be exactly 32 bytes")
                seed = data
        private = Ed25519PrivateKey.from_private_bytes(seed)
        public = private.public_key().public_bytes_raw()
        return cls(private, public, identity_id(public))

    def sign(self, *parts: bytes) -> bytes:
        return self.private.sign(b"".join(parts))

    @staticmethod
    def verify(public: bytes, signature: bytes, *parts: bytes) -> bool:
        try:
            Ed25519PublicKey.from_public_bytes(public).verify(signature, b"".join(parts))
            return True
        except (InvalidSignature, ValueError):
            return False


def hex_bytes(data: bytes) -> str:
    return data.hex()


def unhex(text: str) -> bytes | None:
    try:
        return bytes.fromhex(text)
    except ValueError:
        return None
