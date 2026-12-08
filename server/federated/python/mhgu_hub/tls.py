# SPDX-License-Identifier: GPL-3.0-only
# Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

"""TLS 1.3 for the MHGF v3 control plane.

A throwaway self-signed certificate is derived from the Ed25519 server identity
(CN = ``ed25519:<id>``), written to 0600 temporary files for ``ssl.SSLContext``
and removed again on shutdown. The certificate is used for encryption only:
clients run with ``CERT_NONE`` / ``check_hostname = False`` and the peer's
identity is proven by the HELLO3/CHALLENGE3/AUTH3 signatures instead.
"""

from __future__ import annotations

import datetime
import os
import ssl
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from .identity import Identity

TLS_COMMON_NAME = "mhgu-hub"


class ControlTLS:
    def __init__(self, identity: Identity):
        self.identity = identity
        self._paths: list[str] = []
        cert_pem, key_pem = self._certificate()
        cert_path = self._tempfile(cert_pem)
        key_path = self._tempfile(key_pem)
        try:
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.minimum_version = ssl.TLSVersion.TLSv1_3
            server.options |= ssl.OP_NO_COMPRESSION
            server.load_cert_chain(cert_path, key_path)
        except Exception:
            self.close()
            raise
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.check_hostname = False
        client.verify_mode = ssl.CERT_NONE
        client.minimum_version = ssl.TLSVersion.TLSv1_3
        self._server = server
        self._client = client

    def _certificate(self) -> tuple[bytes, bytes]:
        key = self.identity.private
        if not isinstance(key, Ed25519PrivateKey):
            raise TypeError("the control plane needs an Ed25519 identity")
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, self.identity.id)])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(TLS_COMMON_NAME)]), critical=False)
            # Ed25519 signs the certificate directly; cryptography expects algorithm None here.
            .sign(key, None)
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        key_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        return cert_pem, key_pem

    def _tempfile(self, data: bytes) -> str:
        fd, path = tempfile.mkstemp(prefix="mhgu-hub-control-", suffix=".pem")
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, data)
        finally:
            os.close(fd)
        self._paths.append(path)
        return path

    def server_context(self) -> ssl.SSLContext:
        return self._server

    def client_context(self) -> ssl.SSLContext:
        return self._client

    def close(self):
        for path in self._paths:
            try:
                os.unlink(path)
            except OSError:
                pass
        self._paths.clear()
