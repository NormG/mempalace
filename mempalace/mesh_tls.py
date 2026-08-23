"""TLS identity certs for the mesh join/data listener (Layer 1 Phase 2).

The device Ed25519 key is the certificate key. A peer is authentic when
the presented certificate's public key is an admitted member — not when a
CA signs it. Join uses the same cert without that membership check.
"""

from __future__ import annotations

import ssl
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from cryptography.x509.oid import NameOID

from .mesh_identity import get_identity, load_private_key, mesh_dir, normalize_public_key

CERT_FILENAME = "identity.crt"
KEY_FILENAME = "identity.tls.key"


def identity_cert_paths() -> tuple[Path, Path]:
    directory = mesh_dir()
    return directory / CERT_FILENAME, directory / KEY_FILENAME


def ensure_identity_cert() -> tuple[Path, Path]:
    """Write a self-signed Ed25519 cert for this identity if missing."""
    identity = get_identity(create=False)
    cert_path, key_path = identity_cert_paths()
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path

    private = load_private_key()
    host = identity.host
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
        .public_key(private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(private_key=private, algorithm=None)
    )
    directory = mesh_dir()
    directory.mkdir(parents=True, exist_ok=True)
    key_path.write_bytes(private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    key_path.chmod(0o600)
    cert_path.write_bytes(cert.public_bytes(Encoding.PEM))
    cert_path.chmod(0o644)
    return cert_path, key_path


def public_key_from_der_cert(der: bytes) -> str:
    """Return the Ed25519 public key hex embedded in a DER certificate."""
    cert = x509.load_der_x509_certificate(der)
    raw = cert.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return normalize_public_key(raw.hex())


def server_ssl_context() -> ssl.SSLContext:
    cert_path, key_path = ensure_identity_cert()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(str(cert_path), str(key_path))
    return ctx


def client_ssl_context() -> ssl.SSLContext:
    """TLS client that encrypts the pipe; membership pin happens after handshake."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx
