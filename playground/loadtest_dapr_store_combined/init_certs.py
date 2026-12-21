"""Generate a local CA and PKCS12 server certificate for Lowkey Vault."""

from __future__ import annotations

import ipaddress
import logging
import os
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("playground.loadtest.init_certs")

SYSTEM_CA_BUNDLE = Path("/etc/ssl/certs/ca-certificates.crt")


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    try:
        tmp.write_bytes(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def ensure_certs(certs_dir: Path, keystore_password: str) -> None:
    ca_path = certs_dir / "ca.pem"
    p12_path = certs_dir / "server.p12"
    if ca_path.is_file() and p12_path.is_file():
        logger.info("Certificates already exist in %s; skipping generation", certs_dir)
        return

    now = datetime.now(UTC)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dapr-ledger-loadtest-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "loadtest.vault.azure.net")])
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName("loadtest.vault.azure.net"),
            x509.DNSName("lowkey-vault"),
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ]
    )
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(san, critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    if SYSTEM_CA_BUNDLE.is_file():
        try:
            sys_pem = SYSTEM_CA_BUNDLE.read_bytes()
            if not sys_pem.endswith(b"\n"):
                sys_pem += b"\n"
            ca_bundle = sys_pem + ca_pem
        except OSError:
            ca_bundle = ca_pem
    else:
        ca_bundle = ca_pem

    p12_bytes = pkcs12.serialize_key_and_certificates(
        name=b"lowkey-vault",
        key=server_key,
        cert=server_cert,
        cas=[ca_cert],
        encryption_algorithm=serialization.BestAvailableEncryption(
            keystore_password.encode("utf-8")
        ),
    )

    _atomic_write_bytes(ca_path, ca_bundle, mode=0o644)
    _atomic_write_bytes(p12_path, p12_bytes, mode=0o644)
    logger.info("Generated CA bundle %s and server keystore %s", ca_path, p12_path)


def main() -> None:
    certs_dir = Path(os.getenv("CERTS_DIR", "/data/certs"))
    password = os.getenv("VAULT_KEYSTORE_PASSWORD", "changeit")
    ensure_certs(certs_dir, password)


if __name__ == "__main__":
    main()
