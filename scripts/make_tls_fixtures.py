# SPDX-License-Identifier: Apache-2.0
"""Generate TLS certificate, CRL and OCSP fixtures for the TypeScript port.

Run with Python 3.12 + cryptography 51.x. The fixture construction mirrors the
reference tests in algovoi-bubble-production tests/test_tls_revocation.py so the
TypeScript port is checked against the same certificate shapes.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _issue_ca(common_name: str):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=365 * 50))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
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
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _issue_leaf(
    common_name: str | None,
    ca_key,
    ca_cert,
    usage,
    *,
    dns=None,
    extra_common_name=None,
    san_ip="127.0.0.1",
    san_dns=None,
    expired=False,
):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    attributes = []
    if common_name is not None:
        attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name))
    if extra_common_name is not None:
        attributes.append(
            x509.NameAttribute(NameOID.COMMON_NAME, extra_common_name)
        )
    if not attributes:
        attributes.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, "No CN"))
    names = []
    if san_ip is not None:
        names.append(x509.IPAddress(ipaddress.ip_address(san_ip)))
    for entry in ([dns] if dns else []) + list(san_dns or []):
        names.append(x509.DNSName(entry))
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name(attributes))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=2 if expired else 0, hours=1))
        .not_valid_after(
            now - timedelta(days=1) if expired else now + timedelta(days=365 * 10)
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
    )
    if names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(names), critical=False
        )
    cert = builder.sign(ca_key, hashes.SHA256())
    return key, cert


def _write_crl(
    path: Path,
    signer_key,
    issuer_cert,
    revoked=(),
    *,
    last_delta=timedelta(minutes=-1),
    next_delta=timedelta(days=1),
    issuer_name=None,
    with_next=True,
):
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer_name or issuer_cert.subject)
        .last_update(now + last_delta)
    )
    if with_next:
        builder = builder.next_update(now + next_delta)
    for serial in revoked:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(now)
            .build()
        )
    crl = builder.sign(signer_key, hashes.SHA256())
    path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))


def _ocsp_bytes(
    ca_key,
    ca_cert,
    cert,
    *,
    signer_key=None,
    status=ocsp.OCSPCertStatus.GOOD,
    this_delta=timedelta(0),
    next_delta=timedelta(minutes=30),
):
    now = datetime.now(timezone.utc)
    builder = (
        ocsp.OCSPResponseBuilder()
        .add_response(
            cert=cert,
            issuer=ca_cert,
            algorithm=hashes.SHA256(),
            cert_status=status,
            this_update=now + this_delta,
            next_update=now + next_delta,
            revocation_time=now if status == ocsp.OCSPCertStatus.REVOKED else None,
            revocation_reason=None,
        )
        .responder_id(ocsp.OCSPResponderEncoding.HASH, ca_cert)
    )
    response = builder.sign(signer_key or ca_key, hashes.SHA256())
    return response.public_bytes(serialization.Encoding.DER)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    ca_key, ca_cert = _issue_ca("Revocation Test CA")
    rogue_key, rogue_cert = _issue_ca("Rogue CA")
    server_key, server_cert = _issue_leaf(
        "broker.test", ca_key, ca_cert, ExtendedKeyUsageOID.SERVER_AUTH, dns="broker.test"
    )
    client_key, client_cert = _issue_leaf(
        "app-a", ca_key, ca_cert, ExtendedKeyUsageOID.CLIENT_AUTH, dns="app-a.test"
    )
    wrong_key, wrong_cert = _issue_leaf(
        "app-b", rogue_key, rogue_cert, ExtendedKeyUsageOID.CLIENT_AUTH, dns="app-b.test"
    )
    client_wrong_cn_key, client_wrong_cn = _issue_leaf(
        "app-b", ca_key, ca_cert, ExtendedKeyUsageOID.CLIENT_AUTH
    )
    client_no_cn_key, client_no_cn = _issue_leaf(
        None, ca_key, ca_cert, ExtendedKeyUsageOID.CLIENT_AUTH
    )
    client_dup_cn_key, client_dup_cn = _issue_leaf(
        "app-a", ca_key, ca_cert, ExtendedKeyUsageOID.CLIENT_AUTH, extra_common_name="app-b"
    )
    client_wrong_eku_key, client_wrong_eku = _issue_leaf(
        "app-a", ca_key, ca_cert, ExtendedKeyUsageOID.SERVER_AUTH
    )
    client_expired_key, client_expired = _issue_leaf(
        "app-a", ca_key, ca_cert, ExtendedKeyUsageOID.CLIENT_AUTH, expired=True
    )
    server_wrong_san_key, server_wrong_san = _issue_leaf(
        "broker.test",
        ca_key,
        ca_cert,
        ExtendedKeyUsageOID.SERVER_AUTH,
        san_ip=None,
        san_dns=["wrong.test"],
    )
    server_wrong_eku_key, server_wrong_eku = _issue_leaf(
        "broker.test",
        ca_key,
        ca_cert,
        ExtendedKeyUsageOID.CLIENT_AUTH,
        dns="broker.test",
    )
    server_expired_key, server_expired = _issue_leaf(
        "broker.test",
        ca_key,
        ca_cert,
        ExtendedKeyUsageOID.SERVER_AUTH,
        dns="broker.test",
        expired=True,
    )

    def pem(path, obj):
        path.write_bytes(obj.public_bytes(serialization.Encoding.PEM))

    def keypem(path, key):
        path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )

    pem(out / "ca.pem", ca_cert)
    pem(out / "rogue-ca.pem", rogue_cert)
    pem(out / "server.pem", server_cert)
    keypem(out / "server.key", server_key)
    pem(out / "client.pem", client_cert)
    keypem(out / "client.key", client_key)
    pem(out / "wrong-client.pem", wrong_cert)
    keypem(out / "wrong-client.key", wrong_key)
    for name, key, cert in [
        ("client-wrong-cn", client_wrong_cn_key, client_wrong_cn),
        ("client-no-cn", client_no_cn_key, client_no_cn),
        ("client-dup-cn", client_dup_cn_key, client_dup_cn),
        ("client-wrong-eku", client_wrong_eku_key, client_wrong_eku),
        ("client-expired", client_expired_key, client_expired),
        ("server-wrong-san", server_wrong_san_key, server_wrong_san),
        ("server-wrong-eku", server_wrong_eku_key, server_wrong_eku),
        ("server-expired", server_expired_key, server_expired),
    ]:
        pem(out / f"{name}.pem", cert)
        keypem(out / f"{name}.key", key)
    (out / "ca.der").write_bytes(ca_cert.public_bytes(serialization.Encoding.DER))
    (out / "server.der").write_bytes(server_cert.public_bytes(serialization.Encoding.DER))
    (out / "client.der").write_bytes(client_cert.public_bytes(serialization.Encoding.DER))

    _write_crl(out / "crl-good.pem", ca_key, ca_cert)
    _write_crl(out / "crl-revoked.pem", ca_key, ca_cert, (server_cert.serial_number,))
    _write_crl(out / "crl-revoked-client.pem", ca_key, ca_cert, (client_cert.serial_number,))
    _write_crl(
        out / "crl-stale.pem",
        ca_key,
        ca_cert,
        last_delta=timedelta(hours=-2),
        next_delta=timedelta(hours=-1),
    )
    _write_crl(
        out / "crl-future.pem",
        ca_key,
        ca_cert,
        last_delta=timedelta(hours=2),
        next_delta=timedelta(days=1),
    )
    _write_crl(
        out / "crl-wrong-issuer.pem",
        rogue_key,
        rogue_cert,
        issuer_name=rogue_cert.subject,
    )
    _write_crl(
        out / "crl-bad-sig.pem",
        rogue_key,
        ca_cert,
        issuer_name=ca_cert.subject,
    )

    (out / "ocsp-good.der").write_bytes(_ocsp_bytes(ca_key, ca_cert, server_cert))
    (out / "ocsp-revoked.der").write_bytes(
        _ocsp_bytes(ca_key, ca_cert, server_cert, status=ocsp.OCSPCertStatus.REVOKED)
    )
    (out / "ocsp-unknown.der").write_bytes(
        _ocsp_bytes(ca_key, ca_cert, server_cert, status=ocsp.OCSPCertStatus.UNKNOWN)
    )
    (out / "ocsp-stale.der").write_bytes(
        _ocsp_bytes(
            ca_key,
            ca_cert,
            server_cert,
            this_delta=timedelta(hours=-2),
            next_delta=timedelta(hours=-1),
        )
    )
    (out / "ocsp-future.der").write_bytes(
        _ocsp_bytes(
            ca_key,
            ca_cert,
            server_cert,
            this_delta=timedelta(hours=2),
            next_delta=timedelta(hours=3),
        )
    )
    (out / "ocsp-wrong-serial.der").write_bytes(_ocsp_bytes(ca_key, ca_cert, client_cert))
    forged = bytearray((out / "ocsp-good.der").read_bytes())
    forged[-1] ^= 1
    (out / "ocsp-bad-sig.der").write_bytes(bytes(forged))
    (out / "ocsp-unsuccessful.der").write_bytes(
        ocsp.OCSPResponseBuilder.build_unsuccessful(
            ocsp.OCSPResponseStatus.UNAUTHORIZED
        ).public_bytes(serialization.Encoding.DER)
    )

    now = datetime.now(timezone.utc)
    ocsp_req = (
        ocsp.OCSPRequestBuilder()
        .add_certificate(server_cert, ca_cert, hashes.SHA256())
        .build()
        .public_bytes(serialization.Encoding.DER)
    )
    manifest = {
        "generated_at": now.isoformat(),
        "generated_at_epoch": int(now.timestamp()),
        "ca_subject_der_sha256": hashlib.sha256(
            ca_cert.subject.public_bytes()
        ).hexdigest(),
        "server_serial": server_cert.serial_number,
        "client_serial": client_cert.serial_number,
        "ocsp_request_der_hex": ocsp_req.hex(),
        "files": {},
    }
    for path in sorted(out.iterdir()):
        if path.is_file() and path.name != "manifest.json":
            data = path.read_bytes()
            manifest["files"][path.name] = {
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {len(manifest['files'])} files to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
