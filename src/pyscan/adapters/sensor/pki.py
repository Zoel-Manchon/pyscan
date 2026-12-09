"""The console's own certificate authority, and the TLS both ends of a sensor link use.

A console that takes sensors keeps a small CA of its own in its data folder:
an EC P-256 key that signs exactly two kinds of certificate, and nothing else.

- The console's server certificate, for TLS server authentication only.
- One certificate per enrolled sensor, for TLS client authentication only.
  The console decides its subject; whatever the sensor asked for is ignored.

Both ends then verify against that CA alone, never the system's store, so a
certificate from any public CA is worth nothing here. The extended key usage
keeps the two kinds apart: a sensor's certificate cannot pose as the console,
and the console's cannot pose as a sensor, because OpenSSL checks the purpose
of each chain it verifies. Host names are not checked: the CA is private and
issues one server certificate, so the name in it adds nothing the signature
does not already prove, and a console can move without re-enrolling a sensor.

Revocation is the console's own list: it maps each certificate's fingerprint
to a sensor, and a revoked sensor's link is refused after the handshake. No
CRL, no OCSP, nothing for a sensor to fetch.

Certificates are renewed before they end, never extended. A sensor asks over
its authenticated link (`domain.sensor_link`); the console renews its own
server certificate when it starts, and once a day while it runs, once it is
within `RENEW_DAYS` of its end. Sensors verify the console against the CA, not
a pinned certificate, so they notice nothing. No leaf outlives the CA.

Keys are written with mode 0600. On Windows that mode means little; keep the
data folder where only the account that runs pyscan can read it.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import os
import secrets
import ssl
from collections.abc import Iterable
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CA_DAYS = 3650
LEAF_DAYS = 825
RENEW_DAYS = 60  # a leaf this close to its end is renewed
DAY = 86_400.0
ORGANISATION = "pyscan"

PrivateKey = ec.EllipticCurvePrivateKey


class PkiError(Exception):
    """A key or certificate cannot be used, in one sentence."""


def new_key() -> PrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def key_pem(key: PrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def load_key(data: bytes) -> PrivateKey:
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError) as exc:
        raise PkiError("The private key cannot be read.") from exc
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise PkiError("The private key is not an EC key.")
    return key


def load_certificate(data: bytes | str) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(data.encode("ascii") if isinstance(data, str) else data)
    except (ValueError, UnicodeEncodeError) as exc:
        raise PkiError("The certificate cannot be read.") from exc


def certificate_pem(certificate: x509.Certificate) -> str:
    return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


def expires(certificate: x509.Certificate | bytes) -> float:
    """When a certificate (or its DER) stops being valid, as a Unix time."""
    try:
        parsed = x509.load_der_x509_certificate(certificate) if isinstance(certificate, bytes) else certificate
    except ValueError as exc:
        raise PkiError("The certificate cannot be read.") from exc
    return parsed.not_valid_after_utc.timestamp()


def due(certificate: x509.Certificate | bytes, now: float | None = None, days: float | None = None) -> bool:
    """Whether a certificate has `days` (by default `RENEW_DAYS`) or fewer left, and should be renewed."""
    now = datetime.datetime.now(datetime.UTC).timestamp() if now is None else now
    return expires(certificate) - now <= (RENEW_DAYS if days is None else days) * DAY


def fingerprint(certificate: x509.Certificate | bytes) -> str:
    """SHA-256 of the certificate's DER, lowercase hex: how the console names a sensor's certificate."""
    der = certificate if isinstance(certificate, bytes) else certificate.public_bytes(serialization.Encoding.DER)
    return hashlib.sha256(der).hexdigest()


def write_private(path: Path, data: bytes) -> None:
    """Write a key readable by its owner only, replacing any file there."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    os.replace(temporary, path)


def _name(common: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORGANISATION),
                      x509.NameAttribute(NameOID.COMMON_NAME, common[:64])])


def _validity(days: int, ca: x509.Certificate | None = None) -> tuple[datetime.datetime, datetime.datetime]:
    now = datetime.datetime.now(datetime.UTC)
    end = now + datetime.timedelta(days=days)
    if ca is not None:
        end = min(end, ca.not_valid_after_utc)  # a leaf never outlives the CA that vouches for it
    return now - datetime.timedelta(minutes=5), end


def _subject_names(names: Iterable[str]) -> list[x509.GeneralName]:
    out: list[x509.GeneralName] = []
    for name in dict.fromkeys(names):
        try:
            out.append(x509.IPAddress(ipaddress.ip_address(name.strip("[]"))))
        except ValueError:
            out.append(x509.DNSName(name))
    return out


def create_ca(common: str) -> tuple[PrivateKey, x509.Certificate]:
    key = new_key()
    start, end = _validity(CA_DAYS)
    name = _name(common)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                     crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, certificate


def _leaf(
    ca_key: PrivateKey,
    ca: x509.Certificate,
    public_key: ec.EllipticCurvePublicKey,
    common: str,
    usage: x509.ObjectIdentifier,
    names: Iterable[str] = (),
    days: int = LEAF_DAYS,
) -> x509.Certificate:
    start, end = _validity(days, ca)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(common))
        .issuer_name(ca.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=True, key_cert_sign=False,
                                     crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
    )
    alternative = _subject_names(names)
    if alternative:
        builder = builder.add_extension(x509.SubjectAlternativeName(alternative), critical=False)
    return builder.sign(ca_key, hashes.SHA256())


def make_csr(key: PrivateKey, common: str) -> str:
    request = x509.CertificateSigningRequestBuilder().subject_name(_name(common)).sign(key, hashes.SHA256())
    return request.public_bytes(serialization.Encoding.PEM).decode("ascii")


def issued_by(certificate: x509.Certificate, ca: x509.Certificate) -> bool:
    try:
        certificate.verify_directly_issued_by(ca)
    except (ValueError, TypeError, InvalidSignature):
        return False
    return True


def same_key(certificate: x509.Certificate, key: PrivateKey) -> bool:
    raw = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    return certificate.public_key().public_bytes(*raw) == key.public_key().public_bytes(*raw)


class Authority:
    """The console's CA and server certificate, kept in one folder, made on first use."""

    def __init__(self, folder: Path, names: Iterable[str]) -> None:
        self.folder = folder
        self.names = tuple(names)
        self.ca_path = folder / "ca.pem"
        self.ca_key_path = folder / "ca.key"
        self.cert_path = folder / "console.pem"
        self.key_path = folder / "console.key"
        try:
            if not (self.ca_path.exists() and self.ca_key_path.exists()):
                ca_key, ca = create_ca(f"pyscan console CA {secrets.token_hex(4)}")
                write_private(self.ca_key_path, key_pem(ca_key))
                self.ca_path.write_text(certificate_pem(ca), encoding="ascii")
                self.cert_path.unlink(missing_ok=True)
            self._ca_key = load_key(self.ca_key_path.read_bytes())
            self.ca = load_certificate(self.ca_path.read_bytes())
            if not (self.cert_path.exists() and self.key_path.exists()):
                self._issue_server()
            self.certificate = load_certificate(self.cert_path.read_bytes())
            if not issued_by(self.certificate, self.ca):
                raise PkiError(f"{self.cert_path} was not issued by {self.ca_path}: remove both and start again.")
            if not same_key(self.certificate, load_key(self.key_path.read_bytes())):
                self._issue_server()  # stopped between writing a renewed key and its certificate
                self.certificate = load_certificate(self.cert_path.read_bytes())
        except OSError as exc:
            raise PkiError(f"The sensor certificates in {folder} cannot be read or written: {exc}.") from exc
        self.renew_server()

    def _issue_server(self) -> None:
        key = new_key()
        server = _leaf(self._ca_key, self.ca, key.public_key(), "pyscan console", ExtendedKeyUsageOID.SERVER_AUTH,
                       self.names)
        # The key goes first: a console stopped between the two writes makes a fresh pair at its next start.
        write_private(self.key_path, key_pem(key))
        temporary = self.cert_path.with_name(self.cert_path.name + ".tmp")
        temporary.write_text(certificate_pem(server), encoding="ascii")
        os.replace(temporary, self.cert_path)

    def renew_server(self, now: float | None = None) -> bool:
        """Replace the console's own certificate when it is near its end; True when it did."""
        if not due(self.certificate, now):
            return False
        try:
            self._issue_server()
            self.certificate = load_certificate(self.cert_path.read_bytes())
        except OSError as exc:
            raise PkiError(f"The console's certificate in {self.folder} cannot be renewed: {exc}.") from exc
        return True

    @property
    def expires(self) -> float:
        return expires(self.certificate)

    @property
    def ca_expires(self) -> float:
        return expires(self.ca)

    @property
    def ca_pem(self) -> str:
        return certificate_pem(self.ca)

    @property
    def fingerprint(self) -> str:
        """The console certificate's fingerprint, which an enrollment token pins."""
        return fingerprint(self.certificate)

    def reload(self, context: ssl.SSLContext) -> None:
        """Have a listening context present the current certificate to the next peers."""
        context.load_cert_chain(self.cert_path, self.key_path)

    def sign(self, csr_pem: str, common: str) -> x509.Certificate:
        """A client certificate for the key in `csr_pem`, with a subject the console chose."""
        try:
            request = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
        except (ValueError, UnicodeEncodeError) as exc:
            raise PkiError("The certificate request cannot be read.") from exc
        if not request.is_signature_valid:
            raise PkiError("The certificate request is not signed by its own key.")
        public_key = request.public_key()
        if not isinstance(public_key, ec.EllipticCurvePublicKey) or public_key.curve.name != "secp256r1":
            raise PkiError("A sensor's key must be EC P-256.")
        return _leaf(self._ca_key, self.ca, public_key, common, ExtendedKeyUsageOID.CLIENT_AUTH)

    def server_context(self) -> ssl.SSLContext:
        """TLS for the sensor listener.

        A client certificate is verified when one is given, and the listener needs one for
        anything but enrolling.
        """
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(self.cert_path, self.key_path)
        context.load_verify_locations(cadata=self.ca_pem)
        context.verify_mode = ssl.CERT_OPTIONAL
        return context


def client_context(certificate: Path, key: Path, ca: Path) -> ssl.SSLContext:
    """TLS for an enrolled sensor: its own certificate out, the console's verified against the console's CA."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False  # the private CA issues one server certificate; see the module's docstring
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(ca))
    context.load_cert_chain(str(certificate), str(key))
    return context


def pinning_context() -> ssl.SSLContext:
    """TLS for enrolling, before the sensor holds the CA: the caller pins the console's certificate instead.

    The chain is not verified here because the sensor has nothing to verify it
    against yet. The caller compares the certificate's fingerprint with the
    one in the enrollment token before sending anything, and drops the link on
    a mismatch, which is a stronger check than a chain: one certificate only.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    # bandit B501: pinned by fingerprint before any byte is sent
    context.verify_mode = ssl.CERT_NONE  # nosec B501
    return context
