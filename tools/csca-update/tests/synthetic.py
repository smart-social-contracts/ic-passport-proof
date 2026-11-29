"""Synthetic publishers, CSCAs and master lists for the tests. Nothing here touches the network or real data."""
import datetime as dt
import functools
import hashlib
import io
import json
import math
import zipfile

from asn1crypto import cms, core, x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID, ObjectIdentifier

UTC = dt.timezone.utc
ICAO_ML = "2.23.136.1.1.2"
ICAO_ML_SIGNER = "2.23.136.1.1.3"
LONG_AGO = dt.datetime(2015, 1, 1, tzinfo=UTC)
FAR_AWAY = dt.datetime(2045, 1, 1, tzinfo=UTC)
SIGNED_AT = dt.datetime(2026, 11, 1, 12, 0, 0, tzinfo=UTC)
CREATED_AT = dt.datetime(2026, 11, 29, 0, 0, 0, tzinfo=UTC)


@functools.lru_cache(maxsize=None)
def key(name, kind="ec"):
    """A key that is made once per test run and named, so that every test can ask for 'the same' key."""
    if kind == "rsa":
        return rsa.generate_private_key(65537, 2048)
    if kind == "rsa-e3":  # a CSCA key with public exponent 3 (the `_e3` circuits)
        return rsa.generate_private_key(3, 2048)
    if kind == "rsa-e17":  # a CSCA key with public exponent 17, which no circuit supports
        return _rsa_key_with_exponent(17)
    return ec.generate_private_key(ec.SECP256R1())


def _rsa_key_with_exponent(e):
    """cryptography generates only e = 3 or 65537, so build the key from the primes of a generated one."""
    while True:
        numbers = rsa.generate_private_key(65537, 2048).private_numbers()
        p, q = numbers.p, numbers.q
        lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
        if math.gcd(e, lam) == 1:
            break
    d = pow(e, -1, lam)
    return rsa.RSAPrivateNumbers(p, q, d, d % (p - 1), d % (q - 1), pow(q, -1, p),
                                 rsa.RSAPublicNumbers(e, p * q)).private_key()


def make_cert(cn, country, subject_key, *, issuer=None, not_before=LONG_AGO, not_after=FAR_AWAY, eku=None):
    """A CA certificate; self-signed unless `issuer` = (certificate, key) is given."""
    name = x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, country), x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer_cert, issuer_key = issuer or (None, subject_key)
    builder = (x509.CertificateBuilder().subject_name(name)
               .issuer_name(issuer_cert.subject if issuer_cert else name)
               .public_key(subject_key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(not_before).not_valid_after(not_after)
               .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(subject_key.public_key()), critical=False))
    if eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage([ObjectIdentifier(eku)]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def csca(country, cn=None, *, key_kind="ec", not_after=FAR_AWAY, tag=""):
    """DER of a self-signed CSCA. Different `tag` values give different keys, hence different certificates."""
    k = key(f"csca-{country}-{tag}", key_kind)
    return der(make_cert(cn or f"CSCA {country}", country, k, not_after=not_after))


class Publisher:
    """A country that publishes master lists: a CSCA and a list-signer certificate issued by it."""

    def __init__(self, name, *, signer_kind="ec", signer_eku=ICAO_ML_SIGNER, signer_not_before=LONG_AGO,
                 signer_not_after=FAR_AWAY):
        self.name = name
        self.csca_key = key(f"publisher-{name}")
        self.csca = make_cert(f"Publisher CSCA {name}", "ZZ", self.csca_key)
        self.signer_key = key(f"signer-{name}", signer_kind)
        self.signer = make_cert(f"Master List Signer {name}", "ZZ", self.signer_key, issuer=(self.csca, self.csca_key),
                                not_before=signer_not_before, not_after=signer_not_after, eku=signer_eku)
        self.csca_der = der(self.csca)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def _sign(private_key, digest, data):
    h = {"sha1": hashes.SHA1, "sha256": hashes.SHA256}[digest]()
    if isinstance(private_key, rsa.RSAPrivateKey):
        return private_key.sign(data, padding.PKCS1v15(), h), f"{digest}_rsa"
    return private_key.sign(data, ec.ECDSA(h)), f"{digest}_ecdsa"


class _Certs(core.SetOf):
    _child_spec = asn1_x509.Certificate


class _MasterList(core.Sequence):
    _fields = [("version", core.Integer), ("cert_list", _Certs)]


def master_list(publisher, entries, *, signed_at=SIGNED_AT, sid="issuer", digest="sha256", content_type=ICAO_ML,
                signed_payload=None, break_signature=False):
    """A signed master list (CMS SignedData, DER) carrying the certificates in `entries` (a list of DER).

    `signed_payload` signs different bytes than the list carries, and `break_signature` flips a signature bit:
    both give a list that must be refused.
    """
    payload = _MasterList({"version": 0, "cert_list": [asn1_x509.Certificate.load(d) for d in entries]}).dump()
    signer = asn1_x509.Certificate.load(der(publisher.signer))
    attrs = cms.CMSAttributes([
        cms.CMSAttribute({"type": "content_type", "values": [content_type]}),
        cms.CMSAttribute({"type": "signing_time", "values": [cms.Time({"utc_time": signed_at})]}),
        cms.CMSAttribute({"type": "message_digest",
                          "values": [hashlib.new(digest, signed_payload or payload).digest()]}),
    ])
    signature, signature_algorithm = _sign(publisher.signer_key, digest, attrs.dump())
    if break_signature:
        signature = signature[:-1] + bytes([signature[-1] ^ 1])
    identifier = (cms.SignerIdentifier({"subject_key_identifier": signer.key_identifier}) if sid == "ski" else
                  cms.SignerIdentifier({"issuer_and_serial_number": cms.IssuerAndSerialNumber(
                      {"issuer": signer.issuer, "serial_number": signer.serial_number})}))
    signer_info = cms.SignerInfo({
        "version": "v3" if sid == "ski" else "v1", "sid": identifier,
        "digest_algorithm": {"algorithm": digest}, "signed_attrs": attrs,
        "signature_algorithm": {"algorithm": signature_algorithm}, "signature": signature})
    signed_data = cms.SignedData({
        "version": "v3", "digest_algorithms": [{"algorithm": digest}],
        "encap_content_info": {"content_type": ICAO_ML, "content": payload},
        "certificates": [cms.CertificateChoices({"certificate": signer})],
        "signer_infos": [signer_info]})
    return cms.ContentInfo({"content_type": "signed_data", "content": signed_data}).dump()


def zipped(name, data):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr(name, data)
    return out.getvalue()


class Workspace:
    """A folder with lists, anchors and a sources.json that points at them with file: URLs."""

    def __init__(self, root):
        self.root = root
        (root / "lists").mkdir(parents=True)
        (root / "anchors").mkdir()
        self.entries = []

    def add_source(self, source_id, publisher, certs, *, zip_member=None, pin=None, fingerprints=None, **list_options):
        """Publish `certs` as a list of `publisher` (a zip if `zip_member` is the name inside it)."""
        data = master_list(publisher, certs, **list_options)
        (self.root / "lists" / source_id).write_bytes(zipped(zip_member, data) if zip_member else data)
        (self.root / "anchors" / f"{source_id}.der").write_bytes(publisher.csca_der)
        entry = {"id": source_id, "label": f"Test list {source_id}", "url": (self.root / "lists" / source_id).as_uri(),
                 "signer_ca": {"file": f"anchors/{source_id}.der",
                               "fingerprints": fingerprints or {"sha256": pin or sha256(publisher.csca_der)}}}
        if zip_member:
            entry["zip_member_suffix"] = ".ml"
        self.entries.append(entry)
        return entry

    def sources_file(self):
        path = self.root / "sources.json"
        path.write_text(json.dumps({"sources": self.entries}))
        return path
