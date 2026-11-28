"""The X.509 certificates of the test PKI: a self-signed CSCA and the document signer it issues."""
import hashlib

from synthetic_passport import der


def name(country, organization, common_name):
    def attribute(oid, value):
        return der.set_of(der.sequence(der.oid(oid), value))

    return der.sequence(
        attribute("2.5.4.6", der.printable_string(country)),
        attribute("2.5.4.10", der.utf8_string(organization)),
        attribute("2.5.4.3", der.utf8_string(common_name)),
    )


def _key_identifier(key):
    return hashlib.sha1(key.public_key_bytes()).digest()


def _extension(oid, critical, value):
    parts = [der.oid(oid)] + ([der.boolean(True)] if critical else []) + [der.octet_string(value)]
    return der.sequence(*parts)


def _extensions(subject_key, issuer_key, is_ca):
    # keyUsage bits: keyCertSign and cRLSign for a CA, digitalSignature for a document signer
    key_usage = der.bit_string(b"\x06", unused_bits=1) if is_ca else der.bit_string(b"\x80", unused_bits=7)
    extensions = [
        _extension("2.5.29.14", False, der.octet_string(_key_identifier(subject_key))),
        _extension("2.5.29.35", False, der.sequence(der.tlv(0x80, _key_identifier(issuer_key)))),
        _extension("2.5.29.15", True, key_usage),
    ]
    if is_ca:
        extensions.append(_extension("2.5.29.19", True, der.sequence(der.boolean(True), der.integer(0))))
    return der.explicit(3, der.sequence(*extensions))


class Certificate:
    """A certificate and the parts of it that the circuits take as inputs."""

    def __init__(self, tbs, signature_algorithm, signature, issuer_name, serial, not_after):
        self.tbs = tbs
        self.signature = signature
        self.issuer_name = issuer_name
        self.serial = serial
        self.not_after = not_after
        self.der = der.sequence(tbs, signature_algorithm, der.bit_string(signature))


def issue(subject_name, subject_key, issuer_name, issuer_key, hash_name, serial, not_before, not_after, is_ca):
    signature_algorithm = issuer_key.signature_algorithm(hash_name)
    tbs = der.sequence(
        der.explicit(0, der.integer(2)),  # version 3
        der.integer(serial),
        signature_algorithm,
        issuer_name,
        der.sequence(der.time(not_before), der.time(not_after)),
        subject_name,
        subject_key.public_key_info(),
        _extensions(subject_key, issuer_key, is_ca),
    )
    signature = issuer_key.sign(hash_name, tbs)
    return Certificate(tbs, signature_algorithm, signature, issuer_name, serial, not_after)
