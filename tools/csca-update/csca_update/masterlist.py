"""Verify an ICAO 9303 master list (CMS SignedData) and read the CSCA certificates out of it.

The trust rule: the list's signer certificate must be issued by the publisher's CSCA that sources.json pins, and
must be marked for signing master lists. The CMS signature must verify under the signer certificate, and the signer
certificate must have been valid when the list was signed. A list that fails any step is refused as a whole.
"""
import datetime as dt
import hashlib
from dataclasses import dataclass

from asn1crypto import cms, core, x509

from .certs import DIGESTS, Cert, hex_sha256, verify_signature
from .errors import CscaUpdateError

ICAO_MASTER_LIST = "2.23.136.1.1.2"            # id-icao-cscaMasterList, the content type
ICAO_MASTER_LIST_SIGNER = "2.23.136.1.1.3"     # id-icao-mrtd-security-masterListSigningKey, extended key usage


class _CertSet(core.SetOf):
    _child_spec = x509.Certificate


class _CscaMasterList(core.Sequence):  # ICAO 9303-12: SEQUENCE { version INTEGER, certList SET OF Certificate }
    _fields = [("version", core.Integer), ("cert_list", _CertSet)]


@dataclass
class VerifiedList:
    sha256: str                  # of the list file as published (the CMS bytes)
    signer_subject: str
    signed_at: dt.datetime
    entries: int                 # certificates in the list, counting repeats
    certs: list                  # distinct readable certificates, as Cert
    unreadable: list             # (sha256 of the DER, reason) for entries we could not read


def verify_master_list(data, signer_ca):
    """Return the verified list, or raise CscaUpdateError. `signer_ca` is the pinned publisher CSCA, as a Cert."""
    try:
        return _verify(data, signer_ca)
    except CscaUpdateError:
        raise
    except Exception as e:  # noqa: BLE001  asn1crypto raises many types on malformed input; none must escape as a crash
        raise CscaUpdateError(f"not a readable master list: {e}") from e


def _verify(data, signer_ca):
    info = cms.ContentInfo.load(data)
    if info["content_type"].native != "signed_data":
        raise CscaUpdateError(f"not a CMS SignedData (content type {info['content_type'].native})")
    signed = info["content"]
    content = signed["encap_content_info"]
    if content["content_type"].dotted != ICAO_MASTER_LIST:
        raise CscaUpdateError(f"content type is {content['content_type'].dotted}, not an ICAO master list")
    payload = content["content"].native
    if payload is None:
        raise CscaUpdateError("the list has no content")
    if len(signed["signer_infos"]) != 1:
        raise CscaUpdateError(f"expected one signature, found {len(signed['signer_infos'])}")

    signer, signed_at = _check_signature(signed, payload, signer_ca)
    entries = [c.dump() for c in _CscaMasterList.load(payload)["cert_list"]]
    certs, unreadable = {}, []
    for der in entries:
        try:
            certs.setdefault(hex_sha256(der), Cert(der))
        except CscaUpdateError as e:
            unreadable.append((hex_sha256(der), str(e)))
    return VerifiedList(sha256=hex_sha256(data), signer_subject=signer.subject, signed_at=signed_at,
                        entries=len(entries), certs=list(certs.values()), unreadable=unreadable)


def _check_signature(signed, payload, signer_ca):
    """Verify the single signer info. Return the signer certificate and the time the list was signed."""
    si = signed["signer_infos"][0]
    signer = _find_signer(si["sid"], signed["certificates"])
    digest = si["digest_algorithm"]["algorithm"].native
    attrs = {a["type"].native: a["values"][0] for a in si["signed_attrs"] or []}
    for needed in ("content_type", "signing_time", "message_digest"):
        if needed not in attrs:
            raise CscaUpdateError(f"the signature has no signed {needed} attribute")
    if attrs["content_type"].dotted != ICAO_MASTER_LIST:
        raise CscaUpdateError("the signed content type is not an ICAO master list")
    if digest not in DIGESTS:
        raise CscaUpdateError(f"list digest {digest} is not accepted")
    if hashlib.new(digest, payload).digest() != attrs["message_digest"].native:
        raise CscaUpdateError("the list content does not match its signed digest")
    signed_at = attrs["signing_time"].native

    # RFC 5652: the signature covers the attributes encoded as a SET, not with their [0] tag.
    body = si["signed_attrs"].contents
    attrs_der = b"\x31" + _der_length(len(body)) + body
    try:
        verify_signature(signer.public_key(), si["signature_algorithm"], digest, si["signature"].native, attrs_der)
    except CscaUpdateError as e:
        raise CscaUpdateError(f"list signature: {e}") from e

    if signer_ca.sha256 == signer.sha256 or not signer.issued_by(signer_ca):
        raise CscaUpdateError(f"the signer '{signer.subject}' was not issued by the pinned CSCA '{signer_ca.subject}'")
    if not (signer.valid_at(signed_at) and signer_ca.valid_at(signed_at)):
        raise CscaUpdateError(f"the signer or its CSCA was not valid when the list was signed ({signed_at:%Y-%m-%d})")
    ekus = signer.asn1.extended_key_usage_value
    if ekus is None or ICAO_MASTER_LIST_SIGNER not in [e.dotted for e in ekus]:
        raise CscaUpdateError(f"the signer '{signer.subject}' is not marked for signing master lists")
    return signer, signed_at


def _find_signer(sid, certificates):
    candidates = [Cert(c.chosen.dump()) for c in certificates or [] if c.name == "certificate"]
    for cert in candidates:
        if sid.name == "issuer_and_serial_number":
            if (cert.asn1.serial_number == sid.chosen["serial_number"].native
                    and cert.asn1.issuer == sid.chosen["issuer"]):
                return cert
        elif cert.asn1.key_identifier == sid.chosen.native:
            return cert
    raise CscaUpdateError("the signer certificate is not in the list file")


def _der_length(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b
