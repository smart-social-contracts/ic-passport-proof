"""The files of the chip (ICAO 9303-10 logical data structure) and the Document Security Object (9303-11)."""
from synthetic_passport import der
from synthetic_passport.hashes import OIDS, digest

# The tag of each data group file, which EF.COM lists
DATA_GROUP_TAGS = {1: 0x61, 2: 0x75, 14: 0x6E, 15: 0x6F}

_LDS_SECURITY_OBJECT = "2.23.136.1.1.1"
_SIGNED_DATA = "1.2.840.113549.1.7.2"
_CONTENT_TYPE = "1.2.840.113549.1.9.3"
_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
_ACTIVE_AUTHENTICATION = "2.23.136.1.1.5"

# ecdsa-plain-SHA<n> (BSI TR-03111): what DG14 says an ECDSA Active Authentication key signs with
_ECDSA_PLAIN_OIDS = {
    "sha1": "0.4.0.127.0.7.1.1.4.1.1",
    "sha224": "0.4.0.127.0.7.1.1.4.1.2",
    "sha256": "0.4.0.127.0.7.1.1.4.1.3",
    "sha384": "0.4.0.127.0.7.1.1.4.1.4",
    "sha512": "0.4.0.127.0.7.1.1.4.1.5",
}


def ef_com(data_groups):
    """EF.COM: LDS version 1.7, Unicode version 4.0.0 and the list of data groups present."""
    tags = bytes(DATA_GROUP_TAGS[number] for number in sorted(data_groups))
    content = b"\x5f\x01\x04" + b"0107" + b"\x5f\x36\x06" + b"040000" + der.tlv(0x5C, tags)
    return der.tlv(0x60, content)


def dg2_placeholder():
    """A DG2 file without a face image, so that the SOD lists DG2 as every real one does."""
    return der.tlv(0x75, b"SYNTHETIC TEST DOCUMENT - NO BIOMETRIC DATA")


def dg2_face(image, jpeg2000, width, height):
    """EF.DG2 with one face image, as a chip has it (ICAO 9303-10, 9303-3): the biometric information template (7F61)
    around one biometric information (7F60), whose data block (5F2E) is an ISO/IEC 19794-5:2005 facial image record
    with no feature points. `image` is a JPEG file, or a JPEG 2000 file or codestream when `jpeg2000` is true."""
    face_block_length = 4 + 2 + 14 + 12 + len(image)
    face = (
        face_block_length.to_bytes(4, "big")
        + (0).to_bytes(2, "big")  # feature points
        + bytes(14)  # gender, eye and hair colour, feature mask, expression, pose angle and its uncertainty: unspecified
        + bytes([1, 1 if jpeg2000 else 0])  # full frontal; JPEG 2000 or JPEG
        + width.to_bytes(2, "big") + height.to_bytes(2, "big")
        + bytes([1, 0]) + bytes(4)  # colour space (24-bit RGB), source and device type and quality: unspecified
        + image
    )  # fmt: skip
    record = b"FAC\x00" + b"010\x00" + (14 + len(face)).to_bytes(4, "big") + (1).to_bytes(2, "big") + face
    header = der.tlv(0xA1, der.tlv(0x80, b"\x01\x01") + der.tlv(0x81, b"\x02") + der.tlv(0x82, b"\x00")
                     + der.tlv(0x87, b"\x01\x01") + der.tlv(0x88, b"\x00\x08"))  # fmt: skip
    information = der.tlv(0x7F60, header + der.tlv(0x5F2E, record))
    return der.tlv(0x75, der.tlv(0x7F61, der.tlv(0x02, b"\x01") + information))


def dg14_active_authentication(hash_name):
    """EF.DG14 with one SecurityInfo, ActiveAuthenticationInfo: a chip with an ECDSA Active Authentication key
    names the hash of its signatures there (ICAO 9303-11, section 9.2.4)."""
    info = der.sequence(der.oid(_ACTIVE_AUTHENTICATION), der.integer(1), der.oid(_ECDSA_PLAIN_OIDS[hash_name]))
    return der.tlv(0x6E, der.set_of(info))


def dg15(key):
    """EF.DG15: the Active Authentication public key."""
    return der.tlv(0x6F, key.public_key_info())


def _digest_algorithm(hash_name):
    return der.sequence(der.oid(OIDS[hash_name]), der.null())


def security_object(hash_name, files):
    """LDSSecurityObject version 0: the hash of every data group file. `files` maps numbers to file bytes."""
    hashes = [
        der.sequence(der.integer(number), der.octet_string(digest(hash_name, files[number])))
        for number in sorted(files)
    ]
    return der.sequence(der.integer(0), _digest_algorithm(hash_name), der.sequence(*hashes))


def signed_attributes(hash_name, e_content):
    """The CMS signed attributes as they are signed: a SET OF with the universal tag 31."""
    return der.set_of(
        der.sequence(der.oid(_CONTENT_TYPE), der.set_of(der.oid(_LDS_SECURITY_OBJECT))),
        der.sequence(der.oid(_MESSAGE_DIGEST), der.set_of(der.octet_string(digest(hash_name, e_content)))),
    )


def ef_sod(hash_name, e_content, attributes, signature, signer_key, signer_certificate):
    """EF.SOD: tag 77 around a CMS SignedData with one signer and its certificate."""
    signer_info = der.sequence(
        der.integer(1),
        der.sequence(signer_certificate.issuer_name, der.integer(signer_certificate.serial)),
        _digest_algorithm(hash_name),
        der.implicit(0, attributes, constructed=True),
        signer_key.signature_algorithm(hash_name),
        der.octet_string(signature),
    )
    signed_data = der.sequence(
        der.integer(3),
        der.set_of(_digest_algorithm(hash_name)),
        der.sequence(der.oid(_LDS_SECURITY_OBJECT), der.explicit(0, der.octet_string(e_content))),
        der.implicit(0, der.set_of(signer_certificate.der), constructed=True),
        der.set_of(signer_info),
    )
    return der.tlv(0x77, der.sequence(der.oid(_SIGNED_DATA), der.explicit(0, signed_data)))
