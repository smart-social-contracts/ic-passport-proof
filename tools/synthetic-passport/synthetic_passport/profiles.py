"""The synthetic documents this tool can make. Every name, number and key is invented; UTO is ICAO's specimen state.

A key is written (kind, parameter):

    ("rsa", bits)            RSA, signing with PKCS#1 v1.5
    ("rsa-pss", bits)        RSA, signing with RSASSA-PSS
    ("ec", curve)            ECDSA, the curve named by its OID
    ("ec-explicit", curve)   ECDSA, the curve spelled out in the certificate, as most real CSCAs do
"""
from synthetic_passport import der, ec


class Profile:
    def __init__(
        self,
        name,
        summary,
        csca_key,
        csca_hash,
        dsc_key,
        sod_hash,
        aa,
        holder,
        csca_exponent=65537,
        dsc_exponent=65537,
        data_group_hash=None,
    ):
        self.name = name
        self.summary = summary
        self.csca_key = csca_key
        self.csca_exponent = csca_exponent  # of an RSA CSCA: the circuits take 65537 and 3 (China, Korea)
        self.csca_hash = csca_hash  # the hash of the CSCA's signature on the DSC certificate
        self.dsc_key = dsc_key
        self.dsc_exponent = dsc_exponent  # of an RSA document signer; Ireland's use 3
        self.sod_hash = sod_hash  # the signed attributes, the eContent's digest in them and the DSC's signature use it
        self.data_group_hash = data_group_hash or sod_hash  # the LDS Security Object's hashAlgorithm
        self.aa = aa  # an ActiveAuthentication, or None for a chip without DG15
        self.holder = holder


class ActiveAuthentication:
    """The chip's own key and how it signs a challenge.

    An RSA key signs with ISO/IEC 9796-2: `exponent` is its public exponent, and `implicit_trailer` selects the
    one-byte trailer BC that SHA-1 may have. An EC key signs plainly, and DG14 names `hash_name`.
    """

    def __init__(self, key, hash_name, exponent=65537, implicit_trailer=False):
        self.key = key
        self.hash_name = hash_name
        self.exponent = exponent
        self.implicit_trailer = implicit_trailer


class Holder:
    def __init__(self, surname, given_names, document_number, date_of_birth, sex, date_of_expiry):
        self.surname = surname
        self.given_names = given_names
        self.document_number = document_number
        self.date_of_birth = date_of_birth
        self.sex = sex
        self.date_of_expiry = date_of_expiry


ISSUING_STATE = "UTO"
CERTIFICATE_COUNTRY = "UT"
ORGANIZATION = "SYNTHETIC TEST AUTHORITY - NOT A REAL ISSUER"
CSCA_VALIDITY = (der.utc(2025, 1, 1), der.utc(2040, 1, 1))
DSC_VALIDITY = (der.utc(2025, 1, 2), der.utc(2035, 6, 1))

# The hash of the signed attributes -> the document signer's key and its name in a summary. `reg_sod_*` has SHA-1 with
# RSA-2048 only, and SHA-384 and SHA-512 with P-384 and P-521 only.
_SIGNERS = {
    "sha1": (("rsa", 2048), "RSA-2048 PKCS#1 v1.5"),
    "sha256": (("ec", ec.P256), "ECDSA P-256"),
    "sha384": (("ec", ec.P384), "ECDSA P-384"),
    "sha512": (("ec", ec.P521), "ECDSA P-521"),
}
_HASH_TITLES = {"sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}


def _hash_pair_profiles():
    """A document for every pair of different hashes of the data groups and of the signed attributes: the twelve
    `reg_dg_<data group hash>_sa_<signed attributes hash>` circuits. Each has a chip with DG15, which the SOD lists
    with the hash of the data groups."""
    pairs = [(data_group, signed) for signed in _SIGNERS for data_group in _SIGNERS if data_group != signed]
    for number, (data_group, signed) in enumerate(pairs, start=1):
        key, key_title = _SIGNERS[signed]
        yield Profile(
            name="dg_%s_sa_%s" % (data_group, signed),
            summary="CSCA ECDSA P-256 SHA-256, DSC %s %s, data groups %s, AA ECDSA P-256 SHA-256"
            % (key_title, _HASH_TITLES[signed], _HASH_TITLES[data_group]),
            csca_key=("ec", ec.P256),
            csca_hash="sha256",
            dsc_key=key,
            sod_hash=signed,
            data_group_hash=data_group,
            aa=ActiveAuthentication(("ec", ec.P256), "sha256"),
            holder=Holder(
                "SPECIMEN",
                "SYNTHETIC DG%s SA%s" % (data_group.upper(), signed.upper()),
                "X00000%03d" % number,
                "%d%02d15" % (70 + 2 * number, number),
                "FM"[number % 2],
                "%d%02d15" % (30 + number, number),
            ),
        )


# Each profile after the first two follows the algorithms of real documents: docs/phase0/coverage.md names the
# states in brackets. The last twelve pair two different hashes (`_hash_pair_profiles`).
PROFILES = {
    profile.name: profile
    for profile in (
        Profile(
            name="rsa_aa",
            summary="CSCA RSA-4096 SHA-256, DSC RSA-2048 PKCS#1 v1.5 SHA-256, AA RSA-1024 ISO 9796-2 SHA-1",
            csca_key=("rsa", 4096),
            csca_hash="sha256",
            dsc_key=("rsa", 2048),
            sod_hash="sha256",
            aa=ActiveAuthentication(("rsa", 1024), "sha1", implicit_trailer=True),
            holder=Holder("SPECIMEN", "SYNTHETIC ALPHA", "X0000000A", "900101", "F", "350101"),
        ),
        Profile(
            name="ecdsa_noaa",
            summary="CSCA ECDSA P-384 SHA-384, DSC ECDSA P-256 SHA-256, no DG15",
            csca_key=("ec", ec.P384),
            csca_hash="sha384",
            dsc_key=("ec", ec.P256),
            sod_hash="sha256",
            aa=None,
            holder=Holder("SPECIMEN", "SYNTHETIC BRAVO", "X0000000B", "850615", "M", "330615"),
        ),
        Profile(
            name="ecdsa_aa",
            summary="CSCA ECDSA P-384 SHA-256, DSC ECDSA P-256 SHA-256, AA ECDSA P-256 SHA-256 [GB]",
            csca_key=("ec-explicit", ec.P384),
            csca_hash="sha256",
            dsc_key=("ec", ec.P256),
            sod_hash="sha256",
            aa=ActiveAuthentication(("ec", ec.P256), "sha256"),
            holder=Holder("SPECIMEN", "SYNTHETIC CHARLIE", "X0000000C", "780320", "F", "340320"),
        ),
        Profile(
            name="rsa_sha1",
            summary="CSCA RSA-4096 SHA-1, DSC RSA-2048 PKCS#1 v1.5 SHA-1, data groups SHA-1, no DG15 [FR, ES]",
            csca_key=("rsa", 4096),
            csca_hash="sha1",
            dsc_key=("rsa", 2048),
            sod_hash="sha1",
            aa=None,
            holder=Holder("SPECIMEN", "SYNTHETIC DELTA", "X0000000D", "690704", "M", "310704"),
        ),
        Profile(
            name="rsa_e3",
            summary="CSCA RSA-4096 SHA-256, DSC RSA-2048 with exponent 3, PKCS#1 v1.5 SHA-256, no DG15 [IE]",
            csca_key=("rsa", 4096),
            csca_hash="sha256",
            dsc_key=("rsa", 2048),
            dsc_exponent=3,
            sod_hash="sha256",
            aa=None,
            holder=Holder("SPECIMEN", "SYNTHETIC ECHO", "X0000000E", "010228", "F", "360228"),
        ),
        Profile(
            name="rsa_pss",
            summary="CSCA RSA-4096 PSS SHA-256, DSC RSA-2048 PSS SHA-256, no DG15 [CA]",
            csca_key=("rsa-pss", 4096),
            csca_hash="sha256",
            dsc_key=("rsa-pss", 2048),
            sod_hash="sha256",
            aa=None,
            holder=Holder("SPECIMEN", "SYNTHETIC FOXTROT", "X0000000F", "950912", "M", "320912"),
        ),
        Profile(
            name="rsa3072",
            summary="CSCA RSA-3072 SHA-256, DSC RSA-3072 PKCS#1 v1.5 SHA-256, no DG15",
            csca_key=("rsa", 3072),
            csca_hash="sha256",
            dsc_key=("rsa", 3072),
            sod_hash="sha256",
            aa=None,
            holder=Holder("SPECIMEN", "SYNTHETIC GOLF", "X0000000G", "880130", "F", "330130"),
        ),
        Profile(
            name="rsa3072_pss",
            summary="CSCA RSA-3072 PSS SHA-256, DSC RSA-3072 PSS SHA-256, no DG15 [CA]",
            csca_key=("rsa-pss", 3072),
            csca_hash="sha256",
            dsc_key=("rsa-pss", 3072),
            sod_hash="sha256",
            aa=None,
            holder=Holder("SPECIMEN", "SYNTHETIC HOTEL", "X0000000H", "720815", "M", "310815"),
        ),
        Profile(
            name="rsa4096",
            summary="CSCA RSA-4096 SHA-256, DSC RSA-4096 PKCS#1 v1.5 SHA-256, no DG15",
            csca_key=("rsa", 4096),
            csca_hash="sha256",
            dsc_key=("rsa", 4096),
            sod_hash="sha256",
            aa=None,
            holder=Holder("SPECIMEN", "SYNTHETIC INDIA", "X0000000I", "991111", "F", "341111"),
        ),
        Profile(
            name="rsa4096_pss",
            summary="CSCA RSA-4096 PSS SHA-256, DSC RSA-4096 PSS SHA-256, no DG15",
            csca_key=("rsa-pss", 4096),
            csca_hash="sha256",
            dsc_key=("rsa-pss", 4096),
            sod_hash="sha256",
            aa=None,
            holder=Holder("SPECIMEN", "SYNTHETIC JULIETT", "X0000000J", "830506", "M", "320506"),
        ),
        Profile(
            name="rsa3072_e3_pss",
            summary="CSCA RSA-3072 with exponent 3, PSS SHA-256, DSC RSA-2048 with exponent 3, PSS SHA-256, "
            "no DG15 [KR]",
            csca_key=("rsa-pss", 3072),
            csca_exponent=3,
            csca_hash="sha256",
            dsc_key=("rsa-pss", 2048),
            dsc_exponent=3,
            sod_hash="sha256",
            aa=None,
            holder=Holder("SPECIMEN", "SYNTHETIC PAPA", "X0000000P", "860714", "M", "310714"),
        ),
        Profile(
            name="rsa4096_e3_pss",
            summary="CSCA RSA-4096 with exponent 3, PSS SHA-256, DSC RSA-2048 with exponent 3, PSS SHA-256, "
            "no DG15 [CN]",
            csca_key=("rsa-pss", 4096),
            csca_exponent=3,
            csca_hash="sha256",
            dsc_key=("rsa-pss", 2048),
            dsc_exponent=3,
            sod_hash="sha256",
            aa=None,
            holder=Holder("SPECIMEN", "SYNTHETIC QUEBEC", "X0000000Q", "921203", "F", "331203"),
        ),
        Profile(
            name="rsa4096_e3_sha1",
            summary="CSCA RSA-4096 with exponent 3, SHA-1, DSC RSA-2048 PKCS#1 v1.5 SHA-1, data groups SHA-1, "
            "no DG15 [VA]",
            csca_key=("rsa", 4096),
            csca_exponent=3,
            csca_hash="sha1",
            dsc_key=("rsa", 2048),
            sod_hash="sha1",
            aa=None,
            holder=Holder("SPECIMEN", "SYNTHETIC ROMEO", "X0000000R", "770909", "M", "300909"),
        ),
        Profile(
            name="p384",
            summary="CSCA ECDSA P-256 SHA-256, DSC ECDSA P-384 SHA-384, data groups SHA-384, no DG15",
            csca_key=("ec", ec.P256),
            csca_hash="sha256",
            dsc_key=("ec", ec.P384),
            sod_hash="sha384",
            aa=None,
            holder=Holder("SPECIMEN", "SYNTHETIC KILO", "X0000000K", "600229", "F", "300228"),
        ),
        Profile(
            name="p521",
            summary="CSCA ECDSA P-521 SHA-512, DSC ECDSA P-521 SHA-512, data groups SHA-512, no DG15 [ES]",
            csca_key=("ec-explicit", ec.P521),
            csca_hash="sha512",
            dsc_key=("ec", ec.P521),
            sod_hash="sha512",
            aa=None,
            holder=Holder("SPECIMEN", "SYNTHETIC LIMA", "X0000000L", "930417", "M", "330417"),
        ),
        Profile(
            name="brainpool_aa",
            summary="CSCA ECDSA brainpoolP384r1 SHA-384, DSC ECDSA brainpoolP256r1 SHA-256, "
            "AA ECDSA brainpoolP256r1 SHA-256, explicit curve parameters [DE]",
            csca_key=("ec-explicit", ec.BRAINPOOL_P384R1),
            csca_hash="sha384",
            dsc_key=("ec-explicit", ec.BRAINPOOL_P256R1),
            sod_hash="sha256",
            aa=ActiveAuthentication(("ec-explicit", ec.BRAINPOOL_P256R1), "sha256"),
            holder=Holder("SPECIMEN", "SYNTHETIC MIKE", "X0000000M", "811009", "F", "311009"),
        ),
        Profile(
            name="brainpool384",
            summary="CSCA ECDSA brainpoolP256r1 SHA-256, DSC ECDSA brainpoolP384r1 SHA-384, "
            "data groups SHA-384, no DG15",
            csca_key=("ec-explicit", ec.BRAINPOOL_P256R1),
            csca_hash="sha256",
            dsc_key=("ec", ec.BRAINPOOL_P384R1),
            sod_hash="sha384",
            aa=None,
            holder=Holder("SPECIMEN", "SYNTHETIC NOVEMBER", "X0000000N", "750623", "M", "320623"),
        ),
        Profile(
            name="brainpool512",
            summary="CSCA ECDSA brainpoolP512r1 SHA-512, DSC ECDSA brainpoolP512r1 SHA-512, "
            "data groups SHA-512, explicit curve parameters, no DG15 [BR]",
            csca_key=("ec-explicit", ec.BRAINPOOL_P512R1),
            csca_hash="sha512",
            dsc_key=("ec-explicit", ec.BRAINPOOL_P512R1),
            sod_hash="sha512",
            aa=None,
            holder=Holder("SPECIMEN", "SYNTHETIC OSCAR", "X0000000O", "970802", "F", "340802"),
        ),
        *_hash_pair_profiles(),
    )
}
