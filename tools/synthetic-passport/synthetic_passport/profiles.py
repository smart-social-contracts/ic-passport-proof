"""The synthetic documents this tool can make. Every name, number and key is invented; UTO is ICAO's specimen state."""
from synthetic_passport import der, ec


class Profile:
    def __init__(self, name, summary, csca_key, csca_hash, dsc_key, sod_hash, aa, holder, csca_exponent=65537):
        self.name = name
        self.summary = summary
        self.csca_key = csca_key  # ("rsa", bits) or ("ec", curve)
        self.csca_exponent = csca_exponent  # of an RSA CSCA; the circuits take 65537 only
        self.csca_hash = csca_hash  # the hash of the CSCA's signature on the DSC certificate
        self.dsc_key = dsc_key
        self.sod_hash = sod_hash  # data groups, signed attributes and the DSC's signature all use it
        self.aa = aa  # None, or (key spec, hash, public exponent, one-byte SHA-1 trailer?)
        self.holder = holder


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
            aa=(("rsa", 1024), "sha1", 65537, True),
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
    )
}
