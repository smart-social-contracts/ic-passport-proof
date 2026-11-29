"""Build a synthetic passport from a profile and write it as a chip dump directory."""
import json
import pathlib

from synthetic_passport import ec, lds, mrz, rsa, x509
from synthetic_passport.drbg import Drbg
from synthetic_passport.profiles import (
    CERTIFICATE_COUNTRY,
    CSCA_VALIDITY,
    DSC_VALIDITY,
    ISSUING_STATE,
    ORGANIZATION,
)

NOTICE = "SYNTHETIC TEST DOCUMENT. Not a real passport, not a real person, not a real issuing authority."


def _key(spec, exponent, drbg):
    kind, parameter = spec
    return rsa.generate(parameter, exponent, drbg) if kind == "rsa" else ec.generate(parameter, drbg)


class Passport:
    """Everything about one synthetic document: the chip files and the keys and parts behind them."""

    def __init__(self, profile):
        self.profile = profile
        seed = "ipp synthetic passport v1/" + profile.name
        holder = profile.holder

        self.csca_key = _key(profile.csca_key, profile.csca_exponent, Drbg(seed + "/csca"))
        self.dsc_key = _key(profile.dsc_key, 65537, Drbg(seed + "/dsc"))
        # one CSCA per profile, so the name carries the profile: issuer and serial stay unique together
        csca_name = x509.name(CERTIFICATE_COUNTRY, ORGANIZATION, "CSCA UTOPIA SYNTHETIC " + profile.name)
        dsc_name = x509.name(CERTIFICATE_COUNTRY, ORGANIZATION, "DS UTOPIA SYNTHETIC " + profile.name)
        self.csca = x509.issue(
            csca_name, self.csca_key, csca_name, self.csca_key, profile.csca_hash, 1, *CSCA_VALIDITY, is_ca=True
        )
        self.dsc = x509.issue(
            dsc_name, self.dsc_key, csca_name, self.csca_key, profile.csca_hash, 2, *DSC_VALIDITY, is_ca=False
        )

        self.mrz = mrz.td3(
            ISSUING_STATE,
            holder.surname,
            holder.given_names,
            holder.document_number,
            ISSUING_STATE,
            holder.date_of_birth,
            holder.sex,
            holder.date_of_expiry,
        )
        self.files = {1: mrz.dg1(self.mrz), 2: lds.dg2_placeholder()}

        self.aa_key = None
        if profile.aa:
            key_spec, _, exponent, _ = profile.aa
            self.aa_key = _key(key_spec, exponent, Drbg(seed + "/aa"))
            self.files[15] = lds.dg15(self.aa_key)

        self.e_content = lds.security_object(profile.sod_hash, self.files)
        self.signed_attributes = lds.signed_attributes(profile.sod_hash, self.e_content)
        self.sod_signature = self.dsc_key.sign(profile.sod_hash, self.signed_attributes)
        self.ef_sod = lds.ef_sod(
            profile.sod_hash, self.e_content, self.signed_attributes, self.sod_signature, self.dsc_key, self.dsc
        )
        self.ef_com = lds.ef_com(self.files)

    def chip_files(self):
        """File name -> content, as a reader finds them on the chip."""
        files = {"EF.COM": self.ef_com, "EF.SOD": self.ef_sod}
        files.update({"EF.DG%d" % number: content for number, content in self.files.items()})
        return files

    def active_authentication(self, challenge, nonce_source=None):
        """The chip's answer to INTERNAL AUTHENTICATE with an 8-byte challenge."""
        if self.aa_key is None:
            raise ValueError("this document has no Active Authentication key")
        if len(challenge) != 8:
            raise ValueError("the challenge (RND.IFD) is 8 bytes")
        _, hash_name, _, implicit_trailer = self.profile.aa
        nonce_source = nonce_source or Drbg("aa nonce/" + self.profile.name + "/" + challenge.hex())
        return self.aa_key.sign_iso9796_2(hash_name, nonce_source, challenge, implicit_trailer)

    def description(self):
        """passport.json: what a test needs besides the files. Marked synthetic."""
        holder = self.profile.holder
        aa = None
        if self.aa_key is not None:
            _, hash_name, _, implicit_trailer = self.profile.aa
            aa = {
                "algorithm": "RSA, ISO/IEC 9796-2 scheme 1",
                "hash": hash_name,
                "trailer": "BC" if implicit_trailer else rsa.ISO9796_TRAILERS[hash_name].hex().upper(),
                "private_key": {name: hex(getattr(self.aa_key, name)) for name in ("n", "e", "d", "p", "q")},
            }
        return {
            "synthetic": True,
            "notice": NOTICE,
            "profile": self.profile.name,
            "summary": self.profile.summary,
            "mrz": [self.mrz[:44], self.mrz[44:]],
            "access_key": {
                "document_number": holder.document_number,
                "date_of_birth": holder.date_of_birth,
                "date_of_expiry": holder.date_of_expiry,
            },
            "issuing_state": ISSUING_STATE,
            "files": {name: name + ".bin" for name in self.chip_files()},
            "csca_certificate": "csca.der",
            "active_authentication": aa,
        }

    def write(self, directory):
        directory = pathlib.Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        for name, content in self.chip_files().items():
            (directory / (name + ".bin")).write_bytes(content)
        (directory / "csca.der").write_bytes(self.csca.der)
        (directory / "passport.json").write_text(json.dumps(self.description(), indent=1) + "\n")
