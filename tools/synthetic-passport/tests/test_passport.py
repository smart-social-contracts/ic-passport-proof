"""The generated documents, checked with OpenSSL as an independent implementation of X.509, CMS, RSA and ECDSA."""
import hashlib
import json
import pathlib
import subprocess

import pytest

from ipp_crypto import document
from synthetic_passport import der, ec
from synthetic_passport.__main__ import main
from synthetic_passport.hashes import digest
from synthetic_passport.passport import Passport
from synthetic_passport.profiles import PROFILES

DOCUMENTS = pathlib.Path(__file__).resolve().parents[1] / "documents"


def openssl(*arguments):
    return subprocess.run(["openssl", *arguments], check=True, capture_output=True).stdout


def der_content(element):
    """The content of the DER element that `element` starts with."""
    if element[1] < 0x80:
        return element[2 : 2 + element[1]]
    size_octets = element[1] & 0x7F
    size = int.from_bytes(element[2 : 2 + size_octets], "big")
    return element[2 + size_octets : 2 + size_octets + size]


def test_openssl_verifies_the_sod_up_to_the_csca(passport, tmp_path):
    (tmp_path / "csca.der").write_bytes(passport.csca.der)
    (tmp_path / "sod.der").write_bytes(der_content(passport.ef_sod))
    openssl("x509", "-inform", "DER", "-in", str(tmp_path / "csca.der"), "-out", str(tmp_path / "csca.pem"))
    verify_sod = ["cms", "-verify", "-inform", "DER", "-in", str(tmp_path / "sod.der"), "-binary"]
    profile = passport.profile
    if "ec-explicit" not in (profile.csca_key[0], profile.dsc_key[0]):
        signed_content = openssl(*verify_sod, "-CAfile", str(tmp_path / "csca.pem"), "-purpose", "any")
    else:
        # OpenSSL refuses a chain with a key that spells its curve out ("explicit ECC parameters"), as real
        # passport certificates do. It still checks both signatures: the document signer's on the SOD, and
        # the CSCA's on the document signer's certificate.
        signed_content = openssl(*verify_sod, "-noverify")
        (tmp_path / "csca_key.pem").write_bytes(openssl("x509", "-in", str(tmp_path / "csca.pem"), "-pubkey", "-noout"))
        (tmp_path / "tbs").write_bytes(passport.dsc.tbs)
        (tmp_path / "signature").write_bytes(passport.dsc.signature)
        verdict = openssl(
            "dgst", "-" + profile.csca_hash, "-verify", str(tmp_path / "csca_key.pem"),
            "-signature", str(tmp_path / "signature"), str(tmp_path / "tbs"),
        )  # fmt: skip
        assert verdict.strip() == b"Verified OK"
    assert signed_content == passport.e_content


def test_security_object_lists_the_hash_of_every_file(passport):
    for number, content in passport.files.items():
        file_hash = digest(passport.profile.data_group_hash, content)
        entry = bytes([0x30, len(file_hash) + 5, 0x02, 0x01, number, 0x04, len(file_hash)]) + file_hash
        assert passport.e_content.count(entry) == 1
    assert (15 in passport.files) == (passport.aa_key is not None)


def test_signed_attributes_carry_the_hash_of_the_security_object(passport):
    assert passport.signed_attributes[0] == 0x31
    assert digest(passport.profile.sod_hash, passport.e_content) in passport.signed_attributes


def test_everything_fits_the_circuits(passport):
    assert len(passport.dsc.tbs) <= document.TBS_CERTIFICATE_SIZE
    assert len(passport.e_content) <= document.ECONTENT_SIZE
    assert len(passport.signed_attributes) <= 256
    assert len(passport.files[1]) == 93
    assert len(passport.files.get(15, b"")) <= 640


def test_ef_com_lists_the_data_groups(passport):
    tags = der_content(passport.ef_com)[-len(passport.files) :]
    assert tags == bytes({1: 0x61, 2: 0x75, 14: 0x6E, 15: 0x6F}[number] for number in sorted(passport.files))


def test_dg15_is_the_active_authentication_key(rsa_aa, tmp_path):
    (tmp_path / "aa.der").write_bytes(der_content(rsa_aa.files[15]))
    modulus = openssl("rsa", "-pubin", "-inform", "DER", "-in", str(tmp_path / "aa.der"), "-noout", "-modulus")
    assert int(modulus.decode().strip().split("=")[1], 16) == rsa_aa.aa_key.n
    assert rsa_aa.aa_key.n.bit_length() == 1024


def test_active_authentication_answer_is_iso_9796_2(rsa_aa, tmp_path):
    challenge = bytes.fromhex("0102030405060708")
    (tmp_path / "aa.der").write_bytes(der_content(rsa_aa.files[15]))
    (tmp_path / "signature").write_bytes(rsa_aa.active_authentication(challenge))
    block = openssl(
        "pkeyutl", "-encrypt", "-pubin", "-keyform", "DER", "-inkey", str(tmp_path / "aa.der"),
        "-pkeyopt", "rsa_padding_mode:none", "-in", str(tmp_path / "signature"),
    )  # fmt: skip
    # 6A || M1 (106 bytes) || SHA-1(M1 || challenge) || BC
    assert len(block) == 128 and block[0] == 0x6A and block[-1] == 0xBC
    assert block[107:127] == hashlib.sha1(block[1:107] + challenge).digest()


@pytest.mark.parametrize("profile", ["ecdsa_aa", "brainpool_aa"])
def test_ecdsa_active_authentication_answer_verifies_under_dg15(profile, tmp_path):
    passport = Passport(PROFILES[profile])
    challenge = bytes.fromhex("0102030405060708")
    answer = passport.active_authentication(challenge)
    size = passport.aa_key.size
    assert len(answer) == 2 * size
    r, s = int.from_bytes(answer[:size], "big"), int.from_bytes(answer[size:], "big")
    (tmp_path / "aa.der").write_bytes(der_content(passport.files[15]))
    (tmp_path / "challenge").write_bytes(challenge)
    (tmp_path / "signature").write_bytes(der.sequence(der.integer(r), der.integer(s)))
    verdict = openssl(
        "dgst", "-sha256", "-verify", str(tmp_path / "aa.der"), "-keyform", "DER",
        "-signature", str(tmp_path / "signature"), str(tmp_path / "challenge"),
    )  # fmt: skip
    assert verdict.strip() == b"Verified OK"


def test_dg14_names_the_hash_of_an_ecdsa_active_authentication_key(passport):
    assert (14 in passport.files) == isinstance(passport.aa_key, ec.EcKey)
    if 14 in passport.files:
        # ActiveAuthenticationInfo { id-AA, version 1, ecdsa-plain-SHA256 }
        info = "3017" + "0606678108010105" + "020101" + "060a04007f00070101040103"
        assert passport.files[14].hex() == "6e1b" + "3119" + info


def test_active_authentication_depends_on_the_challenge(rsa_aa):
    first = rsa_aa.active_authentication(bytes(8))
    assert first == rsa_aa.active_authentication(bytes(8))
    assert first != rsa_aa.active_authentication(bytes(7) + b"\x01")
    with pytest.raises(ValueError):
        rsa_aa.active_authentication(bytes(7))


def test_a_document_without_dg15_cannot_answer(passport):
    if passport.aa_key is None:
        with pytest.raises(ValueError):
            passport.active_authentication(bytes(8))


def test_description_is_marked_synthetic(passport):
    description = passport.description()
    assert description["synthetic"] is True
    assert "SYNTHETIC" in description["notice"]
    assert description["mrz"][0].startswith("P<UTOSPECIMEN<<SYNTHETIC")
    assert (description["active_authentication"] is None) == (passport.aa_key is None)


def test_committed_documents_are_what_the_generator_writes(passport, tmp_path):
    passport.write(tmp_path)
    committed = DOCUMENTS / passport.profile.name
    written = sorted(path.name for path in tmp_path.iterdir())
    assert written == sorted(path.name for path in committed.iterdir())
    for name in written:
        assert (tmp_path / name).read_bytes() == (committed / name).read_bytes(), name
    assert json.loads((committed / "passport.json").read_text())["synthetic"] is True


def test_command_line(tmp_path, capsys):
    assert main(["profiles"]) == 0
    assert "rsa_aa" in capsys.readouterr().out
    assert main(["generate", "ecdsa_noaa", str(tmp_path / "out")]) == 0
    assert (tmp_path / "out" / "EF.SOD.bin").exists()
    assert main(["generate", "no_such_profile", str(tmp_path / "out")]) == 2
