"""The CSCA trust-anchor tree, exactly as the CSCA->DSC circuits (`reg_dsc_*`) open it.

Derived from the reused ZKPassport code (circuits/vendor/zkpassport/lib/commitment/common, leaf version 1):

    leaf      = Poseidon2(tags[0], tags[1], tags[2],
                          int(u8(cert_type) || country[3] || u32be(not_after)),
                          fingerprint,
                          *pack_be_31(public_key))
    csca_root = root of the depth-16 tree of the leaves (ipp_crypto.merkle)

- `cert_type` is 1 for a CSCA certificate. `tags` are three unused fields, always 0 here.
- `country` is the code that documents of this issuer carry as issuing state in the MRZ, with Germany as "DEU"
  (the circuits map the MRZ's "D<<" to it). countries.issuing_state derives it from the certificate's country.
- `not_after` is the certificate's validity end as a Unix time. `fingerprint` identifies the certificate, see
  csca_fingerprint. The circuits commit to both without interpreting them.
- `public_key` is the key the circuits verify the DSC signature with:
  RSA: the modulus, big-endian, in exactly key-size bytes (512 for RSA-4096);
  ECDSA: X || Y, each big-endian and left-padded to the curve's field size (48 + 48 bytes for P-384).
  The RSA public exponent is not part of the leaf (as upstream), so a leaf cannot hold a prover to the exponent
  of its certificate. Every RSA `reg_dsc_*` circuit fixes the exponent instead: at 65537, or at 3 in the circuits
  named `_e3`. An RSA CSCA with another exponent cannot be a trust anchor. A proof may use the circuit of the
  exponent its CSCA does not have; it then needs a cube root (or a 65537th root) modulo that CSCA's modulus,
  the same task as forging the signature of a key that does have this exponent.
"""
import hashlib

from ipp_crypto import merkle
from ipp_crypto.countries import check_state_code
from ipp_crypto.packing import field31, pack_be_31
from ipp_crypto.poseidon2 import check_field, poseidon2_hash

CERT_TYPE_CSCA = 1


def csca_fingerprint(certificate_der):
    """The fingerprint the registry puts in a leaf: field31(sha256(certificate DER))."""
    return field31(hashlib.sha256(certificate_der).digest())


def csca_leaf(country, public_key, not_after, fingerprint):
    """The trust-anchor leaf of one CSCA certificate."""
    check_state_code(country)
    meta = bytes([CERT_TYPE_CSCA]) + country.encode("ascii") + not_after.to_bytes(4, "big")
    inputs = [0, 0, 0, int.from_bytes(meta, "big"), check_field(fingerprint)] + pack_be_31(public_key)
    return poseidon2_hash(inputs)


def csca_root(leaves):
    """The trust-anchor root (`csca_root`, protocol section 6) of the registry's CSCA leaves, in index order."""
    return merkle.root(leaves, merkle.CSCA_TREE_DEPTH)


def csca_path(leaves, index):
    """The hash path of CSCA leaf `index`, for the `reg_dsc_*` circuits."""
    return merkle.path(leaves, index, merkle.CSCA_TREE_DEPTH)
