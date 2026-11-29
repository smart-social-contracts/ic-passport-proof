"""The inputs of each circuit for a synthetic passport: what a phone would feed its prover.

Every function returns a dict of the circuit's `main` parameters by name. The commitments between the circuits
and the expected outputs come from ipp_crypto, so a test that executes the circuits also checks ipp_crypto
against them.
"""
from ipp_crypto import csca, document, merkle, request
from synthetic_passport import ec
from synthetic_passport.profiles import ISSUING_STATE

# The Barrett parameter that noir-bignum takes as a witness: floor(2^(2 * bits + 6) / modulus)
_BARRETT_OVERFLOW_BITS = 6

AA_KEY_SIZE = 256


def _algorithm(key_spec):
    kind, parameter = key_spec
    return "rsa%d" % parameter if kind == "rsa" else parameter.name.replace("-", "").lower()


def registration_circuits(profile):
    """The circuit ids that register a document of this profile, in proof order."""
    return (
        "reg_dsc_%s_%s" % (_algorithm(profile.csca_key), profile.csca_hash),
        "reg_sod_%s_%s" % (_algorithm(profile.dsc_key), profile.sod_hash),
        "reg_dg_%s" % profile.sod_hash,
    )


def _redc_param(modulus, size):
    return ((1 << (16 * size + _BARRETT_OVERFLOW_BITS)) // modulus).to_bytes(size + 1, "big")


def _read_integer(data, offset):
    """The value of the DER INTEGER at `offset` and the offset after it (lengths below 128 only)."""
    if data[offset] != 0x02 or data[offset + 1] >= 0x80:
        raise ValueError("not a short DER INTEGER")
    end = offset + 2 + data[offset + 1]
    return int.from_bytes(data[offset + 2 : end], "big"), end


def ecdsa_signature(signature_der, curve):
    """An ECDSA signature as the circuits take it: r || s, with s in the lower half of the group order.

    (r, n - s) is as valid as (r, s). The circuits accept only the lower one, so that the private nullifier,
    which hashes these bytes, has one value per document.
    """
    r, offset = _read_integer(signature_der, 2)
    s, _ = _read_integer(signature_der, offset)
    s = min(s, curve.n - s)
    return r.to_bytes(curve.size, "big") + s.to_bytes(curve.size, "big")


def _signature(key, signature):
    return ecdsa_signature(signature, key.curve) if isinstance(key, ec.EcKey) else signature


def _public_key(prefix, key):
    """A signer's public key under the parameter names of its circuit; an RSA key without its exponent."""
    if isinstance(key, ec.EcKey):
        return {prefix + "_x": key.x.to_bytes(key.size, "big"), prefix + "_y": key.y.to_bytes(key.size, "big")}
    return {prefix: key.modulus_bytes(), prefix + "_redc_param": _redc_param(key.n, key.size)}


def csca_leaf(passport):
    """The trust-anchor leaf the registry holds for the passport's CSCA."""
    key = passport.csca_key
    key_bytes = key.point_bytes() if isinstance(key, ec.EcKey) else key.modulus_bytes()
    return csca.csca_leaf(
        ISSUING_STATE, key_bytes, int(passport.csca.not_after.timestamp()), csca.csca_fingerprint(passport.csca.der)
    )


def sod_signature(passport):
    """The SOD signature as `reg_sod_*` takes it and as the private nullifier hashes it."""
    return _signature(passport.dsc_key, passport.sod_signature)


def private_nullifier(passport):
    return document.private_nullifier(passport.files[1], passport.e_content, sod_signature(passport))


def reg_dsc(passport, csca_leaves, csca_index, salt_1):
    """Inputs of `reg_dsc_*`. `csca_leaves` are the registry's leaves, with this CSCA's at `csca_index`.

    An RSA CSCA's public exponent is not an input: the circuits fix it at 65537.
    """
    inputs = {
        "csca_root": csca.csca_root(csca_leaves),
        "csca_index": csca_index,
        "csca_path": csca.csca_path(csca_leaves, csca_index),
        "country": ISSUING_STATE,
        "csca_expiry": int(passport.csca.not_after.timestamp()),
        "csca_fingerprint": csca.csca_fingerprint(passport.csca.der),
        "tbs_certificate": document.pad(passport.dsc.tbs, document.TBS_CERTIFICATE_SIZE),
        "dsc_signature": _signature(passport.csca_key, passport.dsc.signature),
        "salt_1": salt_1,
    }
    inputs.update(_public_key("csca_pubkey", passport.csca_key))
    return inputs


def reg_sod(passport, salt_1, salt_2):
    """Inputs of `reg_sod_*`."""
    inputs = {
        "comm_1": document.comm_1(salt_1, ISSUING_STATE, passport.dsc.tbs),
        "salt_1": salt_1,
        "salt_2": salt_2,
        "dg1": document.pad(passport.files[1], document.DG1_SIZE),
        "sod_signature": sod_signature(passport),
        "tbs_certificate": document.pad(passport.dsc.tbs, document.TBS_CERTIFICATE_SIZE),
        "signed_attributes": document.pad(passport.signed_attributes, document.SIGNED_ATTRIBUTES_SIZE),
        "e_content": document.pad(passport.e_content, document.ECONTENT_SIZE),
    }
    inputs.update(_public_key("dsc_pubkey", passport.dsc_key))
    if not isinstance(passport.dsc_key, ec.EcKey):
        inputs["exponent"] = passport.dsc_key.e
    return inputs


def comm_2(passport, salt_2):
    return document.comm_2(
        salt_2,
        ISSUING_STATE,
        passport.signed_attributes,
        passport.files[1],
        passport.e_content,
        private_nullifier(passport),
    )


def reg_dg(passport, salt_2, leaf_salt):
    """Inputs of `reg_dg_*`."""
    dg15 = passport.files.get(15, b"")
    return {
        "comm_2": comm_2(passport, salt_2),
        "salt_2": salt_2,
        "dg1": document.pad(passport.files[1], document.DG1_SIZE),
        "signed_attributes": document.pad(passport.signed_attributes, document.SIGNED_ATTRIBUTES_SIZE),
        "e_content": document.pad(passport.e_content, document.ECONTENT_SIZE),
        "private_nullifier": private_nullifier(passport),
        "dg15": document.pad(dg15, document.DG15_SIZE),
        "dg15_len": len(dg15),
        "leaf_salt": leaf_salt,
    }


def leaf(passport, leaf_salt):
    """The document leaf `reg_dg_*` outputs."""
    return document.document_leaf(leaf_salt, passport.files[1], private_nullifier(passport), passport.files.get(15))


def _request(passport, leaf_salt, leaves, leaf_index, scope_id, binding, current_date, mask, min_age):
    binding_hi, binding_lo = request.binding_words(binding)
    return {
        "tree_root": merkle.root(leaves, merkle.DOCUMENT_TREE_DEPTH),
        "scope_id": scope_id,
        "binding_hi": binding_hi,
        "binding_lo": binding_lo,
        "current_date": current_date,
        "mask": mask,
        "min_age": min_age,
        "leaf_salt": leaf_salt,
        "dg1": document.pad(passport.files[1], document.DG1_SIZE),
        "private_nullifier": private_nullifier(passport),
        "leaf_index": leaf_index,
        "leaf_path": merkle.path(leaves, leaf_index),
    }


def request_noaa(passport, leaf_salt, leaves, leaf_index, scope_id, binding, current_date, mask, min_age):
    """Inputs of `request_noaa`. `leaves` are the document tree's leaves, with this document's at `leaf_index`."""
    inputs = _request(passport, leaf_salt, leaves, leaf_index, scope_id, binding, current_date, mask, min_age)
    inputs["dg15_hash"] = document.dg15_hash(passport.files.get(15))
    return inputs


def request_aa_rsa(passport, leaf_salt, leaves, leaf_index, scope_id, binding, current_date, mask, min_age):
    """Inputs of `request_aa_rsa`: the chip signs the challenge of `binding`."""
    inputs = _request(passport, leaf_salt, leaves, leaf_index, scope_id, binding, current_date, mask, min_age)
    key = passport.aa_key
    signature = passport.active_authentication(request.aa_challenge(binding))
    # The circuit computes modulo the modulus shifted up to 2048 bits (circuits/lib/aa).
    shifted_modulus = key.n << (8 * (AA_KEY_SIZE - key.size))
    inputs.update(
        {
            "dg15": document.pad(passport.files[15], document.DG15_SIZE),
            "dg15_len": len(passport.files[15]),
            "aa_signature": signature.rjust(AA_KEY_SIZE, b"\0"),
            "aa_redc_param": _redc_param(shifted_modulus, AA_KEY_SIZE),
        }
    )
    return inputs

