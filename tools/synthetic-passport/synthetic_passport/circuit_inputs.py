"""The inputs of each circuit for a synthetic passport: what a phone would feed its prover.

Every function returns a dict of the circuit's `main` parameters by name. The commitments between the circuits
and the expected outputs come from ipp_crypto, so a test that executes the circuits also checks ipp_crypto
against them.
"""
from ipp_crypto import csca, document, merkle, request
from synthetic_passport import ec
from synthetic_passport.hashes import digest
from synthetic_passport.profiles import ISSUING_STATE

# The Barrett parameter that noir-bignum takes as a witness: floor(2^(2 * bits + 6) / modulus)
_BARRETT_OVERFLOW_BITS = 6

AA_KEY_SIZE = 256


def _curve_name(curve):
    """A curve as the circuit ids spell it: p256, brainpoolp256r1."""
    return curve.name.replace("-", "").lower()


# How a circuit id marks the public exponent that a CSCA circuit computes with. Other exponents have no circuit.
_CSCA_EXPONENT_MARKS = {65537: "", 3: "_e3"}


def _algorithm(key_spec, exponent_mark=""):
    """A signer's key and padding as the circuit ids spell them: rsa4096, rsa4096_e3_pss, p256."""
    kind, parameter = key_spec
    if kind in ("rsa", "rsa-pss"):
        return "rsa%d%s%s" % (parameter, exponent_mark, "_pss" if kind == "rsa-pss" else "")
    return _curve_name(parameter)


def _reg_dg_circuit(profile):
    """`reg_dg_<hash>` for a document with one hash, `reg_dg_<data groups>_sa_<signed attributes>` for one with two."""
    if profile.data_group_hash == profile.sod_hash:
        return "reg_dg_" + profile.sod_hash
    return "reg_dg_%s_sa_%s" % (profile.data_group_hash, profile.sod_hash)


def registration_circuits(profile):
    """The circuit ids that register a document of this profile, in proof order."""
    csca = _algorithm(profile.csca_key, _CSCA_EXPONENT_MARKS[profile.csca_exponent])
    return (
        "reg_dsc_%s_%s" % (csca, profile.csca_hash),
        "reg_sod_%s_%s" % (_algorithm(profile.dsc_key), profile.sod_hash),
        _reg_dg_circuit(profile),
    )


def _redc_param(modulus, size):
    return ((1 << (16 * size + _BARRETT_OVERFLOW_BITS)) // modulus).to_bytes(size + 1, "big")


def _read_element(data, offset, tag):
    """The content of the DER element with `tag` at `offset`, and the offset after it."""
    if data[offset] != tag:
        raise ValueError("expected the DER tag %02x" % tag)
    size, start = data[offset + 1], offset + 2
    if size >= 0x80:
        start += size & 0x7F
        size = int.from_bytes(data[offset + 2 : start], "big")
    return data[start : start + size], start + size


def _lower_s(r, s, curve):
    """r || s with s in the lower half of the group order: (r, n - s) is as valid as (r, s), and the circuits
    accept only the lower one."""
    return r.to_bytes(curve.size, "big") + min(s, curve.n - s).to_bytes(curve.size, "big")


def ecdsa_signature(signature_der, curve):
    """The ECDSA signature of a certificate or SOD as the circuits take it: r || s, with the lower s.

    The private nullifier hashes these bytes, so the one accepted form gives it one value per document.
    """
    body, _ = _read_element(signature_der, 0, 0x30)
    r, offset = _read_element(body, 0, 0x02)
    s, _ = _read_element(body, offset, 0x02)
    return _lower_s(int.from_bytes(r, "big"), int.from_bytes(s, "big"), curve)


def _signature(key, signature):
    """A certificate's or SOD's signature as the circuit of its signer's key takes it."""
    return ecdsa_signature(signature, key.curve) if isinstance(key, ec.EcKey) else signature


def _public_key(prefix, key, hash_name):
    """A signer's public key under the parameter names of its circuit, with the salt length of a PSS signer.

    An RSA key comes without its exponent: only `reg_sod_*` takes one.
    """
    if isinstance(key, ec.EcKey):
        return {prefix + "_x": key.x.to_bytes(key.size, "big"), prefix + "_y": key.y.to_bytes(key.size, "big")}
    inputs = {prefix: key.modulus_bytes(), prefix + "_redc_param": _redc_param(key.n, key.size)}
    if key.pss:
        inputs["pss_salt_len"] = key.pss_salt_size(hash_name)
    return inputs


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
    """Inputs of `reg_dsc_*`. `csca_leaves` are the registry's leaves, with this CSCA's at `csca_index`."""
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
    # A circuit computes with one public exponent of an RSA CSCA (its id says which), so the key comes without it.
    inputs.update(_public_key("csca_pubkey", passport.csca_key, passport.profile.csca_hash))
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
    inputs.update(_public_key("dsc_pubkey", passport.dsc_key, passport.profile.sod_hash))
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


def request_aa_circuit(passport):
    """The id of the request circuit that checks this document's Active Authentication signature."""
    key = passport.aa_key
    return "request_aa_ecdsa_" + _curve_name(key.curve) if isinstance(key, ec.EcKey) else "request_aa_rsa"


def request_aa(passport, leaf_salt, leaves, leaf_index, scope_id, binding, current_date, mask, min_age):
    """Inputs of the document's `request_aa_*` circuit: the chip signs the challenge of `binding`."""
    inputs = _request(passport, leaf_salt, leaves, leaf_index, scope_id, binding, current_date, mask, min_age)
    inputs["dg15"] = document.pad(passport.files[15], document.DG15_SIZE)
    inputs["dg15_len"] = len(passport.files[15])
    key = passport.aa_key
    signature = passport.active_authentication(request.aa_challenge(binding))
    if isinstance(key, ec.EcKey):
        r, s = (int.from_bytes(half, "big") for half in (signature[: key.size], signature[key.size :]))
        inputs["aa_signature"] = _lower_s(r, s, key.curve)
        inputs["aa_hash_size"] = len(digest(passport.profile.aa.hash_name, b""))
    else:
        # The circuit computes modulo the modulus shifted up to 2048 bits (circuits/lib/aa).
        shifted_modulus = key.n << (8 * (AA_KEY_SIZE - key.size))
        inputs["aa_signature"] = signature.rjust(AA_KEY_SIZE, b"\0")
        inputs["aa_redc_param"] = _redc_param(shifted_modulus, AA_KEY_SIZE)
    return inputs

