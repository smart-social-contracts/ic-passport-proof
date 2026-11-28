from ipp_crypto import document


def test_commitments_match_noir(noir):
    i, o = noir["in"], noir["out"]
    fields = i["fields"]
    assert document.comm_1(fields[2], i["country"], i["tbs_certificate"]) == o["comm_1"]
    secret = document.private_nullifier(i["dg1"], i["e_content"], i["sod_signature_rsa_2048"])
    assert secret == o["private_nullifier_rsa_2048"]
    assert document.private_nullifier(i["dg1"], i["e_content"], i["sod_signature_p256"]) == o["private_nullifier_p256"]
    assert document.comm_2(fields[3], i["country"], i["signed_attributes"], i["dg1"], i["e_content"], secret) == o["comm_2"]


def test_leaf_matches_noir(noir):
    i, o = noir["in"], noir["out"]
    secret = o["private_nullifier_rsa_2048"]
    assert document.dg15_hash(i["dg15"]) == o["dg15_hash"]
    assert document.document_leaf(i["fields"][4], i["dg1"], secret, i["dg15"]) == o["leaf"]
    assert document.document_leaf(i["fields"][4], i["dg1"], secret, None) == o["leaf_without_dg15"]


def test_no_dg15_commits_to_zero():
    assert document.dg15_hash(None) == 0
    assert document.dg15_hash(b"") == 0
