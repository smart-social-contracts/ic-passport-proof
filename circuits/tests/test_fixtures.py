"""The committed fixtures belong to the circuits as they are now."""
import noir

FIXTURES = noir.CIRCUITS / "fixtures"


def test_fixture_keys_are_the_keys_of_the_compiled_circuits():
    # A changed circuit has another key, and the committed proofs no longer verify under it:
    # rerun scripts/make-fixtures.
    keys = sorted((FIXTURES / "vk").glob("*.vk"))
    assert len(keys) == 7
    for key in keys:
        assert key.read_bytes() == noir.verification_key(key.stem).read_bytes(), key.name
