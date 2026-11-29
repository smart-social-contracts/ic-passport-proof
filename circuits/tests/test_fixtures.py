"""The committed fixtures belong to the circuits as they are now."""
import hashlib
import json

import noir

FIXTURES = noir.CIRCUITS / "fixtures"


def test_fixture_keys_are_the_keys_the_app_ships():
    # fixtures/vk holds the key of every circuit. app-assets.manifest.json lists the sha256 of the same keys,
    # and CI builds that manifest again from the circuits (scripts/build-app-assets): a changed circuit has
    # another key, and the committed proofs no longer verify under it. Rerun scripts/make-fixtures.
    manifest = json.loads((noir.CIRCUITS / "app-assets.manifest.json").read_text())["sha256"]
    keys = {key.name: hashlib.sha256(key.read_bytes()).hexdigest() for key in (FIXTURES / "vk").glob("*.vk")}
    assert sorted(keys) == [circuit_id + ".vk" for circuit_id in noir.circuit_ids()]
    assert keys == {name: digest for name, digest in manifest.items() if name.endswith(".vk")}
