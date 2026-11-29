import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))

from scenario import FIXTURE_PROFILES, Scenario  # noqa: E402


@pytest.fixture(scope="session")
def scenario():
    """One registry with the documents of circuits/fixtures and one whose chip has an ECDSA key."""
    return Scenario(FIXTURE_PROFILES + ("ecdsa_aa",))
