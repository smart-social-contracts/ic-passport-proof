import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))

from scenario import Scenario  # noqa: E402


@pytest.fixture(scope="session")
def scenario():
    return Scenario()
