import pytest

from synthetic_passport.passport import Passport
from synthetic_passport.profiles import PROFILES


@pytest.fixture(scope="session", params=sorted(PROFILES))
def passport(request):
    return Passport(PROFILES[request.param])


@pytest.fixture(scope="session")
def rsa_aa():
    return Passport(PROFILES["rsa_aa"])
