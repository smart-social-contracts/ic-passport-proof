"""Synthetic documents whose DG2 holds a made-up face picture (faces/, drawn by make_faces.py), in each of the formats a
chip uses: JPEG, JPEG 2000 in a JP2 file, a bare JPEG 2000 codestream, and a grey picture. The other fields and keys are
those of an ordinary profile, so a photo document differs from it in DG2 and in the SOD that lists DG2's hash.

They are kept apart from `documents/` on purpose: the circuit tests and the witness vectors go through every document
there, and none of them looks at DG2.
"""
import pathlib

from synthetic_passport.passport import Passport
from synthetic_passport.profiles import PROFILES

FACES = pathlib.Path(__file__).resolve().parents[1] / "faces"
# What make_faces.py draws.
WIDTH, HEIGHT = 413, 531


class Face:
    def __init__(self, file, jpeg2000):
        self.image = (FACES / file).read_bytes()
        self.jpeg2000 = jpeg2000
        self.width, self.height = WIDTH, HEIGHT


# name -> (profile, picture file, whether the picture is JPEG 2000)
PHOTO_DOCUMENTS = {
    "rsa_aa_jpeg": ("rsa_aa", "face.jpg", False),
    "rsa_aa_jp2": ("rsa_aa", "face.jp2", True),
    "ecdsa_noaa_j2k": ("ecdsa_noaa", "face.j2k", True),
    "ecdsa_noaa_grey": ("ecdsa_noaa", "face-grey.jp2", True),
}


def photo_passport(name):
    profile, file, jpeg2000 = PHOTO_DOCUMENTS[name]
    return Passport(PROFILES[profile], face=Face(file, jpeg2000))
