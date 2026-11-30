"""Command line: python -m synthetic_passport <command> ...

    profiles                         list the documents this tool can make
    generate <profile> <directory>   write the chip dump of a profile
    photos                           list the documents whose DG2 holds a made-up face picture
    generate-photo <name> <directory>  write the chip dump of one of them
    aa <profile> <challenge-hex>     the chip's Active Authentication signature for an 8-byte challenge
"""
import sys

from synthetic_passport.passport import Passport
from synthetic_passport.photos import PHOTO_DOCUMENTS, photo_passport
from synthetic_passport.profiles import PROFILES


def main(arguments):
    if arguments == ["profiles"]:
        for profile in PROFILES.values():
            print("%-20s %s" % (profile.name, profile.summary))
    elif arguments == ["photos"]:
        for name, (profile, file, _) in PHOTO_DOCUMENTS.items():
            print("%-20s the profile %s with the face picture %s" % (name, profile, file))
    elif len(arguments) == 3 and arguments[0] == "generate" and arguments[1] in PROFILES:
        Passport(PROFILES[arguments[1]]).write(arguments[2])
    elif len(arguments) == 3 and arguments[0] == "generate-photo" and arguments[1] in PHOTO_DOCUMENTS:
        photo_passport(arguments[1]).write(arguments[2])
    elif len(arguments) == 3 and arguments[0] == "aa" and arguments[1] in PROFILES:
        print(Passport(PROFILES[arguments[1]]).active_authentication(bytes.fromhex(arguments[2])).hex())
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
