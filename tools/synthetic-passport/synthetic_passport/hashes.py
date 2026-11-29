"""The hash algorithms of ICAO 9303 documents, by the short names used across this package."""
import hashlib

OIDS = {
    "sha1": "1.3.14.3.2.26",
    "sha224": "2.16.840.1.101.3.4.2.4",
    "sha256": "2.16.840.1.101.3.4.2.1",
    "sha384": "2.16.840.1.101.3.4.2.2",
    "sha512": "2.16.840.1.101.3.4.2.3",
}


def digest(name, data):
    if name not in OIDS:
        raise ValueError("unsupported hash: %s" % name)
    return hashlib.new(name, data).digest()
