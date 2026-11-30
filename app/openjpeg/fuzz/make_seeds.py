#!/usr/bin/env python3
"""Writes the small seed pictures of the fuzzer (seeds/): the made-up face, shrunk to 48 x 64 pixels, as JPEG 2000 files and
codestreams with the options that make a decoder's code paths differ: tiles, quality layers, all five progression orders,
precincts and code-block sizes, the reversible and the irreversible transform, no colour transform, grey, and the SOP and EPH
markers. The last two bytes of a seed are not part of the picture: they are the wanted size (fuzz_decode.c). A seed that decodes in a millisecond lets the fuzzer try thousands of changes a second where the 400 x 500 pixel
faces allow ten. Needs Pillow; the seeds are committed, run it only to change them.

    python3 make_seeds.py ../../../tools/synthetic-passport/faces/face.png seeds
"""
import pathlib
import sys

from PIL import Image

OPTIONS = {
    "lossless": dict(irreversible=False, num_resolutions=3),
    "lossy": dict(irreversible=True, quality_mode="rates", quality_layers=[20], num_resolutions=4),
    "layers": dict(irreversible=True, quality_mode="rates", quality_layers=[40, 12, 4], num_resolutions=3),
    "tiles": dict(irreversible=False, tile_size=(32, 32), num_resolutions=3),
    "tiles-uneven": dict(irreversible=False, tile_size=(30, 20), num_resolutions=3),
    "rpcl": dict(irreversible=False, progression="RPCL", num_resolutions=3),
    "pcrl": dict(irreversible=False, progression="PCRL", num_resolutions=3),
    "cprl": dict(irreversible=False, progression="CPRL", num_resolutions=3),
    "rlcp": dict(irreversible=False, progression="RLCP", num_resolutions=3),
    "precincts": dict(irreversible=False, precinct_size=(16, 16), num_resolutions=3),
    "codeblocks": dict(irreversible=False, codeblock_size=(8, 8), num_resolutions=3),
    "no-mct": dict(irreversible=False, mct=0, num_resolutions=3),
    "markers": dict(irreversible=False, sop=True, eph=True, plt=True, num_resolutions=3),
    "one-level": dict(irreversible=False, num_resolutions=1),
}


def main(source, directory):
    out = pathlib.Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    face = Image.open(source).convert("RGB").resize((48, 64), Image.LANCZOS)
    number = 0

    def write(image, name, **options):
        """The picture, then the two bytes fuzz_decode.c reads the wanted size from (one more size for every seed)."""
        nonlocal number
        number += 1
        path = out / name
        image.save(path, **options)
        path.write_bytes(path.read_bytes() + bytes([1 + 13 * number % 200, 1 + 29 * number % 200]))

    for name, options in OPTIONS.items():
        write(face, "%s.jp2" % name, **options)
        write(face, "%s.j2k" % name, **options)
    grey = face.convert("L")
    write(grey, "grey.jp2", irreversible=False, num_resolutions=3)
    write(grey, "grey.j2k", irreversible=True, quality_mode="rates", quality_layers=[16], num_resolutions=3)


if __name__ == "__main__":
    main(*sys.argv[1:3]) if len(sys.argv) == 3 else sys.exit(__doc__)
