#!/usr/bin/env python3
"""Writes two kinds of file into regressions/ (the others there are inputs the fuzzer found):

- palette-255-channels.jp2: a JP2 file of one grey 1400 x 1400 component with one resolution level, and in its header box a
  palette (pclr) with 255 columns and a component mapping (cmap) that makes 255 channels of the one component. OpenJPEG applies
  a palette while it decodes, after the checks on the size of the picture: that file made it allocate 1.9 GB.
- eoc-before-cod.j2k and sod-before-cod.j2k: 4 components of 1400 x 1400, then an EOC (or an SOD) where the main header goes
  on, then a COD with precincts of 2 x 2 samples. OpenJPEG has no handler for an EOC or an SOD in the main header, skips it
  like an unknown marker and reads the COD behind it; a walk of the markers that took the EOC for the end of the codestream
  never saw that COD: the file passed every check and made the decoder allocate 4 GB.

The decoder refuses all three now (src/main/cpp/jpeg2000.c); JniSmoke checks that. Needs Pillow for the first; the files are
committed, run this only to change them.

    python3 make_regressions.py regressions
"""
import io
import pathlib
import struct
import sys

from PIL import Image

CHANNELS = 255


def box(kind, payload):
    return struct.pack(">I", 8 + len(payload)) + kind + payload


def boxes(data):
    position = 0
    while position < len(data):
        (length,) = struct.unpack(">I", data[position : position + 4])
        yield data[position + 4 : position + 8], data[position + 8 : position + length]
        position += length


def codestream_with_cod_after(early_marker):
    """SOC, SIZ (4 components of 1400 x 1400), [early_marker], COD with 2 x 2 precincts, QCD, and one tile-part."""
    levels = 2
    siz = struct.pack(">HHHIIIIIIIIH", 0xFF51, 38 + 3 * 4, 0, 1400, 1400, 0, 0, 1400, 1400, 0, 0, 4) + bytes([7, 1, 1]) * 4
    cod = struct.pack(">HHBBHB", 0xFF52, 12 + levels + 1, 1, 0, 1, 0) + bytes([levels, 4, 4, 0, 1]) + bytes([0x11] * (levels + 1))
    qcd = struct.pack(">HHB", 0xFF5C, 3 + 3 * levels + 1, 0x40) + bytes([8 << 3] * (3 * levels + 1))
    tile_part = struct.pack(">HHHIBB", 0xFF90, 10, 0, 0, 0, 1) + struct.pack(">H", 0xFF93) + bytes(8)
    return struct.pack(">H", 0xFF4F) + siz + early_marker + cod + qcd + tile_part


def main(directory):
    out = pathlib.Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    plain = io.BytesIO()
    Image.new("L", (1400, 1400), 128).save(plain, format="JPEG2000", irreversible=False, num_resolutions=1)
    palette = box(b"pclr", struct.pack(">HB", 2, CHANNELS) + bytes([7] * CHANNELS) + bytes(i % 256 for i in range(2 * CHANNELS)))
    mapping = box(b"cmap", b"".join(struct.pack(">HBB", 0, 1, column) for column in range(CHANNELS)))
    result = b""
    for kind, payload in boxes(plain.getvalue()):
        if kind == b"jp2h":
            payload += palette + mapping
        result += box(kind, payload)
    (out / "palette-255-channels.jp2").write_bytes(result)
    (out / "eoc-before-cod.j2k").write_bytes(codestream_with_cod_after(struct.pack(">H", 0xFFD9)))
    (out / "sod-before-cod.j2k").write_bytes(codestream_with_cod_after(struct.pack(">H", 0xFF93)))


if __name__ == "__main__":
    main(sys.argv[1]) if len(sys.argv) == 2 else sys.exit(__doc__)
