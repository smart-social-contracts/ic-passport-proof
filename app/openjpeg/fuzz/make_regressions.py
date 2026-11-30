#!/usr/bin/env python3
"""Writes regressions/palette-255-channels.jp2: a JP2 file of one grey 1400 x 1400 component with one resolution level, and in
its header box a palette (pclr) with 255 columns and a component mapping (cmap) that makes 255 channels of the one component.
OpenJPEG applies a palette while it decodes, after the checks on the size of the picture: that file made it allocate 1.9 GB.
The decoder refuses a palette now and is told to ignore it (src/main/cpp/jpeg2000.c); JniSmoke checks that. The other files of
regressions/ are inputs the fuzzer found. Needs Pillow; the file is committed, run this only to change it.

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


if __name__ == "__main__":
    main(sys.argv[1]) if len(sys.argv) == 2 else sys.exit(__doc__)
