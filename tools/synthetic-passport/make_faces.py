#!/usr/bin/env python3
"""Draws the made-up face pictures of the synthetic documents (faces/): a cartoon head, not anyone's photograph.

    python3 make_faces.py faces

Needs Pillow (any recent version) with OpenJPEG; the generator of the documents itself does not: it reads the files this
writes. Run it only to change the pictures, then commit them. The pictures are 413 x 531 pixels, the size ICAO Doc 9303
gives for a passport photo, so that a decoder meets the size a real chip has.

    face.png        the picture itself, the reference the decoders are compared with
    face.jpg        baseline JPEG, 4:2:0
    face.jp2        JPEG 2000 in the JP2 file format, lossless (5/3 wavelet), so a decoder must give back face.png exactly
    face.j2k        JPEG 2000 codestream, lossy (9/7 wavelet, 40:1), as many passports have
    face-grey.jp2   the same face in grey, one component
    face-onelevel.jp2  lossless again, with one resolution level (no wavelet decomposition): a decoder that leaves levels out cannot
                    leave any out of this one, which once crashed OpenJPEG
    face-thumbnail.jpg  the picture as the app keeps it in My documents (144 x 185, JPEG quality 80), for the pictures of its screens
"""
import pathlib
import sys

from PIL import Image, ImageDraw

WIDTH, HEIGHT = 413, 531


def draw():
    image = Image.new("RGB", (WIDTH, HEIGHT))
    pixels = image.load()
    for y in range(HEIGHT):  # a plain background, lighter at the top: what a passport photo has
        for x in range(WIDTH):
            pixels[x, y] = (208 - y // 14, 214 - y // 14, 222 - y // 14)
    pen = ImageDraw.Draw(image)
    pen.polygon([(30, HEIGHT), (70, 430), (150, 400), (263, 400), (343, 430), (383, HEIGHT)], fill=(52, 64, 96))  # shoulders
    pen.rectangle([170, 340, 243, 420], fill=(214, 168, 140))  # neck
    pen.ellipse([92, 70, 321, 390], fill=(226, 180, 150))  # head
    pen.pieslice([84, 52, 329, 300], 180, 360, fill=(70, 46, 30))  # hair
    for centre in (155, 258):  # eyes and eyebrows
        pen.ellipse([centre - 24, 215, centre + 24, 245], fill=(250, 250, 250))
        pen.ellipse([centre - 11, 217, centre + 11, 243], fill=(60, 90, 60))
        pen.ellipse([centre - 5, 224, centre + 5, 236], fill=(10, 10, 10))
        pen.line([centre - 30, 190, centre + 28, 184], fill=(60, 40, 28), width=9)
    pen.polygon([(206, 245), (188, 308), (206, 316), (226, 308)], fill=(204, 154, 126))  # nose
    pen.arc([160, 300, 252, 360], 20, 160, fill=(150, 70, 70), width=7)  # mouth
    return image


def main(directory):
    out = pathlib.Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    face = draw()
    face.save(out / "face.png", optimize=True)
    face.save(out / "face.jpg", quality=85, subsampling=2, optimize=False)
    face.save(out / "face.jp2", irreversible=False, num_resolutions=6)
    face.save(out / "face.j2k", irreversible=True, quality_mode="rates", quality_layers=[40], num_resolutions=6)
    face.convert("L").save(out / "face-grey.jp2", irreversible=False, num_resolutions=6)
    face.save(out / "face-onelevel.jp2", irreversible=False, num_resolutions=1)
    face.resize((144, 185), Image.LANCZOS).save(out / "face-thumbnail.jpg", quality=80)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) == 2 else sys.exit(__doc__))
