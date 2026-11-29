#!/usr/bin/env python3
"""Print what an APK is made of, in bytes, as a Markdown table.

    build/apk-size.py <apk>

Sizes are as stored in the zip: the compressed size is what the APK costs, the uncompressed size what it costs on the
phone once the files are read. The last row is the zip's own structure and any padding added for alignment.
"""
import pathlib
import sys
import zipfile

# The first rule that matches a path wins.
PARTS = [
    ("prover library (libippprover.so)", lambda n: n == "lib/arm64-v8a/libippprover.so"),
    ("JPEG 2000 decoder (libippjp2.so)", lambda n: n == "lib/arm64-v8a/libippjp2.so"),
    ("other native libraries (MRZ reader)", lambda n: n.startswith("lib/") and n.endswith(".so")),
    ("SRS (assets/srs)", lambda n: n.startswith("assets/srs/")),
    ("compiled circuits (assets/circuits)", lambda n: n.startswith("assets/circuits/")),
    ("MRZ language data (assets/tessdata)", lambda n: n.startswith("assets/tessdata/")),
    ("dex code (classes*.dex)", lambda n: n.startswith("classes") and n.endswith(".dex")),
    ("other (resources, manifest, licences)", lambda n: True),
]


def breakdown(apk):
    """[(part, files, uncompressed bytes, compressed bytes)] for every part, and the size of the APK file."""
    totals = {name: [0, 0, 0] for name, _ in PARTS}
    with zipfile.ZipFile(apk) as archive:
        for entry in archive.infolist():
            name = next(name for name, matches in PARTS if matches(entry.filename))
            totals[name][0] += 1
            totals[name][1] += entry.file_size
            totals[name][2] += entry.compress_size
    rows = [(name, *totals[name]) for name, _ in PARTS]
    size = pathlib.Path(apk).stat().st_size
    rows.append(("zip structure and padding", 0, 0, size - sum(row[3] for row in rows)))
    return rows, size


def mib(size):
    return "%.1f MiB" % (size / 1048576)


def table(apk):
    rows, size = breakdown(apk)
    lines = ["| Part | Files | Uncompressed | In the APK | Share of the APK |", "|---|---:|---:|---:|---:|"]
    for name, files, uncompressed, compressed in rows:
        lines.append("| %s | %d | %s | %s | %.1f%% |" % (name, files, mib(uncompressed), mib(compressed), 100 * compressed / size))
    lines.append("| **APK file** | | | **%s** (%d bytes) | |" % (mib(size), size))
    return "\n".join(lines)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    print(table(sys.argv[1]))
