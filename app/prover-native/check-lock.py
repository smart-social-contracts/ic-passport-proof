#!/usr/bin/env python3
"""Check that Cargo.lock builds witness generation from the crates nargo 1.0.0 was built from.

    app/prover-native/check-lock.py      (after cargo has fetched the dependencies)

Every crates.io package in our Cargo.lock must be in the Cargo.lock of the noir commit we depend on, at the same
version and checksum. A git dependency does not bring its lock file along, so cargo would otherwise be free to pick
newer versions of what the ACVM depends on. Noir's lock file is read from cargo's checkout of that commit.
"""
import os
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
CARGO_HOME = pathlib.Path(os.environ.get("CARGO_HOME", pathlib.Path.home() / ".cargo"))


def crates_io_packages(lock_file):
    """(name, version, checksum) of every crates.io package in a Cargo.lock."""
    packages = set()
    for block in lock_file.read_text().split("[[package]]")[1:]:
        fields = dict(re.findall(r'^(\w+) = "(.*)"$', block, re.MULTILINE))
        if fields.get("source", "").startswith("registry+"):
            packages.add((fields["name"], fields["version"], fields["checksum"]))
    return packages


def main():
    manifest = (HERE / "Cargo.toml").read_text()
    (commit,) = set(re.findall(r'git = "https://github.com/noir-lang/noir", rev = "([0-9a-f]{40})"', manifest))
    checkouts = list(CARGO_HOME.glob(f"git/checkouts/noir-*/{commit[:7]}/Cargo.lock"))
    if len(checkouts) != 1:
        sys.exit(f"check-lock: expected one noir checkout at {commit[:7]} under {CARGO_HOME}, found {len(checkouts)}")
    not_noirs = sorted(crates_io_packages(HERE / "Cargo.lock") - crates_io_packages(checkouts[0]))
    if not_noirs:
        sys.exit("check-lock: not in noir's Cargo.lock at this version and checksum:\n" +
                 "\n".join(f"  {name} {version}" for name, version, _ in not_noirs))
    print(f"check-lock: every crates.io package is the one noir {commit[:7]} locks")


if __name__ == "__main__":
    main()
