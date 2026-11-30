"""The documents whose DG2 holds a made-up face picture: the container is what a chip has, the SOD lists DG2's hash, and
the committed files are what the generator writes."""
import pathlib

import pytest

from synthetic_passport.__main__ import main
from synthetic_passport.hashes import digest
from synthetic_passport.photos import FACES, PHOTO_DOCUMENTS, photo_passport

COMMITTED = pathlib.Path(__file__).resolve().parents[1] / "documents-photo"
JPEG, JP2, J2K = b"\xff\xd8\xff", bytes.fromhex("0000000c6a5020200d0a870a"), bytes.fromhex("ff4fff51")


def element(data, offset):
    """(tag, start, end) of the BER element at `offset`."""
    tag = data[offset]
    offset += 1
    if tag & 0x1F == 0x1F:
        tag = tag << 8 | data[offset]
        offset += 1
    size = data[offset]
    offset += 1
    if size & 0x80:
        count = size & 0x7F
        size = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    return tag, offset, offset + size


def biometric_data_block(dg2):
    tag, start, end = element(dg2, 0)
    assert tag == 0x75 and end == len(dg2)
    tag, start, end = element(dg2, start)  # 7F61
    assert tag == 0x7F61
    _, count_start, count_end = element(dg2, start)  # the number of instances
    tag, start, end = element(dg2, count_end)  # 7F60
    assert tag == 0x7F60
    _, header_start, header_end = element(dg2, start)  # A1
    tag, start, end = element(dg2, header_end)
    assert tag == 0x5F2E
    return dg2[start:end]


@pytest.mark.parametrize("name", sorted(PHOTO_DOCUMENTS))
def test_dg2_is_an_iso_19794_5_face_record_around_the_picture(name):
    passport = photo_passport(name)
    _, file, jpeg2000 = PHOTO_DOCUMENTS[name]
    picture = (FACES / file).read_bytes()
    record = biometric_data_block(passport.files[2])
    assert record[:8] == b"FAC\x00010\x00"
    assert int.from_bytes(record[8:12], "big") == len(record)
    assert int.from_bytes(record[12:14], "big") == 1
    assert int.from_bytes(record[14:18], "big") == len(record) - 14  # the face block runs to the end
    assert int.from_bytes(record[18:20], "big") == 0  # no feature points
    assert record[35] == (1 if jpeg2000 else 0)  # image data type
    assert (int.from_bytes(record[36:38], "big"), int.from_bytes(record[38:40], "big")) == (413, 531)
    assert record[46:] == picture
    assert picture.startswith(JPEG if not jpeg2000 else (JP2 if file.endswith(".jp2") else J2K))


@pytest.mark.parametrize("name", sorted(PHOTO_DOCUMENTS))
def test_the_sod_lists_the_hash_of_the_photo_dg2(name):
    passport = photo_passport(name)
    algorithm = passport.profile.data_group_hash
    assert digest(algorithm, passport.files[2]) in passport.e_content


@pytest.mark.parametrize("name", sorted(PHOTO_DOCUMENTS))
def test_committed_photo_documents_are_what_the_generator_writes(name, tmp_path):
    photo_passport(name).write(tmp_path)
    committed = COMMITTED / name
    written = sorted(path.name for path in tmp_path.iterdir())
    assert written == sorted(path.name for path in committed.iterdir())
    for file in written:
        assert (tmp_path / file).read_bytes() == (committed / file).read_bytes(), file


def test_command_line(tmp_path, capsys):
    assert main(["photos"]) == 0
    assert "rsa_aa_jp2" in capsys.readouterr().out
    assert main(["generate-photo", "rsa_aa_jp2", str(tmp_path / "out")]) == 0
    assert len((tmp_path / "out" / "EF.DG2.bin").read_bytes()) > 40000
    assert main(["generate-photo", "no_such_document", str(tmp_path / "out")]) == 2
