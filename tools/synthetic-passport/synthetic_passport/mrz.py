"""The machine readable zone of a TD3 document (passport booklet) and the DG1 file that carries it."""

_WEIGHTS = (7, 3, 1)


def check_digit(text):
    """ICAO 9303-3, section 4.9: digits count as themselves, A-Z as 10-35, the filler '<' as 0."""
    total = 0
    for position, character in enumerate(text):
        if character == "<":
            value = 0
        elif character.isdigit():
            value = int(character)
        elif "A" <= character <= "Z":
            value = ord(character) - ord("A") + 10
        else:
            raise ValueError("not an MRZ character: %r" % character)
        total += value * _WEIGHTS[position % 3]
    return str(total % 10)


def td3(issuing_state, surname, given_names, document_number, nationality, date_of_birth, sex, date_of_expiry):
    """The two 44-character lines, joined. Dates are YYMMDD."""
    name = (surname + "<<" + given_names.replace(" ", "<")).ljust(39, "<")
    if len(name) != 39 or len(document_number) != 9:
        raise ValueError("name or document number does not fit a TD3 MRZ")
    line_1 = "P<" + issuing_state + name
    number = document_number + check_digit(document_number)
    birth = date_of_birth + check_digit(date_of_birth)
    expiry = date_of_expiry + check_digit(date_of_expiry)
    personal_number = "<" * 14 + check_digit("<" * 14)
    composite = check_digit(number + birth + expiry + personal_number)
    line_2 = number + nationality + birth + sex + expiry + personal_number + composite
    if len(line_1) != 44 or len(line_2) != 44:
        raise ValueError("malformed MRZ input")
    return line_1 + line_2


def dg1(mrz):
    """EF.DG1: tag 61 around the MRZ data object 5F1F."""
    data = mrz.encode("ascii")
    return bytes([0x61, len(data) + 3, 0x5F, 0x1F, len(data)]) + data
