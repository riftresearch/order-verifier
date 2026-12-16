"""Strict ITU-T X.690 DER parser enforcing canonical DER encoding (SPEC §3)."""

from __future__ import annotations

from dataclasses import dataclass

TAG_BOOLEAN = 0x01
TAG_INTEGER = 0x02
TAG_BIT_STRING = 0x03
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_UTF8_STRING = 0x0C
TAG_UTC_TIME = 0x17
TAG_GENERALIZED_TIME = 0x18
TAG_SEQUENCE = 0x30
TAG_SET = 0x31

MAX_DER_NESTING_DEPTH = 32
MAX_OID_CONTENT_BYTES = 39
MAX_U32 = 0xFFFFFFFF


@dataclass(frozen=True, slots=True)
class DerElement:
    tag: int
    constructed: bool
    raw: bytes
    value: bytes
    next_offset: int


def read_der_element(buf: bytes, offset: int, end: int | None = None) -> DerElement:
    if end is None:
        end = len(buf)
    if offset >= end:
        raise ValueError("DER: unexpected end of input")
    tag = buf[offset]
    if (tag & 0x1F) == 0x1F:
        raise ValueError("DER: high-tag-number form not permitted")
    constructed = (tag & 0x20) != 0

    pos = offset + 1
    if pos >= end:
        raise ValueError("DER: truncated length")
    len_byte = buf[pos]
    pos += 1

    if len_byte == 0x80:
        raise ValueError("DER: indefinite length forbidden")
    if len_byte < 0x80:
        length = len_byte
    else:
        num_octets = len_byte & 0x7F
        if num_octets == 0 or num_octets > 4:
            raise ValueError("DER: invalid length octet count")
        if pos + num_octets > end:
            raise ValueError("DER: truncated long-form length")
        if buf[pos] == 0x00:
            raise ValueError("DER: non-minimal length encoding (leading zero)")
        length = int.from_bytes(buf[pos : pos + num_octets], "big")
        pos += num_octets
        if length < 128:
            raise ValueError("DER: non-minimal length encoding (< 128)")

    value_end = pos + length
    if value_end > end:
        raise ValueError("DER: element extends beyond parent boundary")
    return DerElement(
        tag=tag,
        constructed=constructed,
        raw=buf[offset:value_end],
        value=buf[pos:value_end],
        next_offset=value_end,
    )


def parse_exact_der_element(buf: bytes, expected_tag: int | None = None) -> DerElement:
    el = read_der_element(buf, 0, len(buf))
    if el.next_offset != len(buf):
        raise ValueError("DER: trailing bytes after top-level element")
    if expected_tag is not None and el.tag != expected_tag:
        raise ValueError(f"DER: expected tag 0x{expected_tag:02x}, got 0x{el.tag:02x}")
    return el


def read_children(container: DerElement) -> list[DerElement]:
    if not container.constructed:
        raise ValueError("DER: expected constructed element")
    children: list[DerElement] = []
    pos = 0
    val = container.value
    end = len(val)
    while pos < end:
        child = read_der_element(val, pos, end)
        children.append(child)
        pos = child.next_offset
    return children


_UNIVERSAL_PRIMITIVE_ONLY_TAGS = frozenset(
    {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0C, 0x13, 0x16, 0x17, 0x18}
)


def validate_canonical_der_tree(el: DerElement, depth: int = 0) -> None:
    if depth > MAX_DER_NESTING_DEPTH:
        raise ValueError("DER: nesting depth exceeded")
    if el.tag == 0x00:
        raise ValueError("DER: end-of-contents tag 0x00 forbidden")
    if el.constructed:
        if (el.tag & 0xC0) == 0x00 and (el.tag & 0x1F) in _UNIVERSAL_PRIMITIVE_ONLY_TAGS:
            raise ValueError("DER: primitive universal tag must not be constructed")
        children = read_children(el)
        if el.tag == TAG_SET and len(children) > 1:
            for i in range(1, len(children)):
                if children[i - 1].raw > children[i].raw:
                    raise ValueError("DER: SET elements not in canonical order")
        for child in children:
            validate_canonical_der_tree(child, depth + 1)
        return
    if el.tag == TAG_BOOLEAN:
        parse_der_boolean(el)
    elif el.tag == TAG_INTEGER:
        validate_der_integer_bytes(el.value)
    elif el.tag == TAG_BIT_STRING:
        parse_der_bit_string(el)
    elif el.tag == TAG_NULL:
        if len(el.value) != 0:
            raise ValueError("DER: NULL must have length 0")
    elif el.tag == TAG_OID:
        parse_der_oid(el)
    elif el.tag == TAG_UTF8_STRING:
        try:
            el.value.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("DER: invalid UTF-8 in UTF8String") from exc
    elif el.tag in (0x10, 0x11):
        raise ValueError("DER: SEQUENCE and SET must be constructed")


def validate_x500_name(el: DerElement) -> None:
    """Validate an RFC 5280 Name (SEQUENCE OF SET OF AttributeTypeAndValue)."""
    if el.tag != TAG_SEQUENCE:
        raise ValueError("DER: X.500 Name must be a SEQUENCE")
    for rdn in read_children(el):
        if rdn.tag != TAG_SET:
            raise ValueError("DER: X.500 RelativeDistinguishedName must be a SET")
        atvs = read_children(rdn)
        if not atvs:
            raise ValueError("DER: X.500 RelativeDistinguishedName SET must not be empty")
        for i in range(1, len(atvs)):
            if atvs[i - 1].raw > atvs[i].raw:
                raise ValueError("DER: SET elements not in canonical order")
        for atv in atvs:
            if atv.tag != TAG_SEQUENCE:
                raise ValueError("DER: X.500 AttributeTypeAndValue must be a SEQUENCE")
            fields = read_children(atv)
            if len(fields) != 2:
                raise ValueError("DER: X.500 AttributeTypeAndValue must have 2 fields")
            parse_der_oid(fields[0])
            validate_canonical_der_tree(fields[1], 0)


def parse_der_boolean(el: DerElement) -> bool:
    if el.tag != TAG_BOOLEAN or len(el.value) != 1:
        raise ValueError("DER: invalid BOOLEAN")
    if el.value[0] == 0x00:
        return False
    if el.value[0] == 0xFF:
        return True
    raise ValueError("DER: non-canonical BOOLEAN value")


def validate_der_integer_bytes(val: bytes) -> None:
    if not val:
        raise ValueError("DER: empty INTEGER")
    if len(val) > 1:
        if val[0] == 0x00 and (val[1] & 0x80) == 0:
            raise ValueError("DER: non-minimal INTEGER (leading 0x00)")
        if val[0] == 0xFF and (val[1] & 0x80) != 0:
            raise ValueError("DER: non-minimal INTEGER (leading 0xff)")


def parse_der_non_negative_small_int(el: DerElement, max_val: int) -> int:
    if el.tag != TAG_INTEGER:
        raise ValueError("DER: expected INTEGER")
    validate_der_integer_bytes(el.value)
    if (el.value[0] & 0x80) != 0:
        raise ValueError("DER: expected non-negative INTEGER")
    unsigned = el.value[1:] if len(el.value) > 1 and el.value[0] == 0x00 else el.value
    if len(unsigned) > 4:
        raise ValueError("DER: integer out of range")
    val = int.from_bytes(unsigned, "big")
    if val > max_val:
        raise ValueError(f"DER: integer {val} exceeds max {max_val}")
    return val


def validate_positive_serial(el: DerElement) -> None:
    if el.tag != TAG_INTEGER:
        raise ValueError("DER: serialNumber must be INTEGER")
    validate_der_integer_bytes(el.value)
    if (el.value[0] & 0x80) != 0:
        raise ValueError("DER: serialNumber must be positive")
    if not any(b != 0 for b in el.value):
        raise ValueError("DER: serialNumber must be > 0")
    unsigned_len = len(el.value) - (1 if el.value[0] == 0x00 else 0)
    if unsigned_len > 20:
        raise ValueError("DER: serialNumber exceeds 20 octets")


def parse_der_bit_string(el: DerElement) -> tuple[int, bytes]:
    if el.tag != TAG_BIT_STRING or not el.value:
        raise ValueError("DER: invalid BIT STRING")
    unused = el.value[0]
    if unused > 7:
        raise ValueError("DER: BIT STRING unused bits > 7")
    data = el.value[1:]
    if not data:
        if unused != 0:
            raise ValueError("DER: empty BIT STRING with non-zero unused bits")
        return 0, data
    if unused > 0:
        mask = (1 << unused) - 1
        if (data[-1] & mask) != 0:
            raise ValueError("DER: BIT STRING has non-zero unused trailing bits")
    return unused, data


def parse_der_oid(el: DerElement) -> str:
    """Strictly decode a DER OBJECT IDENTIFIER per SPEC §3.1:
    1..=39 content octets, canonical base-128 VLQ for every subidentifier (including
    the combined first subidentifier), and every arc <= uint32 max.
    """
    if el.tag != TAG_OID or not el.value or len(el.value) > MAX_OID_CONTENT_BYTES:
        raise ValueError("DER: invalid OID length")
    v = el.value
    subids: list[int] = []
    i = 0
    while i < len(v):
        if v[i] == 0x80:
            raise ValueError("DER: non-canonical OID subidentifier (leading 0x80)")
        val = 0
        while True:
            if i >= len(v):
                raise ValueError("DER: truncated OID subidentifier")
            b = v[i]
            i += 1
            if val > ((MAX_U32 + 80) >> 7):
                raise ValueError("DER: OID arc exceeds u32::MAX")
            val = (val << 7) | (b & 0x7F)
            if val > MAX_U32 + 80:
                raise ValueError("DER: OID arc exceeds u32::MAX")
            if (b & 0x80) == 0:
                break
        subids.append(val)

    first = subids[0]
    if first < 40:
        arc0, arc1 = 0, first
    elif first < 80:
        arc0, arc1 = 1, first - 40
    else:
        arc0, arc1 = 2, first - 80
    if arc1 > MAX_U32:
        raise ValueError("DER: OID second arc exceeds u32::MAX")

    arcs = [arc0, arc1]
    for arc in subids[1:]:
        if arc > MAX_U32:
            raise ValueError("DER: OID arc exceeds u32::MAX")
        arcs.append(arc)
    return ".".join(str(a) for a in arcs)


def parse_der_ia5_string(el: DerElement) -> str:
    for b in el.value:
        if b > 0x7F:
            raise ValueError("DER: non-ASCII byte in IA5String")
    return el.value.decode("ascii")


def _is_leap_year(year: int) -> bool:
    return (year % 4 == 0 and year % 100 != 0) or (year % 400 == 0)


def _days_in_month(year: int, month: int) -> int:
    if month in (1, 3, 5, 7, 8, 10, 12):
        return 31
    if month in (4, 6, 9, 11):
        return 30
    if month == 2:
        return 29 if _is_leap_year(year) else 28
    return 0


def calendar_to_epoch_seconds(
    year: int, month: int, day: int, hour: int, minute: int, second: int
) -> int:
    """Convert proleptic Gregorian UTC calendar fields (year 0001..=9999) to Unix epoch seconds."""
    if not (1 <= year <= 9999 and 1 <= month <= 12):
        raise ValueError("invalid calendar timestamp")
    if not (
        1 <= day <= _days_in_month(year, month)
        and 0 <= hour <= 23
        and 0 <= minute <= 59
        and 0 <= second <= 59
    ):
        raise ValueError("invalid calendar timestamp")
    y = year - (1 if month <= 2 else 0)
    era = y // 400
    yoe = y - era * 400
    doy = (153 * (month + (9 if month <= 2 else -3)) + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    days = era * 146097 + doe - 719468
    return days * 86400 + hour * 3600 + minute * 60 + second


def epoch_seconds_to_calendar(secs: int) -> tuple[int, int, int, int, int, int]:
    """Convert Unix epoch seconds to proleptic Gregorian UTC (year, month, day, hour, minute, second)."""
    days, rem = divmod(secs, 86400)
    hour, rem = divmod(rem, 3600)
    minute, second = divmod(rem, 60)
    z = days + 719468
    era = z // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    y = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    day = doy - (153 * mp + 2) // 5 + 1
    month = mp + (3 if mp < 10 else -9)
    year = y + (1 if month <= 2 else 0)
    return year, month, day, hour, minute, second


def _is_ascii_digits(s: str) -> bool:
    return bool(s) and all("0" <= c <= "9" for c in s)


def parse_der_time_strict(el: DerElement) -> int:
    """Enforce UTCTime (1970..=2049) and GeneralizedTime (2050..=9999) per SPEC §3.5."""
    s = parse_der_ia5_string(el)
    if el.tag == TAG_UTC_TIME:
        if len(s) != 13 or s[12] != "Z" or not _is_ascii_digits(s[:12]):
            raise ValueError(f"DER: invalid UTCTime {s!r}")
        yy = int(s[0:2])
        if yy >= 70:
            year = 1900 + yy
        elif yy <= 49:
            year = 2000 + yy
        else:
            raise ValueError(f"DER: UTCTime year 19{yy:02d} precedes 1970 floor")
        return calendar_to_epoch_seconds(
            year, int(s[2:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]), int(s[10:12])
        )
    if el.tag == TAG_GENERALIZED_TIME:
        if len(s) != 15 or s[14] != "Z" or not _is_ascii_digits(s[:14]):
            raise ValueError(f"DER: invalid GeneralizedTime {s!r}")
        year = int(s[0:4])
        if year < 2050 or year > 9999:
            raise ValueError(f"DER: GeneralizedTime year {year} outside 2050..=9999")
        return calendar_to_epoch_seconds(
            year, int(s[4:6]), int(s[6:8]), int(s[8:10]), int(s[10:12]), int(s[12:14])
        )
    raise ValueError(f"DER: expected UTCTime or GeneralizedTime, got 0x{el.tag:02x}")
