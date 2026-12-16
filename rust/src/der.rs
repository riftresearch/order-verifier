use chrono::{DateTime, TimeZone as _, Utc};

use crate::CommitmentError;

pub(crate) const TAG_BOOLEAN: u8 = 0x01;
pub(crate) const TAG_INTEGER: u8 = 0x02;
pub(crate) const TAG_BIT_STRING: u8 = 0x03;
pub(crate) const TAG_OCTET_STRING: u8 = 0x04;
pub(crate) const TAG_NULL: u8 = 0x05;
pub(crate) const TAG_OID: u8 = 0x06;
pub(crate) const TAG_UTF8_STRING: u8 = 0x0c;
pub(crate) const TAG_UTC_TIME: u8 = 0x17;
pub(crate) const TAG_GENERALIZED_TIME: u8 = 0x18;
pub(crate) const TAG_SEQUENCE: u8 = 0x30;
pub(crate) const TAG_SET: u8 = 0x31;

pub(crate) const MAX_DER_NESTING_DEPTH: usize = 32;
pub(crate) const MAX_OID_CONTENT_BYTES: usize = 39;

#[derive(Clone, Copy)]
pub(crate) struct DerElement<'a> {
    pub(crate) tag: u8,
    pub(crate) constructed: bool,
    pub(crate) raw: &'a [u8],
    pub(crate) value: &'a [u8],
    pub(crate) next_offset: usize,
}

fn der_err(detail: impl Into<String>) -> CommitmentError {
    CommitmentError::InvalidCertificate {
        detail: detail.into(),
    }
}

pub(crate) fn read_der_element(
    buf: &[u8],
    offset: usize,
    end: usize,
) -> Result<DerElement<'_>, CommitmentError> {
    if offset >= end {
        return Err(der_err("DER: unexpected end of input"));
    }
    let tag = buf[offset];
    if (tag & 0x1f) == 0x1f {
        return Err(der_err("DER: high-tag-number form not permitted"));
    }
    let constructed = (tag & 0x20) != 0;

    let mut pos = offset + 1;
    if pos >= end {
        return Err(der_err("DER: truncated length"));
    }
    let len_byte = buf[pos];
    pos += 1;

    let length: usize = match len_byte.cmp(&0x80) {
        std::cmp::Ordering::Equal => {
            return Err(der_err("DER: indefinite length forbidden"));
        }
        std::cmp::Ordering::Less => usize::from(len_byte),
        std::cmp::Ordering::Greater => {
            let num_octets = usize::from(len_byte & 0x7f);
            if num_octets == 0 || num_octets > 4 {
                return Err(der_err("DER: invalid length octet count"));
            }
            if pos + num_octets > end {
                return Err(der_err("DER: truncated long-form length"));
            }
            if buf[pos] == 0x00 {
                return Err(der_err("DER: non-minimal length encoding (leading zero)"));
            }
            let mut acc: usize = 0;
            for _ in 0..num_octets {
                acc = (acc << 8) | usize::from(buf[pos]);
                pos += 1;
            }
            if acc < 128 {
                return Err(der_err("DER: non-minimal length encoding (< 128)"));
            }
            acc
        }
    };

    let value_end = pos
        .checked_add(length)
        .ok_or_else(|| der_err("DER: length overflow"))?;
    if value_end > end {
        return Err(der_err("DER: element extends beyond parent boundary"));
    }

    Ok(DerElement {
        tag,
        constructed,
        raw: &buf[offset..value_end],
        value: &buf[pos..value_end],
        next_offset: value_end,
    })
}

pub(crate) fn parse_exact_der_element(
    buf: &[u8],
    expected_tag: u8,
) -> Result<DerElement<'_>, CommitmentError> {
    let el = read_der_element(buf, 0, buf.len())?;
    if el.next_offset != buf.len() {
        return Err(der_err("DER: trailing bytes after top-level element"));
    }
    if el.tag != expected_tag {
        return Err(der_err(format!(
            "DER: expected tag 0x{expected_tag:02x}, got 0x{:02x}",
            el.tag
        )));
    }
    Ok(el)
}

pub(crate) fn read_children(
    container: DerElement<'_>,
) -> Result<Vec<DerElement<'_>>, CommitmentError> {
    if !container.constructed {
        return Err(der_err("DER: expected constructed element"));
    }
    let mut children = Vec::new();
    let mut pos = 0;
    while pos < container.value.len() {
        let child = read_der_element(container.value, pos, container.value.len())?;
        pos = child.next_offset;
        children.push(child);
    }
    Ok(children)
}

pub(crate) fn validate_canonical_der_tree(
    el: DerElement<'_>,
    depth: usize,
) -> Result<(), CommitmentError> {
    if depth > MAX_DER_NESTING_DEPTH {
        return Err(der_err("DER: nesting depth exceeded"));
    }
    if el.tag == 0x00 {
        return Err(der_err("DER: end-of-contents tag 0x00 forbidden"));
    }
    if el.constructed {
        if (el.tag & 0xc0) == 0x00
            && matches!(
                el.tag & 0x1f,
                0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x0c | 0x13 | 0x16 | 0x17 | 0x18
            )
        {
            return Err(der_err(
                "DER: primitive universal tag must not be constructed",
            ));
        }
        let children = read_children(el)?;
        if el.tag == TAG_SET && children.len() > 1 {
            for pair in children.windows(2) {
                if pair[0].raw > pair[1].raw {
                    return Err(der_err("DER: SET elements not in canonical order"));
                }
            }
        }
        for child in children {
            validate_canonical_der_tree(child, depth + 1)?;
        }
        return Ok(());
    }
    match el.tag {
        TAG_BOOLEAN => {
            let _ = parse_der_boolean(el)?;
        }
        TAG_INTEGER => validate_der_integer_bytes(el.value)?,
        TAG_BIT_STRING => {
            let _ = parse_der_bit_string(el)?;
        }
        TAG_NULL => {
            if !el.value.is_empty() {
                return Err(der_err("DER: NULL must have length 0"));
            }
        }
        TAG_OID => {
            let _ = parse_der_oid(el)?;
        }
        TAG_UTF8_STRING if std::str::from_utf8(el.value).is_err() => {
            return Err(der_err("DER: invalid UTF-8 in UTF8String"));
        }
        0x10 | 0x11 => {
            return Err(der_err("DER: SEQUENCE and SET must be constructed"));
        }
        _ => {}
    }
    Ok(())
}

/// Validates an RFC 5280 X.500 `Name` (`SEQUENCE OF SET OF AttributeTypeAndValue`).
pub(crate) fn validate_x500_name(el: DerElement<'_>) -> Result<(), CommitmentError> {
    if el.tag != TAG_SEQUENCE {
        return Err(der_err("DER: X.500 Name must be a SEQUENCE"));
    }
    let rdns = read_children(el)?;
    for rdn in rdns {
        if rdn.tag != TAG_SET {
            return Err(der_err(
                "DER: X.500 RelativeDistinguishedName must be a SET",
            ));
        }
        let atvs = read_children(rdn)?;
        if atvs.is_empty() {
            return Err(der_err(
                "DER: X.500 RelativeDistinguishedName SET must not be empty",
            ));
        }
        for pair in atvs.windows(2) {
            if pair[0].raw > pair[1].raw {
                return Err(der_err("DER: SET elements not in canonical order"));
            }
        }
        for atv in atvs {
            if atv.tag != TAG_SEQUENCE {
                return Err(der_err(
                    "DER: X.500 AttributeTypeAndValue must be a SEQUENCE",
                ));
            }
            let fields = read_children(atv)?;
            if fields.len() != 2 {
                return Err(der_err(
                    "DER: X.500 AttributeTypeAndValue must have 2 fields",
                ));
            }
            let _ = parse_der_oid(fields[0])?;
            validate_canonical_der_tree(fields[1], 0)?;
        }
    }
    Ok(())
}

pub(crate) fn parse_der_boolean(el: DerElement<'_>) -> Result<bool, CommitmentError> {
    if el.tag != TAG_BOOLEAN || el.value.len() != 1 {
        return Err(der_err("DER: invalid BOOLEAN"));
    }
    match el.value[0] {
        0x00 => Ok(false),
        0xff => Ok(true),
        _ => Err(der_err("DER: non-canonical BOOLEAN value")),
    }
}

pub(crate) fn validate_der_integer_bytes(val: &[u8]) -> Result<(), CommitmentError> {
    if val.is_empty() {
        return Err(der_err("DER: empty INTEGER"));
    }
    if val.len() > 1 {
        if val[0] == 0x00 && (val[1] & 0x80) == 0 {
            return Err(der_err("DER: non-minimal INTEGER (leading 0x00)"));
        }
        if val[0] == 0xff && (val[1] & 0x80) != 0 {
            return Err(der_err("DER: non-minimal INTEGER (leading 0xff)"));
        }
    }
    Ok(())
}

pub(crate) fn parse_der_non_negative_small_int(
    el: DerElement<'_>,
    max: u32,
) -> Result<u32, CommitmentError> {
    if el.tag != TAG_INTEGER {
        return Err(der_err("DER: expected INTEGER"));
    }
    validate_der_integer_bytes(el.value)?;
    if (el.value[0] & 0x80) != 0 {
        return Err(der_err("DER: expected non-negative INTEGER"));
    }
    let unsigned = if el.value[0] == 0x00 && el.value.len() > 1 {
        &el.value[1..]
    } else {
        el.value
    };
    if unsigned.len() > 4 {
        return Err(der_err("DER: integer out of range"));
    }
    let mut acc: u32 = 0;
    for &b in unsigned {
        acc = (acc << 8) | u32::from(b);
    }
    if acc > max {
        return Err(der_err(format!("DER: integer {acc} exceeds max {max}")));
    }
    Ok(acc)
}

pub(crate) fn validate_positive_serial(el: DerElement<'_>) -> Result<(), CommitmentError> {
    if el.tag != TAG_INTEGER {
        return Err(der_err("DER: serialNumber must be INTEGER"));
    }
    validate_der_integer_bytes(el.value)?;
    if (el.value[0] & 0x80) != 0 {
        return Err(der_err("DER: serialNumber must be positive"));
    }
    if !el.value.iter().any(|&b| b != 0) {
        return Err(der_err("DER: serialNumber must be > 0"));
    }
    let unsigned_len = if el.value[0] == 0x00 {
        el.value.len() - 1
    } else {
        el.value.len()
    };
    if unsigned_len > 20 {
        return Err(der_err("DER: serialNumber exceeds 20 octets"));
    }
    Ok(())
}

pub(crate) fn parse_der_bit_string(el: DerElement<'_>) -> Result<(u8, &[u8]), CommitmentError> {
    if el.tag != TAG_BIT_STRING || el.value.is_empty() {
        return Err(der_err("DER: invalid BIT STRING"));
    }
    let unused = el.value[0];
    if unused > 7 {
        return Err(der_err("DER: BIT STRING unused bits > 7"));
    }
    let data = &el.value[1..];
    if data.is_empty() {
        if unused != 0 {
            return Err(der_err("DER: empty BIT STRING with non-zero unused bits"));
        }
        return Ok((0, data));
    }
    if unused > 0 {
        let mask = (1_u8 << unused) - 1;
        if (data[data.len() - 1] & mask) != 0 {
            return Err(der_err("DER: BIT STRING has non-zero unused trailing bits"));
        }
    }
    Ok((unused, data))
}

/// Strictly parses a DER OBJECT IDENTIFIER (SPEC §3.1):
/// - Content length 1..=39 bytes
/// - Every subidentifier (including the combined first subidentifier) uses
///   minimal base-128 VLQ encoding (no leading 0x80 octet)
/// - Every resulting arc fits in u32
pub(crate) fn parse_der_oid(el: DerElement<'_>) -> Result<String, CommitmentError> {
    if el.tag != TAG_OID || el.value.is_empty() || el.value.len() > MAX_OID_CONTENT_BYTES {
        return Err(der_err("DER: invalid OBJECT IDENTIFIER length"));
    }
    let v = el.value;
    let mut i = 0;
    let mut subids: Vec<u64> = Vec::new();
    while i < v.len() {
        if v[i] == 0x80 {
            return Err(der_err(
                "DER: non-canonical OID subidentifier (leading 0x80)",
            ));
        }
        let mut val: u64 = 0;
        loop {
            if i >= v.len() {
                return Err(der_err("DER: truncated OID subidentifier"));
            }
            let b = v[i];
            i += 1;
            val = val
                .checked_shl(7)
                .ok_or_else(|| der_err("DER: OID subidentifier overflow"))?
                | u64::from(b & 0x7f);
            // Max valid combined first subidentifier is 80 + u32::MAX; subsequent arcs <= u32::MAX.
            if val > u64::from(u32::MAX) + 80 {
                return Err(der_err("DER: OID arc exceeds u32::MAX"));
            }
            if (b & 0x80) == 0 {
                break;
            }
        }
        subids.push(val);
    }

    let first = subids[0];
    let (arc0, arc1) = if first < 40 {
        (0_u64, first)
    } else if first < 80 {
        (1_u64, first - 40)
    } else {
        (2_u64, first - 80)
    };
    if arc1 > u64::from(u32::MAX) {
        return Err(der_err("DER: OID second arc exceeds u32::MAX"));
    }
    let mut out = format!("{arc0}.{arc1}");
    for &arc in &subids[1..] {
        if arc > u64::from(u32::MAX) {
            return Err(der_err("DER: OID arc exceeds u32::MAX"));
        }
        out.push('.');
        out.push_str(&arc.to_string());
    }
    Ok(out)
}

pub(crate) fn parse_der_ia5_string(el: DerElement<'_>) -> Result<&str, CommitmentError> {
    if !el.value.is_ascii() {
        return Err(der_err("DER: non-ASCII byte in IA5String"));
    }
    std::str::from_utf8(el.value).map_err(|_| der_err("DER: invalid IA5String"))
}

fn parse_ascii_digits(s: &str) -> Result<u32, CommitmentError> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(der_err("DER: non-digit in X.509 time"));
    }
    s.parse::<u32>()
        .map_err(|_| der_err("DER: invalid integer in X.509 time"))
}

/// Strictly parses X.509 `UTCTime` (1970..=2049) or `GeneralizedTime` (2050..=9999) per SPEC §3.5.
pub(crate) fn parse_der_time_strict(el: DerElement<'_>) -> Result<DateTime<Utc>, CommitmentError> {
    let s = parse_der_ia5_string(el)?;
    let (year, month, day, hour, minute, second) = match el.tag {
        TAG_UTC_TIME => {
            if s.len() != 13 || !s.ends_with('Z') {
                return Err(der_err(format!("DER: invalid UTCTime `{s}`")));
            }
            let yy = parse_ascii_digits(&s[0..2])?;
            let year = if yy >= 70 {
                1900 + yy
            } else if yy <= 49 {
                2000 + yy
            } else {
                return Err(der_err(format!(
                    "DER: UTCTime year 19{yy:02} precedes supported floor 1970"
                )));
            };
            (
                i32::try_from(year).map_err(|_| der_err("DER: invalid year"))?,
                parse_ascii_digits(&s[2..4])?,
                parse_ascii_digits(&s[4..6])?,
                parse_ascii_digits(&s[6..8])?,
                parse_ascii_digits(&s[8..10])?,
                parse_ascii_digits(&s[10..12])?,
            )
        }
        TAG_GENERALIZED_TIME => {
            if s.len() != 15 || !s.ends_with('Z') {
                return Err(der_err(format!("DER: invalid GeneralizedTime `{s}`")));
            }
            let year = parse_ascii_digits(&s[0..4])?;
            if !(2050..=9999).contains(&year) {
                return Err(der_err(format!(
                    "DER: GeneralizedTime year {year} outside 2050..=9999"
                )));
            }
            (
                i32::try_from(year).map_err(|_| der_err("DER: invalid year"))?,
                parse_ascii_digits(&s[4..6])?,
                parse_ascii_digits(&s[6..8])?,
                parse_ascii_digits(&s[8..10])?,
                parse_ascii_digits(&s[10..12])?,
                parse_ascii_digits(&s[12..14])?,
            )
        }
        other => {
            return Err(der_err(format!(
                "DER: expected UTCTime or GeneralizedTime, got 0x{other:02x}"
            )));
        }
    };

    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return Err(der_err(format!("DER: invalid X.509 timestamp `{s}`")));
    }
    let naive = chrono::NaiveDate::from_ymd_opt(year, month, day)
        .and_then(|d| d.and_hms_opt(hour, minute, second))
        .ok_or_else(|| der_err(format!("DER: invalid calendar date in X.509 time `{s}`")))?;
    Ok(Utc.from_utc_datetime(&naive))
}
