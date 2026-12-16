package verifier

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	tagBoolean         byte = 0x01
	tagInteger         byte = 0x02
	tagBitString       byte = 0x03
	tagOctetString     byte = 0x04
	tagNull            byte = 0x05
	tagOID             byte = 0x06
	tagUTF8String      byte = 0x0c
	tagUTCTime         byte = 0x17
	tagGeneralizedTime byte = 0x18
	tagSequence        byte = 0x30
	tagSet             byte = 0x31

	maxDerNestingDepth = 32
	maxOIDContentBytes = 39
	maxU32             = uint64(0xffffffff)
)

type derElement struct {
	tag         byte
	constructed bool
	raw         []byte
	value       []byte
	nextOffset  int
}

func readDerElement(buf []byte, offset, end int) (derElement, error) {
	if offset >= end {
		return derElement{}, errors.New("DER: unexpected end of input")
	}
	tag := buf[offset]
	if tag&0x1f == 0x1f {
		return derElement{}, errors.New("DER: high-tag-number form not permitted")
	}
	constructed := (tag & 0x20) != 0

	pos := offset + 1
	if pos >= end {
		return derElement{}, errors.New("DER: truncated length")
	}
	lenByte := buf[pos]
	pos++

	var length int
	switch {
	case lenByte == 0x80:
		return derElement{}, errors.New("DER: indefinite length forbidden")
	case lenByte < 0x80:
		length = int(lenByte)
	default:
		numOctets := int(lenByte & 0x7f)
		if numOctets == 0 || numOctets > 4 {
			return derElement{}, errors.New("DER: invalid length octet count")
		}
		if pos+numOctets > end {
			return derElement{}, errors.New("DER: truncated long-form length")
		}
		if buf[pos] == 0x00 {
			return derElement{}, errors.New("DER: non-minimal length encoding (leading zero)")
		}
		for range numOctets {
			length = (length << 8) | int(buf[pos])
			pos++
		}
		if length < 128 {
			return derElement{}, errors.New("DER: non-minimal length encoding (< 128)")
		}
	}

	valueEnd := pos + length
	if valueEnd < pos || valueEnd > end {
		return derElement{}, errors.New("DER: element extends beyond parent boundary")
	}
	return derElement{
		tag:         tag,
		constructed: constructed,
		raw:         buf[offset:valueEnd],
		value:       buf[pos:valueEnd],
		nextOffset:  valueEnd,
	}, nil
}

func parseExactDerElement(buf []byte, expectedTag byte) (derElement, error) {
	el, err := readDerElement(buf, 0, len(buf))
	if err != nil {
		return derElement{}, err
	}
	if el.nextOffset != len(buf) {
		return derElement{}, errors.New("DER: trailing bytes after top-level element")
	}
	if expectedTag != 0 && el.tag != expectedTag {
		return derElement{}, fmt.Errorf("DER: expected tag 0x%02x, got 0x%02x", expectedTag, el.tag)
	}
	return el, nil
}

func readChildren(container derElement) ([]derElement, error) {
	if !container.constructed {
		return nil, errors.New("DER: expected constructed element")
	}
	var children []derElement
	pos := 0
	for pos < len(container.value) {
		child, err := readDerElement(container.value, pos, len(container.value))
		if err != nil {
			return nil, err
		}
		children = append(children, child)
		pos = child.nextOffset
	}
	return children, nil
}

func isUniversalPrimitiveOnlyTag(tagNum byte) bool {
	switch tagNum {
	case 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0c, 0x13, 0x16, 0x17, 0x18:
		return true
	default:
		return false
	}
}

func validateCanonicalDerTree(el derElement, depth int) error {
	if depth > maxDerNestingDepth {
		return errors.New("DER: nesting depth exceeded")
	}
	if el.tag == 0x00 {
		return errors.New("DER: end-of-contents tag 0x00 forbidden")
	}
	if el.constructed {
		if (el.tag&0xc0) == 0x00 && isUniversalPrimitiveOnlyTag(el.tag&0x1f) {
			return errors.New("DER: primitive universal tag must not be constructed")
		}
		children, err := readChildren(el)
		if err != nil {
			return err
		}
		if el.tag == tagSet && len(children) > 1 {
			for i := 1; i < len(children); i++ {
				if bytes.Compare(children[i-1].raw, children[i].raw) > 0 {
					return errors.New("DER: SET elements not in canonical order")
				}
			}
		}
		for _, child := range children {
			if err := validateCanonicalDerTree(child, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	switch el.tag {
	case tagBoolean:
		_, err := parseDerBoolean(el)
		return err
	case tagInteger:
		return validateDerIntegerBytes(el.value)
	case tagBitString:
		_, _, err := parseDerBitString(el)
		return err
	case tagNull:
		if len(el.value) != 0 {
			return errors.New("DER: NULL must have length 0")
		}
	case tagOID:
		_, err := parseDerOID(el)
		return err
	case tagUTF8String:
		if !utf8.Valid(el.value) {
			return errors.New("DER: invalid UTF-8 in UTF8String")
		}
	case 0x10, 0x11:
		return errors.New("DER: SEQUENCE and SET must be constructed")
	}
	return nil
}

// validateX500Name validates an RFC 5280 Name (SEQUENCE OF SET OF AttributeTypeAndValue).
func validateX500Name(el derElement) error {
	if el.tag != tagSequence {
		return errors.New("DER: X.500 Name must be a SEQUENCE")
	}
	rdns, err := readChildren(el)
	if err != nil {
		return err
	}
	for _, rdn := range rdns {
		if rdn.tag != tagSet {
			return errors.New("DER: X.500 RelativeDistinguishedName must be a SET")
		}
		atvs, err := readChildren(rdn)
		if err != nil {
			return err
		}
		if len(atvs) == 0 {
			return errors.New("DER: X.500 RelativeDistinguishedName SET must not be empty")
		}
		for i := 1; i < len(atvs); i++ {
			if bytes.Compare(atvs[i-1].raw, atvs[i].raw) > 0 {
				return errors.New("DER: SET elements not in canonical order")
			}
		}
		for _, atv := range atvs {
			if atv.tag != tagSequence {
				return errors.New("DER: X.500 AttributeTypeAndValue must be a SEQUENCE")
			}
			fields, err := readChildren(atv)
			if err != nil {
				return err
			}
			if len(fields) != 2 {
				return errors.New("DER: X.500 AttributeTypeAndValue must have 2 fields")
			}
			if _, err := parseDerOID(fields[0]); err != nil {
				return err
			}
			if err := validateCanonicalDerTree(fields[1], 0); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseDerBoolean(el derElement) (bool, error) {
	if el.tag != tagBoolean || len(el.value) != 1 {
		return false, errors.New("DER: invalid BOOLEAN")
	}
	switch el.value[0] {
	case 0x00:
		return false, nil
	case 0xff:
		return true, nil
	default:
		return false, errors.New("DER: non-canonical BOOLEAN value")
	}
}

func validateDerIntegerBytes(val []byte) error {
	if len(val) == 0 {
		return errors.New("DER: empty INTEGER")
	}
	if len(val) > 1 {
		if val[0] == 0x00 && (val[1]&0x80) == 0 {
			return errors.New("DER: non-minimal INTEGER (leading 0x00)")
		}
		if val[0] == 0xff && (val[1]&0x80) != 0 {
			return errors.New("DER: non-minimal INTEGER (leading 0xff)")
		}
	}
	return nil
}

func parseDerNonNegativeSmallInt(el derElement, max int) (int, error) {
	if el.tag != tagInteger {
		return 0, errors.New("DER: expected INTEGER")
	}
	if err := validateDerIntegerBytes(el.value); err != nil {
		return 0, err
	}
	if (el.value[0] & 0x80) != 0 {
		return 0, errors.New("DER: expected non-negative INTEGER")
	}
	unsigned := el.value
	if unsigned[0] == 0x00 && len(unsigned) > 1 {
		unsigned = unsigned[1:]
	}
	if len(unsigned) > 4 {
		return 0, errors.New("DER: integer out of range")
	}
	acc := 0
	for _, b := range unsigned {
		acc = (acc << 8) | int(b)
	}
	if acc > max {
		return 0, fmt.Errorf("DER: integer %d exceeds max %d", acc, max)
	}
	return acc, nil
}

func validatePositiveSerial(el derElement) error {
	if el.tag != tagInteger {
		return errors.New("DER: serialNumber must be INTEGER")
	}
	if err := validateDerIntegerBytes(el.value); err != nil {
		return err
	}
	if (el.value[0] & 0x80) != 0 {
		return errors.New("DER: serialNumber must be positive")
	}
	nonZero := false
	for _, b := range el.value {
		if b != 0 {
			nonZero = true
		}
	}
	if !nonZero {
		return errors.New("DER: serialNumber must be > 0")
	}
	unsignedLen := len(el.value)
	if el.value[0] == 0x00 {
		unsignedLen--
	}
	if unsignedLen > 20 {
		return errors.New("DER: serialNumber exceeds 20 octets")
	}
	return nil
}

func parseDerBitString(el derElement) (byte, []byte, error) {
	if el.tag != tagBitString || len(el.value) == 0 {
		return 0, nil, errors.New("DER: invalid BIT STRING")
	}
	unused := el.value[0]
	if unused > 7 {
		return 0, nil, errors.New("DER: BIT STRING unused bits > 7")
	}
	data := el.value[1:]
	if len(data) == 0 {
		if unused != 0 {
			return 0, nil, errors.New("DER: empty BIT STRING with non-zero unused bits")
		}
		return 0, data, nil
	}
	if unused > 0 {
		mask := byte((1 << unused) - 1)
		if data[len(data)-1]&mask != 0 {
			return 0, nil, errors.New("DER: BIT STRING has non-zero unused trailing bits")
		}
	}
	return unused, data, nil
}

// parseDerOID strictly decodes a DER OBJECT IDENTIFIER per SPEC §3.1:
// 1..=39 content octets, canonical base-128 VLQ for every subidentifier (including
// the combined first subidentifier), and every arc <= uint32 max.
func parseDerOID(el derElement) (string, error) {
	if el.tag != tagOID || len(el.value) == 0 || len(el.value) > maxOIDContentBytes {
		return "", errors.New("DER: invalid OID length")
	}
	v := el.value
	var subids []uint64
	for i := 0; i < len(v); {
		if v[i] == 0x80 {
			return "", errors.New("DER: non-canonical OID subidentifier (leading 0x80)")
		}
		var val uint64
		for {
			if i >= len(v) {
				return "", errors.New("DER: truncated OID subidentifier")
			}
			b := v[i]
			i++
			if val > (maxU32+80)>>7 {
				return "", errors.New("DER: OID arc exceeds u32::MAX")
			}
			val = (val << 7) | uint64(b&0x7f)
			if val > maxU32+80 {
				return "", errors.New("DER: OID arc exceeds u32::MAX")
			}
			if (b & 0x80) == 0 {
				break
			}
		}
		subids = append(subids, val)
	}

	first := subids[0]
	var arc0, arc1 uint64
	switch {
	case first < 40:
		arc0, arc1 = 0, first
	case first < 80:
		arc0, arc1 = 1, first-40
	default:
		arc0, arc1 = 2, first-80
	}
	if arc1 > maxU32 {
		return "", errors.New("DER: OID second arc exceeds u32::MAX")
	}
	var sb strings.Builder
	sb.WriteString(strconv.FormatUint(arc0, 10))
	sb.WriteByte('.')
	sb.WriteString(strconv.FormatUint(arc1, 10))
	for _, arc := range subids[1:] {
		if arc > maxU32 {
			return "", errors.New("DER: OID arc exceeds u32::MAX")
		}
		sb.WriteByte('.')
		sb.WriteString(strconv.FormatUint(arc, 10))
	}
	return sb.String(), nil
}

func parseDerIA5String(el derElement) (string, error) {
	for _, b := range el.value {
		if b > 0x7f {
			return "", errors.New("DER: non-ASCII byte in IA5String")
		}
	}
	return string(el.value), nil
}

// parseDerTimeStrict enforces UTCTime (1970..=2049) and GeneralizedTime (2050..=9999) per SPEC §3.5.
func parseDerTimeStrict(el derElement) (time.Time, error) {
	s, err := parseDerIA5String(el)
	if err != nil {
		return time.Time{}, err
	}
	switch el.tag {
	case tagUTCTime:
		if len(s) != 13 || s[12] != 'Z' || !allDigits(s[:12]) {
			return time.Time{}, fmt.Errorf("DER: invalid UTCTime %q", s)
		}
		yy := must2(s[0:2])
		var year int
		switch {
		case yy >= 70:
			year = 1900 + yy
		case yy <= 49:
			year = 2000 + yy
		default:
			return time.Time{}, fmt.Errorf("DER: UTCTime year 19%02d precedes 1970 floor", yy)
		}
		return buildStrictUTC(year, must2(s[2:4]), must2(s[4:6]), must2(s[6:8]), must2(s[8:10]), must2(s[10:12]), 0)
	case tagGeneralizedTime:
		if len(s) != 15 || s[14] != 'Z' || !allDigits(s[:14]) {
			return time.Time{}, fmt.Errorf("DER: invalid GeneralizedTime %q", s)
		}
		year := must4(s[0:4])
		if year < 2050 || year > 9999 {
			return time.Time{}, fmt.Errorf("DER: GeneralizedTime year %d outside 2050..=9999", year)
		}
		return buildStrictUTC(year, must2(s[4:6]), must2(s[6:8]), must2(s[8:10]), must2(s[10:12]), must2(s[12:14]), 0)
	default:
		return time.Time{}, fmt.Errorf("DER: expected UTCTime or GeneralizedTime, got 0x%02x", el.tag)
	}
}

func allDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func must2(s string) int {
	return int(s[0]-'0')*10 + int(s[1]-'0')
}

func must4(s string) int {
	return must2(s[0:2])*100 + must2(s[2:4])
}

func isLeapYear(y int) bool {
	return (y%4 == 0 && y%100 != 0) || y%400 == 0
}

func daysInMonth(y, m int) int {
	switch m {
	case 1, 3, 5, 7, 8, 10, 12:
		return 31
	case 4, 6, 9, 11:
		return 30
	case 2:
		if isLeapYear(y) {
			return 29
		}
		return 28
	default:
		return 0
	}
}

func buildStrictUTC(year, month, day, hour, minute, second, nsec int) (time.Time, error) {
	if year < 1 || year > 9999 || month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month) ||
		hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59 {
		return time.Time{}, fmt.Errorf("invalid calendar date %04d-%02d-%02dT%02d:%02d:%02dZ", year, month, day, hour, minute, second)
	}
	return time.Date(year, time.Month(month), day, hour, minute, second, nsec, time.UTC), nil
}
