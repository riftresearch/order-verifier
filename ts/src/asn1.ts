/**
 * Strict ITU-T X.690 DER parser enforcing canonical DER encoding (SPEC §3).
 */

export const TAG_BOOLEAN = 0x01;
export const TAG_INTEGER = 0x02;
export const TAG_BIT_STRING = 0x03;
export const TAG_OCTET_STRING = 0x04;
export const TAG_NULL = 0x05;
export const TAG_OID = 0x06;
export const TAG_UTF8_STRING = 0x0c;
export const TAG_IA5_STRING = 0x16;
export const TAG_UTC_TIME = 0x17;
export const TAG_GENERALIZED_TIME = 0x18;
export const TAG_SEQUENCE = 0x30;
export const TAG_SET = 0x31;

export const MAX_DER_NESTING_DEPTH = 32;
export const MAX_OID_CONTENT_BYTES = 39;

const MAX_U32 = 0xffffffffn;

export interface DerElement {
  readonly tag: number;
  readonly constructed: boolean;
  readonly raw: Uint8Array;
  readonly value: Uint8Array;
  readonly nextOffset: number;
}

export function readDerElement(buf: Uint8Array, offset: number, end: number = buf.length): DerElement {
  if (offset >= end) {
    throw new Error("DER: unexpected end of input");
  }
  const tag = buf[offset] as number;
  if ((tag & 0x1f) === 0x1f) {
    throw new Error("DER: high-tag-number form not permitted in X.509 profile");
  }
  const constructed = (tag & 0x20) !== 0;

  let pos = offset + 1;
  if (pos >= end) {
    throw new Error("DER: truncated length");
  }
  const lenByte = buf[pos++] as number;
  let length: number;
  if (lenByte === 0x80) {
    throw new Error("DER: indefinite length encoding forbidden");
  } else if (lenByte < 0x80) {
    length = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 4) {
      throw new Error("DER: invalid length octet count");
    }
    if (pos + numOctets > end) {
      throw new Error("DER: truncated long-form length");
    }
    if ((buf[pos] as number) === 0x00) {
      throw new Error("DER: non-minimal length encoding (leading zero)");
    }
    length = 0;
    for (let i = 0; i < numOctets; i++) {
      length = length * 256 + (buf[pos++] as number);
    }
    if (length < 128) {
      throw new Error("DER: non-minimal length encoding (long form for length < 128)");
    }
  }

  const valueEnd = pos + length;
  if (valueEnd > end) {
    throw new Error("DER: element extends beyond parent boundary");
  }

  return {
    tag,
    constructed,
    raw: buf.subarray(offset, valueEnd),
    value: buf.subarray(pos, valueEnd),
    nextOffset: valueEnd,
  };
}

export function parseExactDerElement(buf: Uint8Array, expectedTag?: number): DerElement {
  const el = readDerElement(buf, 0, buf.length);
  if (el.nextOffset !== buf.length) {
    throw new Error("DER: trailing bytes after top-level element");
  }
  if (expectedTag !== undefined && el.tag !== expectedTag) {
    throw new Error(`DER: expected tag 0x${expectedTag.toString(16)}, got 0x${el.tag.toString(16)}`);
  }
  return el;
}

export function readChildren(container: DerElement): DerElement[] {
  if (!container.constructed) {
    throw new Error("DER: expected constructed element");
  }
  const children: DerElement[] = [];
  let pos = 0;
  const val = container.value;
  while (pos < val.length) {
    const child = readDerElement(val, pos, val.length);
    children.push(child);
    pos = child.nextOffset;
  }
  return children;
}

const UTF8_FATAL_DECODER = new TextDecoder("utf-8", { fatal: true });

function isUniversalPrimitiveOnlyTag(tagNum: number): boolean {
  return (
    tagNum === 0x01 ||
    tagNum === 0x02 ||
    tagNum === 0x03 ||
    tagNum === 0x04 ||
    tagNum === 0x05 ||
    tagNum === 0x06 ||
    tagNum === 0x0c ||
    tagNum === 0x13 ||
    tagNum === 0x16 ||
    tagNum === 0x17 ||
    tagNum === 0x18
  );
}

export function validateCanonicalDerTree(el: DerElement, depth: number = 0): void {
  if (depth > MAX_DER_NESTING_DEPTH) {
    throw new Error("DER: nesting depth exceeded");
  }
  if (el.tag === 0x00) {
    throw new Error("DER: end-of-contents tag 0x00 forbidden");
  }
  if (el.constructed) {
    if ((el.tag & 0xc0) === 0x00 && isUniversalPrimitiveOnlyTag(el.tag & 0x1f)) {
      throw new Error("DER: primitive universal tag must not be constructed");
    }
    const children = readChildren(el);
    if (el.tag === TAG_SET && children.length > 1) {
      for (let i = 1; i < children.length; i++) {
        const prev = (children[i - 1] as DerElement).raw;
        const curr = (children[i] as DerElement).raw;
        if (compareBytes(prev, curr) > 0) {
          throw new Error("DER: SET elements are not in canonical DER order");
        }
      }
    }
    for (const child of children) {
      validateCanonicalDerTree(child, depth + 1);
    }
    return;
  }
  switch (el.tag) {
    case TAG_BOOLEAN:
      parseDerBoolean(el);
      break;
    case TAG_INTEGER:
      validateDerIntegerBytes(el.value);
      break;
    case TAG_BIT_STRING:
      parseDerBitString(el);
      break;
    case TAG_NULL:
      if (el.value.length !== 0) {
        throw new Error("DER: NULL must have length 0");
      }
      break;
    case TAG_OID:
      parseDerOid(el);
      break;
    case TAG_UTF8_STRING:
      try {
        UTF8_FATAL_DECODER.decode(el.value);
      } catch {
        throw new Error("DER: invalid UTF-8 in UTF8String");
      }
      break;
    case 0x10:
    case 0x11:
      throw new Error("DER: SEQUENCE and SET must be constructed");
    default:
      break;
  }
}

/** Validates an RFC 5280 X.500 Name (SEQUENCE OF SET OF AttributeTypeAndValue). */
export function validateX500Name(el: DerElement): void {
  if (el.tag !== TAG_SEQUENCE) {
    throw new Error("DER: X.500 Name must be a SEQUENCE");
  }
  const rdns = readChildren(el);
  for (const rdn of rdns) {
    if (rdn.tag !== TAG_SET) {
      throw new Error("DER: X.500 RelativeDistinguishedName must be a SET");
    }
    const atvs = readChildren(rdn);
    if (atvs.length === 0) {
      throw new Error("DER: X.500 RelativeDistinguishedName SET must not be empty");
    }
    for (let i = 1; i < atvs.length; i++) {
      if (compareBytes((atvs[i - 1] as DerElement).raw, (atvs[i] as DerElement).raw) > 0) {
        throw new Error("DER: SET elements are not in canonical DER order");
      }
    }
    for (const atv of atvs) {
      if (atv.tag !== TAG_SEQUENCE) {
        throw new Error("DER: X.500 AttributeTypeAndValue must be a SEQUENCE");
      }
      const fields = readChildren(atv);
      if (fields.length !== 2) {
        throw new Error("DER: X.500 AttributeTypeAndValue must have 2 fields");
      }
      parseDerOid(fields[0] as DerElement);
      validateCanonicalDerTree(fields[1] as DerElement, 0);
    }
  }
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const min = Math.min(a.length, b.length);
  for (let i = 0; i < min; i++) {
    const diff = (a[i] as number) - (b[i] as number);
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}

export function parseDerBoolean(el: DerElement): boolean {
  if (el.tag !== TAG_BOOLEAN || el.value.length !== 1) {
    throw new Error("DER: invalid BOOLEAN");
  }
  const b = el.value[0] as number;
  if (b === 0x00) return false;
  if (b === 0xff) return true;
  throw new Error("DER: non-canonical BOOLEAN value");
}

export function validateDerIntegerBytes(val: Uint8Array): void {
  if (val.length === 0) {
    throw new Error("DER: empty INTEGER");
  }
  if (val.length > 1) {
    const b0 = val[0] as number;
    const b1 = val[1] as number;
    if (b0 === 0x00 && (b1 & 0x80) === 0) {
      throw new Error("DER: non-minimal INTEGER (redundant leading 0x00)");
    }
    if (b0 === 0xff && (b1 & 0x80) !== 0) {
      throw new Error("DER: non-minimal INTEGER (redundant leading 0xff)");
    }
  }
}

export function parseDerNonNegativeSmallInt(el: DerElement, max: number): number {
  if (el.tag !== TAG_INTEGER) {
    throw new Error("DER: expected INTEGER");
  }
  validateDerIntegerBytes(el.value);
  if (((el.value[0] as number) & 0x80) !== 0) {
    throw new Error("DER: expected non-negative INTEGER");
  }
  const start = (el.value[0] as number) === 0x00 && el.value.length > 1 ? 1 : 0;
  if (el.value.length - start > 4) {
    throw new Error("DER: integer out of range");
  }
  let acc = 0;
  for (let i = start; i < el.value.length; i++) {
    acc = acc * 256 + (el.value[i] as number);
  }
  if (acc > max) {
    throw new Error(`DER: integer ${acc} exceeds maximum ${max}`);
  }
  return acc;
}

export function validatePositiveSerial(el: DerElement): void {
  if (el.tag !== TAG_INTEGER) {
    throw new Error("DER: serialNumber must be INTEGER");
  }
  validateDerIntegerBytes(el.value);
  const v = el.value;
  if (((v[0] as number) & 0x80) !== 0) {
    throw new Error("DER: serialNumber must be positive");
  }
  let nonZero = false;
  for (let i = 0; i < v.length; i++) {
    if ((v[i] as number) !== 0) nonZero = true;
  }
  if (!nonZero) {
    throw new Error("DER: serialNumber must be > 0");
  }
  const unsignedLen = (v[0] as number) === 0x00 ? v.length - 1 : v.length;
  if (unsignedLen > 20) {
    throw new Error("DER: serialNumber exceeds 20 octets");
  }
}

export function parseDerBitString(el: DerElement): { unusedBits: number; bytes: Uint8Array } {
  if (el.tag !== TAG_BIT_STRING || el.value.length === 0) {
    throw new Error("DER: invalid BIT STRING");
  }
  const unusedBits = el.value[0] as number;
  if (unusedBits > 7) {
    throw new Error("DER: BIT STRING unused bits > 7");
  }
  const bytes = el.value.subarray(1);
  if (bytes.length === 0) {
    if (unusedBits !== 0) {
      throw new Error("DER: empty BIT STRING with non-zero unused bits");
    }
    return { unusedBits, bytes };
  }
  if (unusedBits > 0) {
    const mask = (1 << unusedBits) - 1;
    if (((bytes[bytes.length - 1] as number) & mask) !== 0) {
      throw new Error("DER: BIT STRING has non-zero unused trailing bits");
    }
  }
  return { unusedBits, bytes };
}

/**
 * Strictly parses a DER OBJECT IDENTIFIER (SPEC §3.1):
 * - Content length 1..=39 octets
 * - Every subidentifier (including the combined first subidentifier) decoded
 *   as minimal base-128 VLQ (no leading 0x80)
 * - Every resulting arc <= u32::MAX
 */
export function parseDerOid(el: DerElement): string {
  if (el.tag !== TAG_OID || el.value.length === 0 || el.value.length > MAX_OID_CONTENT_BYTES) {
    throw new Error("DER: invalid OBJECT IDENTIFIER length");
  }
  const v = el.value;
  const subids: bigint[] = [];
  let i = 0;
  while (i < v.length) {
    if ((v[i] as number) === 0x80) {
      throw new Error("DER: non-canonical OID subidentifier (leading 0x80)");
    }
    let val = 0n;
    let continued = true;
    while (continued) {
      if (i >= v.length) {
        throw new Error("DER: truncated OID subidentifier");
      }
      const b = v[i++] as number;
      val = (val << 7n) | BigInt(b & 0x7f);
      if (val > MAX_U32 + 80n) {
        throw new Error("DER: OID arc exceeds u32::MAX");
      }
      continued = (b & 0x80) !== 0;
    }
    subids.push(val);
  }

  const first = subids[0] as bigint;
  let arc0: bigint;
  let arc1: bigint;
  if (first < 40n) {
    arc0 = 0n;
    arc1 = first;
  } else if (first < 80n) {
    arc0 = 1n;
    arc1 = first - 40n;
  } else {
    arc0 = 2n;
    arc1 = first - 80n;
  }
  if (arc1 > MAX_U32) {
    throw new Error("DER: OID second arc exceeds u32::MAX");
  }
  const parts: string[] = [arc0.toString(), arc1.toString()];
  for (let j = 1; j < subids.length; j++) {
    const arc = subids[j] as bigint;
    if (arc > MAX_U32) {
      throw new Error("DER: OID arc exceeds u32::MAX");
    }
    parts.push(arc.toString());
  }
  return parts.join(".");
}

export function parseDerOctetString(el: DerElement): Uint8Array {
  if (el.tag !== TAG_OCTET_STRING) {
    throw new Error("DER: expected OCTET STRING");
  }
  return el.value;
}

export function parseDerIa5String(el: DerElement): string {
  const bytes = el.value;
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i] as number;
    if (b > 0x7f) {
      throw new Error("DER: non-ASCII byte in IA5String");
    }
    out += String.fromCharCode(b);
  }
  return out;
}

/**
 * Parses X.509 UTCTime (1970..=2049) / GeneralizedTime (2050..=9999) strictly per SPEC §3.5.
 */
export function parseDerTimeStrict(el: DerElement): bigint {
  const ascii = parseDerIa5String(el);
  if (el.tag === TAG_UTC_TIME) {
    if (!/^[0-9]{12}Z$/.test(ascii)) {
      throw new Error(`DER: invalid UTCTime '${ascii}'`);
    }
    const yy = Number(ascii.slice(0, 2));
    let year: number;
    if (yy >= 70) {
      year = 1900 + yy;
    } else if (yy <= 49) {
      year = 2000 + yy;
    } else {
      throw new Error(`DER: UTCTime year 19${String(yy).padStart(2, "0")} precedes 1970 floor`);
    }
    const month = Number(ascii.slice(2, 4));
    const day = Number(ascii.slice(4, 6));
    const hour = Number(ascii.slice(6, 8));
    const minute = Number(ascii.slice(8, 10));
    const second = Number(ascii.slice(10, 12));
    return calendarToEpochSeconds(year, month, day, hour, minute, second);
  }
  if (el.tag === TAG_GENERALIZED_TIME) {
    if (!/^[0-9]{14}Z$/.test(ascii)) {
      throw new Error(`DER: invalid GeneralizedTime '${ascii}'`);
    }
    const year = Number(ascii.slice(0, 4));
    if (year < 2050 || year > 9999) {
      throw new Error(`DER: GeneralizedTime year ${year} outside 2050..=9999`);
    }
    const month = Number(ascii.slice(4, 6));
    const day = Number(ascii.slice(6, 8));
    const hour = Number(ascii.slice(8, 10));
    const minute = Number(ascii.slice(10, 12));
    const second = Number(ascii.slice(12, 14));
    return calendarToEpochSeconds(year, month, day, hour, minute, second);
  }
  throw new Error(`DER: expected UTCTime or GeneralizedTime, got tag 0x${el.tag.toString(16)}`);
}

export function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

export function daysInMonth(year: number, month: number): number {
  switch (month) {
    case 1:
    case 3:
    case 5:
    case 7:
    case 8:
    case 10:
    case 12:
      return 31;
    case 4:
    case 6:
    case 9:
    case 11:
      return 30;
    case 2:
      return isLeapYear(year) ? 29 : 28;
    default:
      return 0;
  }
}

export function calendarToEpochSeconds(
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
  second: number,
): bigint {
  if (
    year < 1 ||
    year > 9999 ||
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > daysInMonth(year, month) ||
    hour < 0 ||
    hour > 23 ||
    minute < 0 ||
    minute > 59 ||
    second < 0 ||
    second > 59
  ) {
    throw new Error(`invalid calendar timestamp ${year}-${month}-${day}T${hour}:${minute}:${second}Z`);
  }
  const y = month <= 2 ? year - 1 : year;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * (month + (month > 2 ? -3 : 9)) + 2) / 5) + day - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  const days = BigInt(era * 146097 + doe - 719468);
  return days * 86400n + BigInt(hour * 3600 + minute * 60 + second);
}
