const B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const B64_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < B64_ALPHABET.length; i++) {
  B64_LOOKUP[B64_ALPHABET.charCodeAt(i)] = i;
}

/**
 * Strictly decodes canonical RFC 4648 standard base64 (SPEC §2.1):
 * - Length must be a multiple of 4
 * - Zero whitespace or non-base64 characters
 * - Valid '=' padding only at the end
 * - Unused trailing pad bits MUST be zero
 */
export function decodeCanonicalBase64(encoded: string, field: string): Uint8Array {
  const len = encoded.length;
  if (len % 4 !== 0) {
    throw new Error(`invalid base64 for ${field}: length must be a multiple of 4`);
  }
  if (len === 0) {
    return new Uint8Array(0);
  }

  let pad = 0;
  if (encoded.charCodeAt(len - 1) === 0x3d /* '=' */) {
    pad++;
    if (encoded.charCodeAt(len - 2) === 0x3d /* '=' */) {
      pad++;
    }
  }

  const outLen = (len / 4) * 3 - pad;
  const out = new Uint8Array(outLen);
  let outIdx = 0;

  const fullQuads = pad === 0 ? len : len - 4;
  for (let i = 0; i < fullQuads; i += 4) {
    const c0 = decodeChar(encoded, i, field);
    const c1 = decodeChar(encoded, i + 1, field);
    const c2 = decodeChar(encoded, i + 2, field);
    const c3 = decodeChar(encoded, i + 3, field);
    const triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[outIdx++] = (triple >>> 16) & 0xff;
    out[outIdx++] = (triple >>> 8) & 0xff;
    out[outIdx++] = triple & 0xff;
  }

  if (pad === 1) {
    const c0 = decodeChar(encoded, len - 4, field);
    const c1 = decodeChar(encoded, len - 3, field);
    const c2 = decodeChar(encoded, len - 2, field);
    if ((c2 & 0x03) !== 0) {
      throw new Error(`non-canonical base64 encoding for ${field}: non-zero trailing pad bits`);
    }
    const triple = (c0 << 18) | (c1 << 12) | (c2 << 6);
    out[outIdx++] = (triple >>> 16) & 0xff;
    out[outIdx++] = (triple >>> 8) & 0xff;
  } else if (pad === 2) {
    const c0 = decodeChar(encoded, len - 4, field);
    const c1 = decodeChar(encoded, len - 3, field);
    if ((c1 & 0x0f) !== 0) {
      throw new Error(`non-canonical base64 encoding for ${field}: non-zero trailing pad bits`);
    }
    const triple = (c0 << 18) | (c1 << 12);
    out[outIdx++] = (triple >>> 16) & 0xff;
  }

  return out;
}

function decodeChar(s: string, idx: number, field: string): number {
  const code = s.charCodeAt(idx);
  if (code >= 128) {
    throw new Error(`invalid base64 character in ${field}`);
  }
  const val = B64_LOOKUP[code];
  if (val === undefined || val < 0) {
    throw new Error(`invalid base64 character in ${field}`);
  }
  return val;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += (bytes[i] as number).toString(16).padStart(2, "0");
  }
  return out;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] as number) ^ (b[i] as number);
  }
  return diff === 0;
}
