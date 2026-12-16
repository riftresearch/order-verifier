/**
 * Strict RFC 8259 JSON parser (SPEC §6 & §8):
 * - Rejects unpaired UTF-16 surrogates (both raw and \uD800..\uDFFF escapes)
 * - Forbids duplicate keys in every JSON object
 * - Optionally forbids top-level keys colliding case-insensitively with known fields
 * - Preserves integer vs float distinction (rejects 1.0 / 1e0 / -0 where integer required)
 */

export type StrictJsonValue =
  | null
  | boolean
  | { readonly __strictNumber: true; readonly raw: string; readonly value: number; readonly isIntToken: boolean }
  | string
  | StrictJsonValue[]
  | Map<string, StrictJsonValue>;

export interface StrictJsonOptions {
  /** Known lowercase top-level keys that must not be shadowed by case variants (e.g. DEPOSIT_ADDRESS). */
  readonly forbidTopLevelCaseCollisions?: ReadonlySet<string>;
}

function asciiLower(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    out += c >= 0x41 && c <= 0x5a ? String.fromCharCode(c + 32) : (s[i] as string);
  }
  return out;
}

/** Returns true iff `s` contains exclusively Unicode scalar values (no lone UTF-16 surrogates). */
export function isWellFormedUnicode(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      if (i + 1 >= s.length) return false;
      const next = s.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return false;
    }
  }
  return true;
}

export function parseStrictJson(input: string, options: StrictJsonOptions = {}): StrictJsonValue {
  if (!isWellFormedUnicode(input)) {
    throw new Error("JSON input contains unpaired UTF-16 surrogate");
  }
  let pos = 0;
  const len = input.length;

  function skipWs(): void {
    while (pos < len) {
      const c = input.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        pos++;
      } else {
        break;
      }
    }
  }

  function parseValue(depth: number): StrictJsonValue {
    if (depth > 32) {
      throw new Error("JSON nesting depth exceeded");
    }
    skipWs();
    if (pos >= len) {
      throw new Error("unexpected end of JSON");
    }
    const ch = input.charCodeAt(pos);
    if (ch === 0x7b /* '{' */) return parseObject(depth);
    if (ch === 0x5b /* '[' */) return parseArray(depth + 1);
    if (ch === 0x22 /* '"' */) return parseString();
    if (ch === 0x74 /* 't' */) return parseLiteral("true", true);
    if (ch === 0x66 /* 'f' */) return parseLiteral("false", false);
    if (ch === 0x6e /* 'n' */) return parseLiteral("null", null);
    if (ch === 0x2d /* '-' */ || (ch >= 0x30 && ch <= 0x39)) return parseNumber();
    throw new Error(`unexpected token at position ${pos}`);
  }

  function parseLiteral<T extends boolean | null>(lit: string, val: T): T {
    if (input.startsWith(lit, pos)) {
      pos += lit.length;
      return val;
    }
    throw new Error(`invalid JSON literal at position ${pos}`);
  }

  function parseObject(depth: number): Map<string, StrictJsonValue> {
    const isTopLevel = depth === 0;
    pos++; // skip '{'
    skipWs();
    const map = new Map<string, StrictJsonValue>();
    if (pos < len && input.charCodeAt(pos) === 0x7d /* '}' */) {
      pos++;
      return map;
    }
    while (true) {
      skipWs();
      if (pos >= len || input.charCodeAt(pos) !== 0x22 /* '"' */) {
        throw new Error(`expected string key at position ${pos}`);
      }
      const key = parseString();
      if (map.has(key)) {
        throw new Error(`duplicate JSON object key '${key}'`);
      }
      if (isTopLevel && options.forbidTopLevelCaseCollisions !== undefined) {
        const lower = asciiLower(key);
        if (options.forbidTopLevelCaseCollisions.has(lower) && key !== lower) {
          throw new Error(`case-colliding outer JSON key '${key}'`);
        }
      }
      skipWs();
      if (pos >= len || input.charCodeAt(pos) !== 0x3a /* ':' */) {
        throw new Error(`expected ':' after key '${key}'`);
      }
      pos++;
      const value = parseValue(depth + 1);
      map.set(key, value);
      skipWs();
      if (pos >= len) {
        throw new Error("unterminated JSON object");
      }
      const next = input.charCodeAt(pos);
      if (next === 0x7d /* '}' */) {
        pos++;
        return map;
      }
      if (next === 0x2c /* ',' */) {
        pos++;
        continue;
      }
      throw new Error(`expected ',' or '}' at position ${pos}`);
    }
  }

  function parseArray(depth: number): StrictJsonValue[] {
    pos++; // skip '['
    skipWs();
    const arr: StrictJsonValue[] = [];
    if (pos < len && input.charCodeAt(pos) === 0x5d /* ']' */) {
      pos++;
      return arr;
    }
    while (true) {
      arr.push(parseValue(depth));
      skipWs();
      if (pos >= len) {
        throw new Error("unterminated JSON array");
      }
      const next = input.charCodeAt(pos);
      if (next === 0x5d /* ']' */) {
        pos++;
        return arr;
      }
      if (next === 0x2c /* ',' */) {
        pos++;
        continue;
      }
      throw new Error(`expected ',' or ']' at position ${pos}`);
    }
  }

  function parseString(): string {
    const start = pos;
    pos++; // skip opening '"'
    while (pos < len) {
      const c = input.charCodeAt(pos);
      if (c === 0x22 /* '"' */) {
        pos++;
        const decoded = JSON.parse(input.slice(start, pos)) as string;
        if (!isWellFormedUnicode(decoded)) {
          throw new Error("JSON string contains unpaired UTF-16 surrogate escape");
        }
        return decoded;
      }
      if (c === 0x5c /* '\\' */) {
        pos++;
        if (pos >= len) {
          throw new Error("unterminated escape sequence in JSON string");
        }
        const esc = input.charCodeAt(pos);
        if (esc === 0x75 /* 'u' */) {
          pos += 5;
        } else {
          pos++;
        }
        continue;
      }
      if (c < 0x20) {
        throw new Error("unescaped control character in JSON string");
      }
      pos++;
    }
    throw new Error("unterminated JSON string");
  }

  function parseNumber(): {
    readonly __strictNumber: true;
    readonly raw: string;
    readonly value: number;
    readonly isIntToken: boolean;
  } {
    const start = pos;
    if (input.charCodeAt(pos) === 0x2d /* '-' */) pos++;
    if (pos >= len) throw new Error("invalid JSON number");
    if (input.charCodeAt(pos) === 0x30 /* '0' */) {
      pos++;
    } else if (input.charCodeAt(pos) >= 0x31 && input.charCodeAt(pos) <= 0x39) {
      while (pos < len && input.charCodeAt(pos) >= 0x30 && input.charCodeAt(pos) <= 0x39) {
        pos++;
      }
    } else {
      throw new Error("invalid JSON number");
    }
    let hasFracOrExp = false;
    if (pos < len && input.charCodeAt(pos) === 0x2e /* '.' */) {
      hasFracOrExp = true;
      pos++;
      const fracStart = pos;
      while (pos < len && input.charCodeAt(pos) >= 0x30 && input.charCodeAt(pos) <= 0x39) {
        pos++;
      }
      if (pos === fracStart) throw new Error("invalid JSON fractional number");
    }
    if (pos < len && (input.charCodeAt(pos) === 0x65 /* 'e' */ || input.charCodeAt(pos) === 0x45 /* 'E' */)) {
      hasFracOrExp = true;
      pos++;
      if (pos < len && (input.charCodeAt(pos) === 0x2b || input.charCodeAt(pos) === 0x2d)) {
        pos++;
      }
      const expStart = pos;
      while (pos < len && input.charCodeAt(pos) >= 0x30 && input.charCodeAt(pos) <= 0x39) {
        pos++;
      }
      if (pos === expStart) throw new Error("invalid JSON exponent");
    }
    const raw = input.slice(start, pos);
    const value = Number(raw);
    if (!Number.isFinite(value)) {
      throw new Error("non-finite JSON number");
    }
    // Reject "-0" as an unsigned integer token as well
    const isIntToken = !hasFracOrExp && raw !== "-0";
    return { __strictNumber: true, raw, value, isIntToken };
  }

  const root = parseValue(0);
  skipWs();
  if (pos !== len) {
    throw new Error(`trailing tokens after JSON value at position ${pos}`);
  }
  return root;
}

export function isStrictNumber(
  v: StrictJsonValue | undefined,
): v is { readonly __strictNumber: true; readonly raw: string; readonly value: number; readonly isIntToken: boolean } {
  return typeof v === "object" && v !== null && !(v instanceof Map) && !Array.isArray(v) && v.__strictNumber === true;
}
