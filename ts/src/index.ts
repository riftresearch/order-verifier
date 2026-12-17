import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { PROD_COMMITMENT_ROOT_CERT_PEM } from "./prod-root-cert.js";

export const PROD_ROOT_CERT_PEM = PROD_COMMITMENT_ROOT_CERT_PEM;
export const ALGORITHM = "ml-dsa-65";
export const SIGNER_SAN_DNS = "order-commitment-signer.rift.internal";
export const DOMAIN_PREFIX = "rift/order-commitment/v1\n";

const MAX_CHAIN_LEN = 4;
const MAX_CHAIN_PEM = 128 * 1024;
const MAX_CERT_DER = 16 * 1024;
const MAX_PAYLOAD = 16 * 1024;
const MAX_SIG_B64 = 8 * 1024;
const NS_PER_SEC = 1_000_000_000n;

const V3_DER = hexToBytes("a003020102");
const CRIT_DER = hexToBytes("0101ff");
const ALG_DER = hexToBytes("300b0609608648016503040312");
const SPKI_PREFIX = hexToBytes("308207b2300b0609608648016503040312038207a100");
const SIG_PREFIX = hexToBytes("03820cee00");
const OID_BC = "551d13";
const OID_KU = "551d0f";
const OID_SAN = "551d11";
const OID_EKU = "551d25";
const OID_SERVER_AUTH = "2b06010505070301";
const KU_DIGITAL_SIG = 0x80;
const KU_CERT_SIGN = 0x04;

const PEM_BLOCK =
  "-----BEGIN CERTIFICATE-----\\r?\\n((?:[A-Za-z0-9+/=]+\\r?\\n)+)-----END CERTIFICATE-----";
const PEM_BLOCK_RE = new RegExp(PEM_BLOCK, "g");
const RFC3339_RE =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?([Zz]|([+-])(\d{2}):(\d{2}))$/;
const EVM_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const SOL_MINT_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const REQ_KEYS = [
  "order_id",
  "quote_id",
  "format",
  "deposit_address",
  "from",
  "to",
  "quoted_amount_in",
  "to_address",
  "deposit_deadline",
  "signed_at",
] as const;
const PAYLOAD_KEYS = new Set<string>([
  ...REQ_KEYS,
  "version",
  "refund_address",
  "integrator_fee_bps",
  "integrator_fee_recipient",
]);
const ENC = new TextEncoder();
const LATIN1 = new TextDecoder("latin1");
const PREFIX_BYTES = ENC.encode(DOMAIN_PREFIX);
const ROOT_TOKEN = Symbol("RootCert");

export type AmountFormat = "raw" | "formatted";
export type TimestampInput = Date | string;

export interface OrderCommitment {
  algorithm: string;
  certificate_chain: string;
  payload: string;
  signature: string;
}

export interface ExpectedOrderTerms {
  quote_id?: string | null;
  order_id?: string | null;
  format: AmountFormat;
  from: string;
  to: string;
  quoted_amount_in: string;
  to_address: string;
  refund_address: string | null;
  integrator_fee_bps: number | null;
  integrator_fee_recipient: string | null;
}

export interface OrderPayload {
  version: number;
  order_id: string;
  quote_id: string;
  format: AmountFormat;
  deposit_address: string;
  from: string;
  to: string;
  quoted_amount_in: string;
  to_address: string;
  refund_address: string | null;
  integrator_fee_bps: number | null;
  integrator_fee_recipient: string | null;
  deposit_deadline: string;
  deposit_deadline_ns: bigint;
  signed_at: string;
  signed_at_ns: bigint;
}

export class VerificationError extends Error {
  override readonly name = "VerificationError";
}

interface ParsedCert {
  tbs: Uint8Array;
  issuer: Uint8Array;
  subject: Uint8Array;
  pk: Uint8Array;
  sig: Uint8Array;
  notBefore: bigint;
  notAfter: bigint;
  ca: boolean;
  pathLen: number | null;
  ku: number | null;
  hasSignerSan: boolean;
  ekuAllowsServer: boolean;
}

let unwrapRoot!: (r: RootCert) => ParsedCert;

export class RootCert {
  readonly #cert: ParsedCert;

  static {
    unwrapRoot = (r) => {
      guard(r instanceof RootCert, "invalid RootCert");
      return r.#cert;
    };
  }

  private constructor(tok: symbol, cert: ParsedCert) {
    guard(tok === ROOT_TOKEN, "use RootCert.fromPem()");
    this.#cert = cert;
    Object.freeze(this);
  }

  static fromPem(pem: string): RootCert {
    return run(() => new RootCert(ROOT_TOKEN, parseCert(parsePem(pem, 1)[0]!)));
  }
}

let cachedProd: RootCert | null = null;
export function prodRootCert(): RootCert {
  return (cachedProd ??= RootCert.fromPem(PROD_ROOT_CERT_PEM));
}

export function verify(
  commitment: OrderCommitment,
  expected: ExpectedOrderTerms,
  opts: { root?: RootCert; now?: TimestampInput } = {},
): OrderPayload {
  return run(() => {
    const root = unwrapRoot(opts.root ?? prodRootCert());
    guard(Boolean(commitment) && typeof commitment === "object", "commitment must be an object");
    guard(Boolean(expected) && typeof expected === "object", "expected order terms required");
    const nowNs = toNowNs(opts.now ?? new Date());
    const nowSec = nowNs / NS_PER_SEC - (nowNs < 0n && nowNs % NS_PER_SEC !== 0n ? 1n : 0n);
    const { algorithm, certificate_chain, payload, signature } = commitment;
    guard(
      typeof algorithm === "string" &&
        typeof certificate_chain === "string" &&
        typeof payload === "string" &&
        typeof signature === "string",
      "commitment fields must be strings",
    );
    guard(payload.length <= MAX_PAYLOAD && signature.length <= MAX_SIG_B64, "input too large");
    guard(payload.isWellFormed(), "payload contains unpaired UTF-16 surrogate");
    const payloadBytes = ENC.encode(payload);
    guard(payloadBytes.length <= MAX_PAYLOAD, "payload too large");
    guard(algorithm === ALGORITHM, "unsupported algorithm");

    const leaf = verifyChain(root, certificate_chain, nowSec);
    const sig = decodeB64(signature);
    guard(sig.length === 3309, "invalid signature length");
    guard(ml_dsa65.verify(sig, concatBytes(PREFIX_BYTES, payloadBytes), leaf.pk), "bad signature");
    const p = parsePayload(payload);
    const checks: [string, boolean][] = [
      ["quote_id", expected.quote_id == null || expected.quote_id === p.quote_id],
      ["order_id", expected.order_id == null || expected.order_id === p.order_id],
      ["format", expected.format === p.format],
      ["from", sameAsset(expected.from, p.from)],
      ["to", sameAsset(expected.to, p.to)],
      ["quoted_amount_in", expected.quoted_amount_in === p.quoted_amount_in],
      ["to_address", sameAddr(expected.to_address, p.to_address)],
      ["refund_address", sameOptAddr(expected.refund_address, p.refund_address)],
      ["integrator_fee_bps", (expected.integrator_fee_bps ?? null) === p.integrator_fee_bps],
      [
        "integrator_fee_recipient",
        sameOptAddr(expected.integrator_fee_recipient, p.integrator_fee_recipient),
      ],
    ];
    for (const [field, ok] of checks) guard(ok, `expected order term mismatch: ${field}`);
    return p;
  });
}

// --- Minimal DER + X.509 v3 (pure JS; no WebCrypto ML-DSA-65 dependency) ---

interface Tlv {
  tag: number;
  raw: Uint8Array;
  val: Uint8Array;
  end: number;
}

function tlv(b: Uint8Array, off = 0): Tlv {
  guard(off + 2 <= b.length, "DER truncated");
  const tag = b[off]!;
  const lb = b[off + 1]!;
  guard((tag & 0x1f) !== 0x1f && lb !== 0x80, "DER unsupported tag/length");
  let len = lb;
  let p = off + 2;
  if (lb > 0x7f) {
    const n = lb & 0x7f;
    guard(n <= 4 && p + n <= b.length && b[p] !== 0, "DER non-minimal length");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[p++]!;
    guard(len >= 128, "DER non-minimal length");
  }
  guard(p + len <= b.length, "DER overrun");
  return { tag, raw: b.subarray(off, p + len), val: b.subarray(p, p + len), end: p + len };
}

function exact(b: Uint8Array, tag: number): Tlv {
  const e = tlv(b);
  guard(e.tag === tag && e.end === b.length, "unexpected DER element");
  return e;
}

function kids(e: Tlv, tag = 0x30): Tlv[] {
  guard(e.tag === tag, "unexpected DER container");
  const out: Tlv[] = [];
  for (let p = 0; p < e.val.length;) {
    const c = tlv(e.val, p);
    out.push(c);
    p = c.end;
  }
  return out;
}

function nonNegInt(e: Tlv): number {
  const v = e.val;
  guard(e.tag === 0x02 && v.length > 0 && (v[0]! & 0x80) === 0, "invalid DER integer");
  let n = 0;
  for (const byte of v) {
    n = n * 256 + byte;
    guard(Number.isSafeInteger(n), "DER integer overflow");
  }
  return n;
}

function derTime(e: Tlv): bigint {
  const s = LATIN1.decode(e.val);
  const full =
    e.tag === 0x17 && s.length === 13
      ? (Number(s.slice(0, 2)) >= 50 ? "19" : "20") + s
      : e.tag === 0x18 && s.length === 15
        ? s
        : fail("invalid X.509 time");
  guard(/^\d{14}Z$/.test(full), "invalid X.509 time");
  return utcSecs(
    +full.slice(0, 4),
    +full.slice(4, 6),
    +full.slice(6, 8),
    +full.slice(8, 10),
    +full.slice(10, 12),
    +full.slice(12, 14),
  );
}

function parseCert(der: Uint8Array): ParsedCert {
  guard(der.length <= MAX_CERT_DER, "cert DER too large");
  const top = kids(exact(der, 0x30));
  guard(top.length === 3 && eq(top[1]!.raw, ALG_DER), "expected ML-DSA-65 Certificate");
  guard(hasPrefix(top[2]!.raw, SIG_PREFIX) && top[2]!.raw.length === 3314, "invalid cert sig");
  const f = kids(top[0]!);
  guard(f.length >= 7 && eq(f[0]!.raw, V3_DER) && eq(f[2]!.raw, ALG_DER), "invalid TBS");
  guard(f[1]!.tag === 0x02 && f[3]!.tag === 0x30 && f[5]!.tag === 0x30, "invalid TBS");
  const val = kids(f[4]!);
  guard(val.length === 2, "invalid validity");
  const notBefore = derTime(val[0]!);
  const notAfter = derTime(val[1]!);
  guard(notBefore < notAfter, "notBefore >= notAfter");
  guard(hasPrefix(f[6]!.raw, SPKI_PREFIX) && f[6]!.raw.length === 1974, "invalid ML-DSA-65 SPKI");

  let idx = 7;
  if (idx < f.length && f[idx]!.tag === 0x81) idx++;
  if (idx < f.length && f[idx]!.tag === 0x82) idx++;
  const extWrap = idx < f.length && f[idx]!.tag === 0xa3 ? f[idx++]! : null;
  guard(idx === f.length, "unexpected trailing TBSCertificate field");

  let ca = false;
  let pathLen: number | null = null;
  let ku: number | null = null;
  let hasSignerSan = false;
  let ekuAllowsServer = true;
  if (extWrap) {
    const inner = kids(extWrap, 0xa3);
    guard(inner.length === 1, "invalid extensions wrapper");
    const seen = new Set<string>();
    for (const ex of kids(inner[0]!)) {
      const ef = kids(ex);
      guard((ef.length === 2 || ef.length === 3) && ef[0]!.tag === 0x06, "invalid extension");
      const oid = bytesToHex(ef[0]!.val);
      guard(!seen.has(oid), "duplicate extension OID");
      seen.add(oid);
      const crit = ef.length === 3;
      if (crit) guard(eq(ef[1]!.raw, CRIT_DER), "invalid critical flag");
      const ev = ef[ef.length - 1]!;
      guard(ev.tag === 0x04, "extnValue must be OCTET STRING");
      if (oid === OID_BC) {
        const bk = kids(exact(ev.val, 0x30));
        let i = 0;
        if (i < bk.length && bk[i]!.tag === 0x01) {
          guard(eq(bk[i++]!.raw, CRIT_DER), "invalid BasicConstraints cA");
          ca = true;
        }
        if (i < bk.length && bk[i]!.tag === 0x02) pathLen = nonNegInt(bk[i++]!);
        guard(i === bk.length, "invalid BasicConstraints");
      } else if (oid === OID_KU) {
        const bs = exact(ev.val, 0x03).val;
        const unused = bs[0] ?? 8;
        guard(unused <= 7, "invalid KeyUsage");
        ku = bs[1] ?? 0;
      } else if (oid === OID_SAN) {
        hasSignerSan = kids(exact(ev.val, 0x30)).some(
          (g) => g.tag === 0x82 && LATIN1.decode(g.val) === SIGNER_SAN_DNS,
        );
      } else if (oid === OID_EKU) {
        ekuAllowsServer = kids(exact(ev.val, 0x30)).some(
          (g) => g.tag === 0x06 && bytesToHex(g.val) === OID_SERVER_AUTH,
        );
      } else {
        guard(!crit, "unrecognized critical extension");
      }
    }
  }
  return {
    tbs: top[0]!.raw,
    issuer: f[3]!.raw,
    subject: f[5]!.raw,
    pk: f[6]!.raw.subarray(SPKI_PREFIX.length),
    sig: top[2]!.raw.subarray(SIG_PREFIX.length),
    notBefore,
    notAfter,
    ca,
    pathLen,
    ku,
    hasSignerSan,
    ekuAllowsServer,
  };
}

function verifyChain(root: ParsedCert, chainPem: string, nowSec: bigint): ParsedCert {
  const certs = parsePem(chainPem, MAX_CHAIN_LEN).map(parseCert);
  const leaf = certs[0]!;
  guard(
    !leaf.ca &&
      leaf.hasSignerSan &&
      leaf.ekuAllowsServer &&
      (leaf.ku === null || (leaf.ku & KU_DIGITAL_SIG) !== 0),
    "invalid leaf certificate",
  );
  guard(nowSec >= root.notBefore && nowSec <= root.notAfter, "root certificate not active");
  const pool = certs.slice(1);
  const chain: ParsedCert[] = [leaf];
  let cur = leaf;
  while (chain.length <= MAX_CHAIN_LEN) {
    guard(nowSec >= cur.notBefore && nowSec <= cur.notAfter, "certificate not active at now");
    if (eq(cur.issuer, root.subject) && ml_dsa65.verify(cur.sig, cur.tbs, root.pk)) {
      let rem = root.pathLen;
      for (let i = chain.length - 1; i >= 1; i--) {
        const ic = chain[i]!;
        guard(rem !== 0 && ic.ca && ic.ekuAllowsServer, "invalid intermediate certificate");
        guard(ic.ku === null || (ic.ku & KU_CERT_SIGN) !== 0, "intermediate missing keyCertSign");
        const dec = rem !== null ? rem - 1 : null;
        rem = dec !== null && ic.pathLen !== null ? Math.min(dec, ic.pathLen) : (dec ?? ic.pathLen);
      }
      return leaf;
    }
    const nextIdx = pool.findIndex(
      (p) =>
        !chain.includes(p) && eq(cur.issuer, p.subject) && ml_dsa65.verify(cur.sig, cur.tbs, p.pk),
    );
    guard(nextIdx !== -1, "certificate signed by unknown authority");
    cur = pool[nextIdx]!;
    chain.push(cur);
  }
  fail("certificate chain too long");
}

// --- Payload, PEM, Base64, RFC 3339 ---

function parsePayload(s: string): OrderPayload {
  const raw = JSON.parse(s) as unknown;
  guard(Boolean(raw) && typeof raw === "object" && !Array.isArray(raw), "expected JSON object");
  const obj = raw as Record<string, unknown>;
  for (const k of Object.keys(obj)) guard(PAYLOAD_KEYS.has(k), "unknown payload field");
  guard(obj["version"] === 1, "unsupported version");
  const req = (k: (typeof REQ_KEYS)[number]): string => {
    const v = obj[k];
    guard(typeof v === "string" && v.length > 0, `invalid ${k}`);
    return v;
  };
  const format = req("format");
  guard(format === "raw" || format === "formatted", "invalid format");
  const refund_address = obj["refund_address"] ?? null;
  const bps = obj["integrator_fee_bps"] ?? null;
  const recip = obj["integrator_fee_recipient"] ?? null;
  guard(refund_address === null || typeof refund_address === "string", "invalid refund_address");
  guard(
    bps === null || (typeof bps === "number" && Number.isInteger(bps) && bps >= 0 && bps <= 65535),
    "invalid integrator_fee_bps",
  );
  guard(recip === null || typeof recip === "string", "invalid integrator_fee_recipient");
  const deposit_deadline = req("deposit_deadline");
  const signed_at = req("signed_at");
  return {
    version: 1,
    order_id: req("order_id"),
    quote_id: req("quote_id"),
    format,
    deposit_address: req("deposit_address"),
    from: req("from"),
    to: req("to"),
    quoted_amount_in: req("quoted_amount_in"),
    to_address: req("to_address"),
    refund_address,
    integrator_fee_bps: bps,
    integrator_fee_recipient: recip,
    deposit_deadline,
    deposit_deadline_ns: parseRfc3339Ns(deposit_deadline),
    signed_at,
    signed_at_ns: parseRfc3339Ns(signed_at),
  };
}

function decodeB64(s: string): Uint8Array {
  guard(!/\s/.test(s), "whitespace in base64");
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function parsePem(pem: string, max: number): Uint8Array[] {
  guard(typeof pem === "string" && pem.length <= MAX_CHAIN_PEM, "invalid PEM");
  const out: Uint8Array[] = [];
  for (const m of pem.matchAll(PEM_BLOCK_RE)) {
    guard(out.length < max, "too many PEM blocks");
    const der = decodeB64(m[1]!.replace(/[\r\n]/g, ""));
    guard(der.length <= MAX_CERT_DER, "cert DER too large");
    out.push(der);
  }
  guard(out.length > 0, "empty PEM");
  return out;
}

function utcSecs(y: number, mo: number, d: number, h: number, mi: number, se: number): bigint {
  guard(y >= 1 && y <= 9999 && mo >= 1 && mo <= 12 && h <= 23 && mi <= 59 && se <= 59, "bad date");
  const dt = new Date(0);
  dt.setUTCFullYear(y, mo - 1, d);
  dt.setUTCHours(h, mi, se, 0);
  guard(
    dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d,
    "bad date",
  );
  return BigInt(Math.trunc(dt.getTime() / 1000));
}

export function parseRfc3339Ns(s: string): bigint {
  const m = RFC3339_RE.exec(s);
  guard(m !== null, "invalid RFC 3339");
  let off = 0n;
  if (m[8] !== "Z" && m[8] !== "z") {
    const oh = +m[10]!;
    const om = +m[11]!;
    guard(oh <= 23 && om <= 59, "invalid offset");
    off = BigInt(oh * 3600 + om * 60) * (m[9] === "+" ? 1n : -1n);
  }
  const secs = utcSecs(+m[1]!, +m[2]!, +m[3]!, +m[4]!, +m[5]!, +m[6]!) - off;
  return secs * NS_PER_SEC + BigInt((m[7] ?? "").padEnd(9, "0"));
}

function toNowNs(now: TimestampInput): bigint {
  if (typeof now === "string") return parseRfc3339Ns(now);
  if (now instanceof Date && Number.isFinite(now.getTime()))
    return BigInt(now.getTime()) * 1_000_000n;
  fail("invalid now");
}

const asciiLower = (s: string): string => s.replace(/[A-Z]/g, (c) => c.toLowerCase());
function sameAsset(a: string, b: string): boolean {
  if (a === b) return true;
  const ia = a.indexOf(".");
  const ib = b.indexOf(".");
  if (ia === -1 || ib === -1) return false;
  const ca = asciiLower(a.slice(0, ia));
  const ta = a.slice(ia + 1);
  const tb = b.slice(ib + 1);
  if (ca !== asciiLower(b.slice(0, ib))) return false;
  if (ca === "solana" && (SOL_MINT_RE.test(ta) || SOL_MINT_RE.test(tb))) return ta === tb;
  return asciiLower(ta) === asciiLower(tb);
}
function sameAddr(a: string, b: string): boolean {
  return (
    a === b || (EVM_ADDR_RE.test(a) && EVM_ADDR_RE.test(b) && a.toLowerCase() === b.toLowerCase())
  );
}
function sameOptAddr(a: string | null | undefined, b: string | null): boolean {
  const av = a ?? null;
  return av === b || (av !== null && b !== null && sameAddr(av, b));
}
function eq(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}
function hasPrefix(a: Uint8Array, p: Uint8Array): boolean {
  return a.length >= p.length && p.every((x, i) => a[i] === x);
}
function fail(msg: string): never {
  throw new VerificationError(msg);
}
function guard(cond: unknown, msg: string): asserts cond {
  if (!cond) fail(msg);
}
function run<T>(fn: () => T): T {
  try {
    return fn();
  } catch (e) {
    throw e instanceof VerificationError
      ? e
      : new VerificationError(e instanceof Error ? e.message : String(e));
  }
}
