import { calendarToEpochSeconds } from "./asn1.js";
import { decodeCanonicalBase64 } from "./base64.js";
import { PROD_COMMITMENT_ROOT_CERT_PEM } from "./prod-root-cert.js";
import {
  type StrictJsonValue,
  isStrictNumber,
  isWellFormedUnicode,
  parseStrictJson,
} from "./strict-json.js";
import {
  MAX_CERT_DER_BYTES,
  MAX_CHAIN_PEM_BYTES,
  ML_DSA_65_OID,
  ML_DSA_65_PUBLIC_KEY_LEN,
  ML_DSA_65_SIGNATURE_LEN,
  type ParsedRootCert,
  ROOT_CA_COMMON_NAME,
  SIGNER_SAN_DNS,
  type VerifiedDelegationCert,
  parseAndValidateRootDer,
  parseAndValidateRootPem,
  verifyCertificateChain as verifyCertChainInternal,
  verifyMlDsa65,
} from "./x509.js";

export {
  MAX_CERT_DER_BYTES,
  MAX_CHAIN_PEM_BYTES,
  ML_DSA_65_OID,
  ML_DSA_65_PUBLIC_KEY_LEN,
  ML_DSA_65_SIGNATURE_LEN,
  PROD_COMMITMENT_ROOT_CERT_PEM,
  ROOT_CA_COMMON_NAME,
  SIGNER_SAN_DNS,
  type VerifiedDelegationCert,
};

export const COMMITMENT_ALGORITHM = "ml-dsa-65";
export const ORDER_COMMITMENT_VERSION = 1;
export const ORDER_COMMITMENT_DOMAIN_PREFIX = "rift/order-commitment/v1\n";
export const MAX_PAYLOAD_BYTES = 16 * 1024;
export const MAX_SIGNATURE_B64_BYTES = 8 * 1024;
export const MAX_ORDER_JSON_BYTES = 256 * 1024;

const U256_MAX_DECIMAL =
  "115792089237316195423570985008687907853269984665640564039457584007913129639935";
const CANONICAL_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ALLOWED_PAYLOAD_KEYS = new Set([
  "version",
  "order_id",
  "quote_id",
  "format",
  "deposit_address",
  "from",
  "to",
  "amount_in",
  "to_address",
  "refund_address",
  "integrator_fee_bps",
  "integrator_fee_recipient",
  "deposit_deadline",
  "signed_at",
]);
const KNOWN_OUTER_FIELDS = new Set([
  "id",
  "quote_id",
  "format",
  "deposit_address",
  "from",
  "to",
  "amount_in",
  "to_address",
  "refund_address",
  "integrator_fee_bps",
  "integrator_fee_recipient",
  "deposit_deadline",
  "commitment",
]);

const TEXT_ENCODER = new TextEncoder();

// Module-private map and constructor token so JS callers cannot spoof or mutate root certs at runtime.
const ROOT_CERT_INTERNAL = new WeakMap<CommitmentRootCert, ParsedRootCert>();
const ROOT_CERT_TOKEN = Symbol("CommitmentRootCert");

export type AmountFormat = "raw" | "formatted";

export interface OrderCommitment {
  readonly algorithm: string;
  readonly certificate_chain: string;
  readonly payload: string;
  readonly signature: string;
}

export interface OrderCommitmentPayload {
  readonly version: number;
  readonly order_id: string;
  readonly quote_id: string;
  readonly format: AmountFormat;
  readonly deposit_address: string;
  readonly from: string;
  readonly to: string;
  readonly amount_in: string;
  readonly to_address: string;
  readonly refund_address: string | null;
  readonly integrator_fee_bps: number | null;
  readonly integrator_fee_recipient: string | null;
  readonly deposit_deadline: string;
  readonly deposit_deadline_ns: bigint;
  readonly signed_at: string;
  readonly signed_at_ns: bigint;
}

export interface VerifiedOrderCommitment {
  readonly cert: VerifiedDelegationCert;
  readonly payload: OrderCommitmentPayload;
}

/** Caller's intended trade parameters required by all pre-deposit verification APIs (SPEC §7). */
export interface ExpectedOrderTerms {
  readonly quote_id?: string | null;
  readonly order_id?: string | null;
  readonly format: AmountFormat;
  readonly from: string;
  readonly to: string;
  readonly amount_in: string;
  readonly to_address: string;
  readonly refund_address: string | null;
  readonly integrator_fee_bps: number | null;
  readonly integrator_fee_recipient: string | null;
}

export interface OrderResponse {
  readonly id: string;
  readonly quote_id: string;
  readonly format: AmountFormat;
  readonly deposit_address: string;
  readonly from: string;
  readonly to: string;
  readonly amount_in: string;
  readonly to_address: string;
  readonly refund_address?: string | null;
  readonly integrator_fee_bps?: number | null;
  readonly integrator_fee_recipient?: string | null;
  readonly deposit_deadline: string;
  readonly commitment?: OrderCommitment | null;
}

export class CommitmentVerificationError extends Error {
  override readonly name = "CommitmentVerificationError";
  constructor(message: string) {
    super(message);
  }
}

export class CommitmentRootCert {
  private constructor(token: symbol, inner: ParsedRootCert) {
    if (token !== ROOT_CERT_TOKEN) {
      throw new CommitmentVerificationError(
        "CommitmentRootCert must be constructed via fromPem() or fromDer()",
      );
    }
    ROOT_CERT_INTERNAL.set(this, inner);
    Object.freeze(this);
  }

  static fromPem(pem: string): CommitmentRootCert {
    try {
      return new CommitmentRootCert(ROOT_CERT_TOKEN, parseAndValidateRootPem(pem));
    } catch (err) {
      throw wrapError(err);
    }
  }

  static fromDer(der: Uint8Array): CommitmentRootCert {
    try {
      return new CommitmentRootCert(ROOT_CERT_TOKEN, parseAndValidateRootDer(der));
    } catch (err) {
      throw wrapError(err);
    }
  }

  get keyId(): string {
    return unwrapRoot(this).keyId;
  }

  get derSha256(): string {
    return unwrapRoot(this).derSha256;
  }

  get skiHex(): string {
    return unwrapRoot(this).skiHex;
  }

  get publicKey(): Uint8Array {
    return new Uint8Array(unwrapRoot(this).publicKey);
  }

  get notBeforeSec(): bigint {
    return unwrapRoot(this).notBeforeSec;
  }

  get notAfterSec(): bigint {
    return unwrapRoot(this).notAfterSec;
  }
}

function unwrapRoot(cert: CommitmentRootCert): ParsedRootCert {
  const inner = ROOT_CERT_INTERNAL.get(cert);
  if (inner === undefined) {
    throw new CommitmentVerificationError("invalid CommitmentRootCert instance");
  }
  return inner;
}

let cachedProdRoot: CommitmentRootCert | null = null;

/** Returns the validated pinned Rift production Root CA certificate (`keyId = 81f09783d35cbf87`). */
export function prodRootCert(): CommitmentRootCert {
  if (cachedProdRoot === null) {
    cachedProdRoot = CommitmentRootCert.fromPem(PROD_COMMITMENT_ROOT_CERT_PEM);
  }
  return cachedProdRoot;
}

export function verifyCertificateChain(
  rootCert: CommitmentRootCert,
  certificateChainPem: string,
): VerifiedDelegationCert {
  try {
    return verifyCertChainInternal(unwrapRoot(rootCert), certificateChainPem);
  } catch (err) {
    throw wrapError(err);
  }
}

/**
 * Offline historical commitment verification (no wall-clock expiry, deadline, or intent check).
 * Payers MUST use `verifyOrderResponseJsonForDeposit` or `verifyOrderCommitmentForDeposit`.
 */
export function verifyOrderCommitmentHistorical(
  rootCert: CommitmentRootCert,
  commitment: OrderCommitment,
): VerifiedOrderCommitment {
  try {
    if (typeof commitment !== "object" || commitment === null) {
      throw new Error("commitment must be an object");
    }
    // Snapshot fields once so getter/Proxy objects cannot swap values between checks.
    const algorithm = commitment.algorithm;
    const certificateChain = commitment.certificate_chain;
    const payloadStr = commitment.payload;
    const signature = commitment.signature;
    if (
      typeof algorithm !== "string" ||
      typeof certificateChain !== "string" ||
      typeof payloadStr !== "string" ||
      typeof signature !== "string"
    ) {
      throw new Error("commitment fields must be strings");
    }
    if (certificateChain.length > MAX_CHAIN_PEM_BYTES) {
      throw new Error(`certificate_chain exceeds maximum ${MAX_CHAIN_PEM_BYTES} bytes`);
    }
    if (payloadStr.length > MAX_PAYLOAD_BYTES) {
      throw new Error(`payload exceeds maximum ${MAX_PAYLOAD_BYTES} bytes`);
    }
    if (signature.length > MAX_SIGNATURE_B64_BYTES) {
      throw new Error(`signature exceeds maximum ${MAX_SIGNATURE_B64_BYTES} bytes`);
    }
    if (!isWellFormedUnicode(payloadStr)) {
      throw new Error("commitment payload contains unpaired UTF-16 surrogate");
    }
    const payloadBytes = TEXT_ENCODER.encode(payloadStr);
    if (payloadBytes.length > MAX_PAYLOAD_BYTES) {
      throw new Error(`payload exceeds maximum ${MAX_PAYLOAD_BYTES} bytes`);
    }
    if (algorithm !== COMMITMENT_ALGORITHM) {
      throw new Error(`unsupported algorithm '${algorithm}', expected '${COMMITMENT_ALGORITHM}'`);
    }

    const cert = verifyCertChainInternal(unwrapRoot(rootCert), certificateChain);
    const sigBytes = decodeCanonicalBase64(signature, "signature");
    const prefixBytes = TEXT_ENCODER.encode(ORDER_COMMITMENT_DOMAIN_PREFIX);
    const msg = new Uint8Array(prefixBytes.length + payloadBytes.length);
    msg.set(prefixBytes, 0);
    msg.set(payloadBytes, prefixBytes.length);
    verifyMlDsa65(cert.signerPublicKey, msg, sigBytes, "order commitment");

    const payload = parseAndValidatePayload(payloadStr, cert.notBeforeSec, cert.notAfterSec);
    return { cert, payload };
  } catch (err) {
    throw wrapError(err);
  }
}

export type TimestampInput = Date | bigint | string;

/**
 * Pre-deposit verification against caller intent `expected` and wall clock `now`.
 */
export function verifyOrderCommitmentForDeposit(
  rootCert: CommitmentRootCert,
  commitment: OrderCommitment,
  expected: ExpectedOrderTerms,
  now: TimestampInput = new Date(),
): VerifiedOrderCommitment {
  try {
    const nowNs = normalizeNowToNanos(now);
    const verified = verifyOrderCommitmentHistorical(rootCert, commitment);
    const nbNs = verified.cert.notBeforeSec * 1_000_000_000n;
    const naNs = verified.cert.notAfterSec * 1_000_000_000n;
    if (nowNs < nbNs || nowNs > naNs) {
      throw new Error("delegation certificate is not active at now");
    }
    if (nowNs >= verified.payload.deposit_deadline_ns) {
      throw new Error("order deposit deadline has passed");
    }
    checkExpectedTerms(expected, verified.payload);
    return verified;
  } catch (err) {
    throw wrapError(err);
  }
}

/** Historical verification of a pre-parsed OrderResponse. Prefer `verifyOrderResponseJsonHistorical` for raw HTTP JSON. */
export function verifyOrderResponseHistorical(
  order: OrderResponse,
  rootCert: CommitmentRootCert = prodRootCert(),
): VerifiedOrderCommitment {
  try {
    if (typeof order !== "object" || order === null) {
      throw new Error("order response must be an object");
    }
    if (order.commitment === null || order.commitment === undefined) {
      throw new Error("order response is missing commitment");
    }
    const verified = verifyOrderCommitmentHistorical(rootCert, order.commitment);
    checkOuterOrderFields(order, verified.payload, false);
    return verified;
  } catch (err) {
    throw wrapError(err);
  }
}

/** Pre-deposit verification of a pre-parsed OrderResponse. Prefer `verifyOrderResponseJsonForDeposit` for raw HTTP JSON. */
export function verifyOrderResponseForDeposit(
  order: OrderResponse,
  expected: ExpectedOrderTerms,
  rootCert: CommitmentRootCert = prodRootCert(),
  now: TimestampInput = new Date(),
): VerifiedOrderCommitment {
  try {
    if (typeof order !== "object" || order === null) {
      throw new Error("order response must be an object");
    }
    if (order.commitment === null || order.commitment === undefined) {
      throw new Error("order response is missing commitment");
    }
    const verified = verifyOrderCommitmentForDeposit(rootCert, order.commitment, expected, now);
    checkOuterOrderFields(order, verified.payload, true);
    return verified;
  } catch (err) {
    throw wrapError(err);
  }
}

/** Recommended historical entry point for raw HTTP JSON from `GET /order/{id}`. */
export function verifyOrderResponseJsonHistorical(
  rawJson: string,
  rootCert: CommitmentRootCert = prodRootCert(),
): VerifiedOrderCommitment {
  try {
    const order = parseStrictOrderResponseJson(rawJson);
    return verifyOrderResponseHistorical(order, rootCert);
  } catch (err) {
    throw wrapError(err);
  }
}

/** Recommended pre-deposit entry point for raw HTTP JSON from `POST /order?include_commitment=true`. */
export function verifyOrderResponseJsonForDeposit(
  rawJson: string,
  expected: ExpectedOrderTerms,
  rootCert: CommitmentRootCert = prodRootCert(),
  now: TimestampInput = new Date(),
): VerifiedOrderCommitment {
  try {
    const order = parseStrictOrderResponseJson(rawJson);
    return verifyOrderResponseForDeposit(order, expected, rootCert, now);
  } catch (err) {
    throw wrapError(err);
  }
}

function parseStrictOrderResponseJson(rawJson: string): OrderResponse {
  if (typeof rawJson !== "string") {
    throw new Error("rawJson must be a string");
  }
  if (rawJson.length > MAX_ORDER_JSON_BYTES) {
    throw new Error(`order response JSON exceeds maximum ${MAX_ORDER_JSON_BYTES} bytes`);
  }
  if (!isWellFormedUnicode(rawJson)) {
    throw new Error("order response JSON contains unpaired UTF-16 surrogate");
  }
  if (TEXT_ENCODER.encode(rawJson).length > MAX_ORDER_JSON_BYTES) {
    throw new Error(`order response JSON exceeds maximum ${MAX_ORDER_JSON_BYTES} bytes`);
  }
  const parsed = parseStrictJson(rawJson, { forbidTopLevelCaseCollisions: KNOWN_OUTER_FIELDS });
  if (!(parsed instanceof Map)) {
    throw new Error("order response must be a JSON object");
  }
  const commVal = parsed.get("commitment");
  let commitment: OrderCommitment | null = null;
  if (commVal !== undefined && commVal !== null) {
    if (!(commVal instanceof Map)) {
      throw new Error("order response field 'commitment' must be an object or null");
    }
    commitment = {
      algorithm: requireString(commVal, "algorithm"),
      certificate_chain: requireString(commVal, "certificate_chain"),
      payload: requireString(commVal, "payload"),
      signature: requireString(commVal, "signature"),
    };
  }
  const formatStr = requireString(parsed, "format");
  if (formatStr !== "raw" && formatStr !== "formatted") {
    throw new Error(`invalid outer format '${formatStr}'`);
  }
  return {
    id: requireString(parsed, "id"),
    quote_id: requireString(parsed, "quote_id"),
    format: formatStr,
    deposit_address: requireString(parsed, "deposit_address"),
    from: requireString(parsed, "from"),
    to: requireString(parsed, "to"),
    amount_in: requireString(parsed, "amount_in"),
    to_address: requireString(parsed, "to_address"),
    refund_address: optionalString(parsed, "refund_address"),
    integrator_fee_bps: optionalInt(parsed, "integrator_fee_bps", 0, 65535),
    integrator_fee_recipient: optionalString(parsed, "integrator_fee_recipient"),
    deposit_deadline: requireString(parsed, "deposit_deadline"),
    commitment,
  };
}

function checkExpectedTerms(expected: ExpectedOrderTerms, p: OrderCommitmentPayload): void {
  if (typeof expected !== "object" || expected === null) {
    throw new Error("expected trade terms must be provided for deposit verification");
  }
  if (expected.quote_id !== undefined && expected.quote_id !== null && expected.quote_id !== p.quote_id) {
    throw new Error("expected trade term 'quote_id' mismatch");
  }
  if (expected.order_id !== undefined && expected.order_id !== null && expected.order_id !== p.order_id) {
    throw new Error("expected trade term 'order_id' mismatch");
  }
  if (expected.format !== p.format) {
    throw new Error("expected trade term 'format' mismatch");
  }
  if (expected.from !== p.from) {
    throw new Error("expected trade term 'from' mismatch");
  }
  if (expected.to !== p.to) {
    throw new Error("expected trade term 'to' mismatch");
  }
  if (expected.amount_in !== p.amount_in) {
    throw new Error("expected trade term 'amount_in' mismatch");
  }
  if (expected.to_address !== p.to_address) {
    throw new Error("expected trade term 'to_address' mismatch");
  }
  if ((expected.refund_address ?? null) !== p.refund_address) {
    throw new Error("expected trade term 'refund_address' mismatch");
  }
  if ((expected.integrator_fee_bps ?? null) !== p.integrator_fee_bps) {
    throw new Error("expected trade term 'integrator_fee_bps' mismatch");
  }
  if ((expected.integrator_fee_recipient ?? null) !== p.integrator_fee_recipient) {
    throw new Error("expected trade term 'integrator_fee_recipient' mismatch");
  }
}

function checkOuterOrderFields(
  order: OrderResponse,
  p: OrderCommitmentPayload,
  forDeposit: boolean,
): void {
  const checkStr = (field: string, outer: unknown, signed: string): void => {
    if (typeof outer !== "string" || outer !== signed) {
      throw new Error(`order response field '${field}' mismatch`);
    }
  };

  checkStr("id", order.id, p.order_id);
  checkStr("quote_id", order.quote_id, p.quote_id);
  checkStr("format", order.format, p.format);
  checkStr("deposit_address", order.deposit_address, p.deposit_address);
  checkStr("from", order.from, p.from);
  checkStr("to", order.to, p.to);
  checkStr("amount_in", order.amount_in, p.amount_in);
  checkStr("to_address", order.to_address, p.to_address);

  const outerRefund = order.refund_address ?? null;
  if (outerRefund !== null && typeof outerRefund !== "string") {
    throw new Error("order response field 'refund_address' must be string or null");
  }
  if ((forDeposit || p.refund_address !== null) && outerRefund !== p.refund_address) {
    throw new Error("order response field 'refund_address' mismatch");
  }

  const outerFeeBps = order.integrator_fee_bps ?? null;
  if (outerFeeBps !== null && (typeof outerFeeBps !== "number" || !Number.isInteger(outerFeeBps))) {
    throw new Error("order response field 'integrator_fee_bps' must be integer or null");
  }
  if (outerFeeBps !== p.integrator_fee_bps) {
    throw new Error("order response field 'integrator_fee_bps' mismatch");
  }

  const outerFeeRecipient = order.integrator_fee_recipient ?? null;
  if (outerFeeRecipient !== null && typeof outerFeeRecipient !== "string") {
    throw new Error("order response field 'integrator_fee_recipient' must be string or null");
  }
  if (outerFeeRecipient !== p.integrator_fee_recipient) {
    throw new Error("order response field 'integrator_fee_recipient' mismatch");
  }

  if (typeof order.deposit_deadline !== "string") {
    throw new Error("order response field 'deposit_deadline' must be string");
  }
  const outerDeadlineNs = parseRfc3339ToNanos(order.deposit_deadline, "deposit_deadline");
  if (outerDeadlineNs !== p.deposit_deadline_ns) {
    throw new Error("order response field 'deposit_deadline' mismatch");
  }
}

function parseAndValidatePayload(
  payloadJson: string,
  certNotBeforeSec: bigint,
  certNotAfterSec: bigint,
): OrderCommitmentPayload {
  const parsed = parseStrictJson(payloadJson);
  if (!(parsed instanceof Map)) {
    throw new Error("order commitment payload must be a JSON object");
  }
  for (const key of parsed.keys()) {
    if (!ALLOWED_PAYLOAD_KEYS.has(key)) {
      throw new Error(`unknown field '${key}' in order commitment payload`);
    }
  }

  const version = requireInt(parsed, "version", 0, 0xffffffff);
  if (version !== ORDER_COMMITMENT_VERSION) {
    throw new Error(`unsupported order commitment version ${version}`);
  }

  const orderId = requireString(parsed, "order_id");
  if (!CANONICAL_UUID_RE.test(orderId)) {
    throw new Error("invalid UUID for 'order_id'");
  }
  const quoteId = requireString(parsed, "quote_id");
  if (!CANONICAL_UUID_RE.test(quoteId)) {
    throw new Error("invalid UUID for 'quote_id'");
  }

  const formatStr = requireString(parsed, "format");
  if (formatStr !== "raw" && formatStr !== "formatted") {
    throw new Error(`invalid format '${formatStr}'`);
  }
  const format: AmountFormat = formatStr;

  const depositAddress = requireNonEmptyString(parsed, "deposit_address");
  const from = requireNonEmptyString(parsed, "from");
  const to = requireNonEmptyString(parsed, "to");
  const amountIn = requireString(parsed, "amount_in");
  validateAmountIn(amountIn, format);
  const toAddress = requireNonEmptyString(parsed, "to_address");

  const refundAddress = optionalString(parsed, "refund_address");
  if (refundAddress !== null && refundAddress.length === 0) {
    throw new Error("order commitment field 'refund_address' must not be empty");
  }

  const integratorFeeBps = optionalInt(parsed, "integrator_fee_bps", 0, 65535);
  const integratorFeeRecipient = optionalString(parsed, "integrator_fee_recipient");

  const feeConsistent =
    (integratorFeeBps === null && integratorFeeRecipient === null) ||
    (integratorFeeBps !== null &&
      integratorFeeBps > 0 &&
      integratorFeeRecipient !== null &&
      integratorFeeRecipient.length > 0);
  if (!feeConsistent) {
    throw new Error(
      "integrator_fee_bps and integrator_fee_recipient must both be set (with bps > 0) or both be absent",
    );
  }

  const depositDeadlineRaw = requireString(parsed, "deposit_deadline");
  const depositDeadlineNs = parseRfc3339ToNanos(depositDeadlineRaw, "deposit_deadline");

  const signedAtRaw = requireString(parsed, "signed_at");
  const signedAtNs = parseRfc3339ToNanos(signedAtRaw, "signed_at");

  const certNbNs = certNotBeforeSec * 1_000_000_000n;
  const certNaNs = certNotAfterSec * 1_000_000_000n;
  if (signedAtNs < certNbNs || signedAtNs > certNaNs) {
    throw new Error("commitment signed_at is outside delegation cert validity window");
  }

  return {
    version,
    order_id: orderId,
    quote_id: quoteId,
    format,
    deposit_address: depositAddress,
    from,
    to,
    amount_in: amountIn,
    to_address: toAddress,
    refund_address: refundAddress,
    integrator_fee_bps: integratorFeeBps,
    integrator_fee_recipient: integratorFeeRecipient,
    deposit_deadline: formatNanosAsRfc3339(depositDeadlineNs),
    deposit_deadline_ns: depositDeadlineNs,
    signed_at: formatNanosAsRfc3339(signedAtNs),
    signed_at_ns: signedAtNs,
  };
}

function requireString(obj: Map<string, StrictJsonValue>, key: string): string {
  const v = obj.get(key);
  if (typeof v !== "string") {
    throw new Error(`field '${key}' must be a string`);
  }
  return v;
}

function requireNonEmptyString(obj: Map<string, StrictJsonValue>, key: string): string {
  const v = requireString(obj, key);
  if (v.length === 0) {
    throw new Error(`order commitment field '${key}' must not be empty`);
  }
  return v;
}

function optionalString(obj: Map<string, StrictJsonValue>, key: string): string | null {
  const v = obj.get(key);
  if (v === undefined || v === null) return null;
  if (typeof v !== "string") {
    throw new Error(`field '${key}' must be a string or null`);
  }
  return v;
}

function requireInt(obj: Map<string, StrictJsonValue>, key: string, min: number, max: number): number {
  const v = obj.get(key);
  if (!isStrictNumber(v) || !v.isIntToken || !Number.isSafeInteger(v.value) || v.value < min || v.value > max) {
    throw new Error(`field '${key}' must be an integer in ${min}..=${max}`);
  }
  return v.value;
}

function optionalInt(
  obj: Map<string, StrictJsonValue>,
  key: string,
  min: number,
  max: number,
): number | null {
  const v = obj.get(key);
  if (v === undefined || v === null) return null;
  if (!isStrictNumber(v) || !v.isIntToken || !Number.isSafeInteger(v.value) || v.value < min || v.value > max) {
    throw new Error(`field '${key}' must be an integer in ${min}..=${max} or null`);
  }
  return v.value;
}

function validateAmountIn(amountIn: string, format: AmountFormat): void {
  let valid = false;
  if (format === "raw") {
    valid =
      /^[1-9][0-9]*$/.test(amountIn) &&
      (amountIn.length < U256_MAX_DECIMAL.length ||
        (amountIn.length === U256_MAX_DECIMAL.length && amountIn <= U256_MAX_DECIMAL));
  } else {
    valid = /^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/.test(amountIn) && /[1-9]/.test(amountIn);
  }
  if (!valid) {
    throw new Error(`invalid order amount_in '${amountIn}' for format '${format}'`);
  }
}

const MIN_UTC_EPOCH_SECS = calendarToEpochSeconds(1, 1, 1, 0, 0, 0);
const MAX_UTC_EPOCH_SECS = calendarToEpochSeconds(9999, 12, 31, 23, 59, 59);

/**
 * Strictly parses an RFC 3339 timestamp per SPEC §6.1 into exact UTC nanoseconds.
 */
export function parseRfc3339ToNanos(s: string, field: string = "timestamp"): bigint {
  const m = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?(Z|([+-])([0-9]{2}):([0-9]{2}))$/.exec(
    s,
  );
  if (m === null) {
    throw new Error(`invalid RFC 3339 timestamp for '${field}': '${s}'`);
  }
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  const fracStr = m[7];
  const tz = m[8] as string;

  let offsetSecs = 0n;
  if (tz !== "Z") {
    const sign = m[9] === "+" ? 1n : -1n;
    const oh = Number(m[10]);
    const om = Number(m[11]);
    if (oh > 23 || om > 59) {
      throw new Error(`invalid RFC 3339 offset for '${field}': '${s}'`);
    }
    offsetSecs = sign * BigInt(oh * 3600 + om * 60);
  }

  const baseSecs = calendarToEpochSeconds(year, month, day, hour, minute, second) - offsetSecs;
  if (baseSecs < MIN_UTC_EPOCH_SECS || baseSecs > MAX_UTC_EPOCH_SECS) {
    throw new Error(`RFC 3339 UTC year out of 0001..=9999 range for '${field}': '${s}'`);
  }
  const nanos = fracStr !== undefined ? BigInt(fracStr.padEnd(9, "0")) : 0n;
  return baseSecs * 1_000_000_000n + nanos;
}

export function formatNanosAsRfc3339(epochNs: bigint): string {
  const BILLION = 1_000_000_000n;
  let secs = epochNs / BILLION;
  let nanos = epochNs % BILLION;
  if (nanos < 0n) {
    nanos += BILLION;
    secs -= 1n;
  }
  let days = secs / 86400n;
  let rem = secs % 86400n;
  if (rem < 0n) {
    rem += 86400n;
    days -= 1n;
  }
  const hour = Number(rem / 3600n);
  const minute = Number((rem % 3600n) / 60n);
  const second = Number(rem % 60n);

  const z = days + 719468n;
  const era = (z >= 0n ? z : z - 146096n) / 146097n;
  const doe = z - era * 146097n;
  const yoe = (doe - doe / 1460n + doe / 36524n - doe / 146096n) / 365n;
  const y = yoe + era * 400n;
  const doy = doe - (365n * yoe + yoe / 4n - yoe / 100n);
  const mp = (5n * doy + 2n) / 153n;
  const day = Number(doy - (153n * mp + 2n) / 5n + 1n);
  const month = Number(mp + (mp < 10n ? 3n : -9n));
  const year = Number(y + (month <= 2 ? 1n : 0n));

  const pad = (n: number, w: number): string => String(n).padStart(w, "0");
  let base = `${pad(year, 4)}-${pad(month, 2)}-${pad(day, 2)}T${pad(hour, 2)}:${pad(minute, 2)}:${pad(second, 2)}`;
  if (nanos !== 0n) {
    const frac = String(nanos).padStart(9, "0").replace(/0+$/, "");
    const padded = frac.length <= 3 ? frac.padEnd(3, "0") : frac.length <= 6 ? frac.padEnd(6, "0") : frac.padEnd(9, "0");
    base += `.${padded}`;
  }
  return `${base}Z`;
}

function normalizeNowToNanos(now: TimestampInput): bigint {
  if (typeof now === "bigint") {
    return now;
  }
  if (typeof now === "string") {
    return parseRfc3339ToNanos(now, "now");
  }
  if (now instanceof Date) {
    const ms = now.getTime();
    if (!Number.isFinite(ms)) {
      throw new Error("invalid Date for 'now'");
    }
    return BigInt(ms) * 1_000_000n;
  }
  throw new Error("invalid type for 'now'");
}

function wrapError(err: unknown): CommitmentVerificationError {
  if (err instanceof CommitmentVerificationError) return err;
  if (err instanceof Error) return new CommitmentVerificationError(err.message);
  return new CommitmentVerificationError(String(err));
}
