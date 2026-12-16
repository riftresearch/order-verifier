import { sha1 } from "@noble/hashes/legacy.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import {
  type DerElement,
  TAG_BIT_STRING,
  TAG_BOOLEAN,
  TAG_INTEGER,
  TAG_OCTET_STRING,
  TAG_SEQUENCE,
  parseDerBitString,
  parseDerBoolean,
  parseDerIa5String,
  parseDerNonNegativeSmallInt,
  parseDerOctetString,
  parseDerOid,
  parseDerTimeStrict,
  parseExactDerElement,
  readChildren,
  validateCanonicalDerTree,
  validateDerIntegerBytes,
  validatePositiveSerial,
  validateX500Name,
} from "./asn1.js";
import { bytesEqual, bytesToHex, decodeCanonicalBase64 } from "./base64.js";

export const ML_DSA_65_OID = "2.16.840.1.101.3.4.3.18";
export const ROOT_CA_COMMON_NAME = "Rift Order Commitment Root";
export const SIGNER_SAN_DNS = "order-commitment-signer.rift.internal";

export const ML_DSA_65_PUBLIC_KEY_LEN = 1952;
export const ML_DSA_65_SIGNATURE_LEN = 3309;
export const MAX_CERT_CHAIN_LEN = 4;
export const MAX_CERT_TTL_SECS = 48n * 3600n;
export const MAX_CERT_DER_BYTES = 16 * 1024;
export const MAX_CHAIN_PEM_BYTES = 128 * 1024;

const OID_BASIC_CONSTRAINTS = "2.5.29.19";
const OID_KEY_USAGE = "2.5.29.15";
const OID_SUBJECT_ALT_NAME = "2.5.29.17";
const OID_SUBJECT_KEY_IDENTIFIER = "2.5.29.14";
const OID_AUTHORITY_KEY_IDENTIFIER = "2.5.29.35";

const PEM_BEGIN = "-----BEGIN CERTIFICATE-----";
const PEM_END = "-----END CERTIFICATE-----";

const KU_DIGITAL_SIGNATURE = 0;
const KU_CONTENT_COMMITMENT = 1;
const KU_KEY_ENCIPHERMENT = 2;
const KU_DATA_ENCIPHERMENT = 3;
const KU_KEY_AGREEMENT = 4;
const KU_KEY_CERT_SIGN = 5;
const KU_ENCIPHER_ONLY = 7;
const KU_DECIPHER_ONLY = 8;

const FORBIDDEN_ML_DSA_KU_BITS = [
  KU_KEY_ENCIPHERMENT,
  KU_DATA_ENCIPHERMENT,
  KU_KEY_AGREEMENT,
  KU_ENCIPHER_ONLY,
  KU_DECIPHER_ONLY,
];

export interface ParsedRootCert {
  readonly pem: string;
  readonly der: Uint8Array;
  readonly derSha256: string;
  readonly subjectDer: Uint8Array;
  readonly publicKey: Uint8Array;
  readonly keyId: string;
  readonly ski: Uint8Array;
  readonly skiHex: string;
  readonly notBeforeSec: bigint;
  readonly notAfterSec: bigint;
  readonly pathLenConstraint: number | null;
}

export interface VerifiedDelegationCert {
  readonly signerPublicKey: Uint8Array;
  readonly signerKeyId: string;
  readonly signerPublicKeySha256: string;
  readonly sanDns: string;
  readonly notBeforeSec: bigint;
  readonly notAfterSec: bigint;
}

interface ParsedExtensions {
  basicConstraints: { critical: boolean; ca: boolean; pathLenConstraint: number | null } | null;
  keyUsage: { hasBit: (bit: number) => boolean } | null;
  sanDnsNames: string[] | null;
  ski: Uint8Array | null;
  aki: Uint8Array | null;
}

interface ParsedCert {
  readonly tbsRaw: Uint8Array;
  readonly issuerRaw: Uint8Array;
  readonly subjectRaw: Uint8Array;
  readonly publicKey: Uint8Array;
  readonly signature: Uint8Array;
  readonly notBeforeSec: bigint;
  readonly notAfterSec: bigint;
  readonly exts: ParsedExtensions;
}

export function publicKeySha256Hex(publicKey: Uint8Array): string {
  return bytesToHex(sha256(publicKey));
}

export function publicKeyId(publicKey: Uint8Array): string {
  return bytesToHex(sha256(publicKey).subarray(0, 8));
}

export function subjectKeyIdentifier(publicKey: Uint8Array): Uint8Array {
  return sha1(publicKey);
}

function trimAsciiWs(s: string): string {
  let start = 0;
  let end = s.length;
  while (start < end && isAsciiWs(s.charCodeAt(start))) start++;
  while (end > start && isAsciiWs(s.charCodeAt(end - 1))) end--;
  return s.slice(start, end);
}

function trimStartAsciiWs(s: string): string {
  let start = 0;
  while (start < s.length && isAsciiWs(s.charCodeAt(start))) start++;
  return s.slice(start);
}

function isAsciiWs(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
}

/** Strictly decodes a single PEM CERTIFICATE block (SPEC §2.2). */
export function decodeStrictPemDer(pem: string): Uint8Array {
  if (pem.length > MAX_CERT_DER_BYTES * 2) {
    throw new Error("PEM certificate exceeds maximum allowed size");
  }
  const trimmed = trimAsciiWs(pem);
  if (!trimmed.startsWith(PEM_BEGIN)) {
    throw new Error("expected a single PEM CERTIFICATE block");
  }
  let rest = trimmed.slice(PEM_BEGIN.length);
  if (rest.startsWith("\r\n")) {
    rest = rest.slice(2);
  } else if (rest.startsWith("\n")) {
    rest = rest.slice(1);
  } else {
    throw new Error("PEM BEGIN header must be followed by a newline");
  }
  if (!rest.endsWith(PEM_END)) {
    throw new Error("expected a single PEM CERTIFICATE block");
  }
  rest = rest.slice(0, rest.length - PEM_END.length);
  if (rest.endsWith("\n")) {
    rest = rest.slice(0, rest.length - 1);
  } else {
    throw new Error("PEM END footer must be preceded by a newline");
  }
  if (rest.length === 0) {
    throw new Error("empty PEM CERTIFICATE body");
  }

  const lines = rest.split("\n");
  let joined = "";
  for (const rawLine of lines) {
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
    if (line.length === 0 || line.includes("\r")) {
      throw new Error("invalid line ending or blank line inside PEM CERTIFICATE body");
    }
    joined += line;
  }
  const der = decodeCanonicalBase64(joined, "certificate");
  if (der.length > MAX_CERT_DER_BYTES) {
    throw new Error(`certificate DER exceeds maximum ${MAX_CERT_DER_BYTES} bytes`);
  }
  return der;
}

/** Strictly decodes 1..=MAX_CERT_CHAIN_LEN PEM CERTIFICATE blocks (SPEC §2.2). */
export function decodeStrictPemChain(pem: string): Uint8Array[] {
  if (pem.length > MAX_CHAIN_PEM_BYTES) {
    throw new Error(`certificate_chain exceeds maximum ${MAX_CHAIN_PEM_BYTES} bytes`);
  }
  let rest = trimAsciiWs(pem);
  if (rest.length === 0) {
    throw new Error("certificate_chain must not be empty");
  }
  const ders: Uint8Array[] = [];
  while (rest.length > 0) {
    if (!rest.startsWith(PEM_BEGIN)) {
      throw new Error("certificate_chain must contain only PEM CERTIFICATE blocks");
    }
    const endPos = rest.indexOf(PEM_END);
    if (endPos < 0) {
      throw new Error("unterminated PEM CERTIFICATE block in certificate_chain");
    }
    const blockEnd = endPos + PEM_END.length;
    if (ders.length >= MAX_CERT_CHAIN_LEN) {
      throw new Error(`certificate_chain exceeds maximum length ${MAX_CERT_CHAIN_LEN}`);
    }
    const after = rest.slice(blockEnd);
    if (after.length > 0 && !isAsciiWs(after.charCodeAt(0))) {
      throw new Error("trailing garbage after PEM END footer");
    }
    ders.push(decodeStrictPemDer(rest.slice(0, blockEnd)));
    rest = trimStartAsciiWs(after);
  }
  return ders;
}

function checkMlDsa65Alg(el: DerElement, field: string): void {
  if (el.tag !== TAG_SEQUENCE) {
    throw new Error(`${field}: expected AlgorithmIdentifier SEQUENCE`);
  }
  const children = readChildren(el);
  if (children.length !== 1) {
    throw new Error(`${field} must be RFC 9881 ML-DSA-65 with absent parameters`);
  }
  const oid = parseDerOid(children[0] as DerElement);
  if (oid !== ML_DSA_65_OID) {
    throw new Error(`${field} must be RFC 9881 ML-DSA-65 (${ML_DSA_65_OID}), got ${oid}`);
  }
}

function parseBasicConstraintsExt(raw: Uint8Array): { ca: boolean; pathLenConstraint: number | null } {
  const seq = parseExactDerElement(raw, TAG_SEQUENCE);
  const children = readChildren(seq);
  let idx = 0;
  let ca = false;
  let pathLenConstraint: number | null = null;

  if (idx < children.length && (children[idx] as DerElement).tag === TAG_BOOLEAN) {
    const val = parseDerBoolean(children[idx++] as DerElement);
    if (!val) {
      throw new Error("BasicConstraints: non-canonical explicit cA=FALSE");
    }
    ca = true;
  }
  if (idx < children.length && (children[idx] as DerElement).tag === TAG_INTEGER) {
    pathLenConstraint = parseDerNonNegativeSmallInt(children[idx++] as DerElement, 255);
  }
  if (idx !== children.length) {
    throw new Error("BasicConstraints: unexpected trailing element");
  }
  if (!ca && pathLenConstraint !== null) {
    throw new Error("BasicConstraints: pathLenConstraint forbidden when cA=false");
  }
  return { ca, pathLenConstraint };
}

function parseKeyUsageExt(raw: Uint8Array): { hasBit: (bit: number) => boolean } {
  const bsEl = parseExactDerElement(raw, TAG_BIT_STRING);
  const { unusedBits, bytes } = parseDerBitString(bsEl);
  if (bytes.length === 0) {
    throw new Error("KeyUsage must not be empty");
  }
  const last = bytes[bytes.length - 1] as number;
  if ((last & (1 << unusedBits)) === 0) {
    throw new Error("KeyUsage: non-canonical DER bit string (trailing zero bit not trimmed)");
  }
  const totalBits = bytes.length * 8 - unusedBits;
  if (totalBits > 9) {
    throw new Error("KeyUsage contains undefined bits beyond bit 8");
  }
  const hasBit = (bit: number): boolean => {
    if (bit < 0 || bit >= totalBits) return false;
    return (((bytes[bit >>> 3] as number) & (0x80 >>> (bit & 7))) !== 0);
  };
  for (const forbidden of FORBIDDEN_ML_DSA_KU_BITS) {
    if (hasBit(forbidden)) {
      throw new Error("KeyUsage sets a bit prohibited for ML-DSA by RFC 9881 §5");
    }
  }
  return { hasBit };
}

function parseSanExt(raw: Uint8Array): string[] {
  const seq = parseExactDerElement(raw, TAG_SEQUENCE);
  const children = readChildren(seq);
  if (children.length === 0) {
    throw new Error("SubjectAltName must not be empty");
  }
  const dnsNames: string[] = [];
  for (const gn of children) {
    switch (gn.tag) {
      case 0x82:
        dnsNames.push(parseDerIa5String(gn));
        break;
      case 0xa0:
      case 0x81:
      case 0xa3:
      case 0xa4:
      case 0xa5:
      case 0x86:
      case 0x87:
      case 0x88:
        validateCanonicalDerTree(gn);
        break;
      default:
        throw new Error(`SubjectAltName: unexpected GeneralName tag 0x${gn.tag.toString(16)}`);
    }
  }
  return dnsNames;
}

function parseSkiExt(raw: Uint8Array): Uint8Array {
  const el = parseExactDerElement(raw, TAG_OCTET_STRING);
  const val = parseDerOctetString(el);
  if (val.length === 0) {
    throw new Error("SubjectKeyIdentifier must not be empty");
  }
  return val;
}

function parseAkiExt(raw: Uint8Array): Uint8Array | null {
  const seq = parseExactDerElement(raw, TAG_SEQUENCE);
  const children = readChildren(seq);
  let keyId: Uint8Array | null = null;
  let hasIssuer = false;
  let hasSerial = false;
  let lastTagOrder = -1;
  for (const child of children) {
    if (child.tag === 0x80) {
      if (lastTagOrder >= 0) throw new Error("AuthorityKeyIdentifier: duplicate/out-of-order keyIdentifier");
      if (child.value.length === 0) throw new Error("AuthorityKeyIdentifier: empty keyIdentifier");
      lastTagOrder = 0;
      keyId = child.value;
    } else if (child.tag === 0xa1) {
      if (lastTagOrder >= 1) throw new Error("AuthorityKeyIdentifier: duplicate/out-of-order issuer");
      lastTagOrder = 1;
      hasIssuer = true;
      validateCanonicalDerTree(child);
    } else if (child.tag === 0x82) {
      if (lastTagOrder >= 2) throw new Error("AuthorityKeyIdentifier: duplicate/out-of-order serial");
      validateDerIntegerBytes(child.value);
      lastTagOrder = 2;
      hasSerial = true;
    } else {
      throw new Error(`AuthorityKeyIdentifier: unexpected tag 0x${child.tag.toString(16)}`);
    }
  }
  if (hasIssuer !== hasSerial) {
    throw new Error("AuthorityKeyIdentifier: issuer and serial must both be present or both be absent");
  }
  return keyId;
}

function parseExtensions(extWrapper: DerElement): ParsedExtensions {
  const parsed: ParsedExtensions = {
    basicConstraints: null,
    keyUsage: null,
    sanDnsNames: null,
    ski: null,
    aki: null,
  };
  const wrapperChildren = readChildren(extWrapper);
  if (wrapperChildren.length !== 1 || (wrapperChildren[0] as DerElement).tag !== TAG_SEQUENCE) {
    throw new Error("X.509 extensions wrapper must contain a single SEQUENCE");
  }
  const exts = readChildren(wrapperChildren[0] as DerElement);
  if (exts.length === 0) {
    throw new Error("X.509 extensions SEQUENCE must not be empty");
  }
  const seen = new Set<string>();
  for (const extEl of exts) {
    if (extEl.tag !== TAG_SEQUENCE) {
      throw new Error("X.509 extension must be a SEQUENCE");
    }
    const fields = readChildren(extEl);
    if (fields.length < 2 || fields.length > 3) {
      throw new Error("X.509 extension must have 2 or 3 fields");
    }
    const oid = parseDerOid(fields[0] as DerElement);
    if (seen.has(oid)) {
      throw new Error(`duplicate X.509 extension ${oid}`);
    }
    seen.add(oid);

    let critical = false;
    let valIdx = 1;
    if (fields.length === 3) {
      critical = parseDerBoolean(fields[1] as DerElement);
      if (!critical) {
        throw new Error(`extension ${oid}: non-canonical explicit critical=FALSE`);
      }
      valIdx = 2;
    }
    const extnValue = parseDerOctetString(fields[valIdx] as DerElement);

    switch (oid) {
      case OID_BASIC_CONSTRAINTS: {
        const bc = parseBasicConstraintsExt(extnValue);
        parsed.basicConstraints = { critical, ca: bc.ca, pathLenConstraint: bc.pathLenConstraint };
        break;
      }
      case OID_KEY_USAGE:
        parsed.keyUsage = parseKeyUsageExt(extnValue);
        break;
      case OID_SUBJECT_ALT_NAME:
        parsed.sanDnsNames = parseSanExt(extnValue);
        break;
      case OID_SUBJECT_KEY_IDENTIFIER:
        if (critical) {
          throw new Error("SubjectKeyIdentifier must be non-critical (RFC 5280 §4.2.1.2)");
        }
        parsed.ski = parseSkiExt(extnValue);
        break;
      case OID_AUTHORITY_KEY_IDENTIFIER:
        if (critical) {
          throw new Error("AuthorityKeyIdentifier must be non-critical (RFC 5280 §4.2.1.1)");
        }
        parsed.aki = parseAkiExt(extnValue);
        break;
      default:
        if (critical) {
          throw new Error(`unrecognized critical X.509 extension ${oid}`);
        }
        break;
    }
  }
  return parsed;
}

function parseStrictDerCert(der: Uint8Array): ParsedCert {
  if (der.length > MAX_CERT_DER_BYTES) {
    throw new Error(`certificate DER exceeds maximum ${MAX_CERT_DER_BYTES} bytes`);
  }
  const certSeq = parseExactDerElement(der, TAG_SEQUENCE);
  const top = readChildren(certSeq);
  if (top.length !== 3) {
    throw new Error("X.509 Certificate must contain 3 fields");
  }
  const tbsEl = top[0] as DerElement;
  const sigAlgEl = top[1] as DerElement;
  const sigValEl = top[2] as DerElement;

  if (tbsEl.tag !== TAG_SEQUENCE) {
    throw new Error("TBSCertificate must be a SEQUENCE");
  }
  checkMlDsa65Alg(sigAlgEl, "signatureAlgorithm");

  const sigBs = parseDerBitString(sigValEl);
  if (sigBs.unusedBits !== 0 || sigBs.bytes.length !== ML_DSA_65_SIGNATURE_LEN) {
    throw new Error("invalid ML-DSA-65 certificate signature bit string");
  }

  const tbsFields = readChildren(tbsEl);
  let idx = 0;

  if (idx >= tbsFields.length || (tbsFields[idx] as DerElement).tag !== 0xa0) {
    throw new Error("X.509 certificate must be v3");
  }
  const verChildren = readChildren(tbsFields[idx++] as DerElement);
  if (verChildren.length !== 1 || parseDerNonNegativeSmallInt(verChildren[0] as DerElement, 255) !== 2) {
    throw new Error("X.509 certificate must be v3");
  }

  if (idx >= tbsFields.length) throw new Error("missing serialNumber");
  validatePositiveSerial(tbsFields[idx++] as DerElement);

  if (idx >= tbsFields.length) throw new Error("missing tbsCertificate.signature");
  checkMlDsa65Alg(tbsFields[idx++] as DerElement, "tbsCertificate.signature");

  if (idx >= tbsFields.length) throw new Error("missing issuer");
  const issuerEl = tbsFields[idx++] as DerElement;
  if (issuerEl.tag !== TAG_SEQUENCE) throw new Error("issuer must be SEQUENCE");
  validateX500Name(issuerEl);

  if (idx >= tbsFields.length) throw new Error("missing validity");
  const validityEl = tbsFields[idx++] as DerElement;
  if (validityEl.tag !== TAG_SEQUENCE) throw new Error("validity must be SEQUENCE");
  const valChildren = readChildren(validityEl);
  if (valChildren.length !== 2) throw new Error("validity must contain 2 timestamps");
  const notBeforeSec = parseDerTimeStrict(valChildren[0] as DerElement);
  const notAfterSec = parseDerTimeStrict(valChildren[1] as DerElement);
  if (notBeforeSec >= notAfterSec) {
    throw new Error("invalid certificate validity window (notBefore >= notAfter)");
  }

  if (idx >= tbsFields.length) throw new Error("missing subject");
  const subjectEl = tbsFields[idx++] as DerElement;
  if (subjectEl.tag !== TAG_SEQUENCE) throw new Error("subject must be SEQUENCE");
  validateX500Name(subjectEl);

  if (idx >= tbsFields.length) throw new Error("missing subjectPublicKeyInfo");
  const spkiEl = tbsFields[idx++] as DerElement;
  if (spkiEl.tag !== TAG_SEQUENCE) throw new Error("subjectPublicKeyInfo must be SEQUENCE");
  const spkiChildren = readChildren(spkiEl);
  if (spkiChildren.length !== 2) throw new Error("subjectPublicKeyInfo must have 2 fields");
  checkMlDsa65Alg(spkiChildren[0] as DerElement, "subjectPublicKeyInfo.algorithm");
  const pkBs = parseDerBitString(spkiChildren[1] as DerElement);
  if (pkBs.unusedBits !== 0 || pkBs.bytes.length !== ML_DSA_65_PUBLIC_KEY_LEN) {
    throw new Error("invalid ML-DSA-65 subjectPublicKey bit string");
  }

  // RFC 5280 §4.1.2.8: issuerUniqueID [1] and subjectUniqueID [2] are forbidden.
  let exts: ParsedExtensions = {
    basicConstraints: null,
    keyUsage: null,
    sanDnsNames: null,
    ski: null,
    aki: null,
  };
  if (idx < tbsFields.length && (tbsFields[idx] as DerElement).tag === 0xa3) {
    exts = parseExtensions(tbsFields[idx++] as DerElement);
  }
  if (idx !== tbsFields.length) {
    throw new Error("unexpected or forbidden trailing field in TBSCertificate");
  }

  return {
    tbsRaw: tbsEl.raw,
    issuerRaw: issuerEl.raw,
    subjectRaw: subjectEl.raw,
    publicKey: new Uint8Array(pkBs.bytes),
    signature: new Uint8Array(sigBs.bytes),
    notBeforeSec,
    notAfterSec,
    exts,
  };
}

export function verifyMlDsa65(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array, kind: string): void {
  if (signature.length !== ML_DSA_65_SIGNATURE_LEN) {
    throw new Error(`invalid signature length for ${kind}`);
  }
  if (!ml_dsa65.verify(signature, message, publicKey)) {
    throw new Error(`invalid ${kind} signature`);
  }
}

export function parseAndValidateRootDer(der: Uint8Array, pem?: string): ParsedRootCert {
  const cert = parseStrictDerCert(der);
  if (!bytesEqual(cert.issuerRaw, cert.subjectRaw)) {
    throw new Error("root CA certificate must be self-issued");
  }
  const bc = cert.exts.basicConstraints;
  if (bc === null || !bc.critical || !bc.ca) {
    throw new Error("root CA certificate must set critical BasicConstraints CA=true");
  }
  if (cert.exts.keyUsage === null || !cert.exts.keyUsage.hasBit(KU_KEY_CERT_SIGN)) {
    throw new Error("root CA certificate must include KeyUsage keyCertSign");
  }
  const expectedSki = subjectKeyIdentifier(cert.publicKey);
  if (cert.exts.ski !== null && !bytesEqual(cert.exts.ski, expectedSki)) {
    throw new Error("root CA SubjectKeyIdentifier does not match public key");
  }
  verifyMlDsa65(cert.publicKey, cert.tbsRaw, cert.signature, "root CA certificate");

  const derCopy = new Uint8Array(der);
  return {
    pem: pem ?? "",
    der: derCopy,
    derSha256: bytesToHex(sha256(derCopy)),
    subjectDer: new Uint8Array(cert.subjectRaw),
    publicKey: cert.publicKey,
    keyId: publicKeyId(cert.publicKey),
    ski: expectedSki,
    skiHex: bytesToHex(expectedSki),
    notBeforeSec: cert.notBeforeSec,
    notAfterSec: cert.notAfterSec,
    pathLenConstraint: bc.pathLenConstraint,
  };
}

export function parseAndValidateRootPem(pem: string): ParsedRootCert {
  const der = decodeStrictPemDer(pem);
  return parseAndValidateRootDer(der, pem);
}

export function verifyCertificateChain(root: ParsedRootCert, certificateChainPem: string): VerifiedDelegationCert {
  const ders = decodeStrictPemChain(certificateChainPem);
  const certs = ders.map((d) => parseStrictDerCert(d));

  let parentSubjectDer = root.subjectDer;
  let parentPk = root.publicKey;
  let parentSki = root.ski;
  let parentNotBefore = root.notBeforeSec;
  let parentNotAfter = root.notAfterSec;
  let remainingPathLen: number | null = root.pathLenConstraint;
  const seenPubkeys: Uint8Array[] = [root.publicKey];

  for (let i = certs.length - 1; i >= 1; i--) {
    const cert = certs[i] as ParsedCert;
    if (remainingPathLen === 0) {
      throw new Error("intermediate certificate exceeds BasicConstraints pathLenConstraint");
    }
    if (seenPubkeys.some((k) => bytesEqual(cert.publicKey, k))) {
      throw new Error("certificate chain reuses an ancestor public key");
    }
    if (!bytesEqual(cert.issuerRaw, parentSubjectDer)) {
      throw new Error("intermediate certificate issuer does not match parent subject");
    }
    if (cert.notBeforeSec < parentNotBefore || cert.notAfterSec > parentNotAfter) {
      throw new Error("intermediate certificate validity exceeds parent window");
    }
    const bc = cert.exts.basicConstraints;
    if (bc === null || !bc.critical || !bc.ca) {
      throw new Error("intermediate certificate must set critical BasicConstraints CA=true");
    }
    if (cert.exts.keyUsage === null || !cert.exts.keyUsage.hasBit(KU_KEY_CERT_SIGN)) {
      throw new Error("intermediate certificate must include KeyUsage keyCertSign");
    }
    if (cert.exts.aki !== null && !bytesEqual(cert.exts.aki, parentSki)) {
      throw new Error("intermediate AuthorityKeyIdentifier does not match parent SKI");
    }
    verifyMlDsa65(parentPk, cert.tbsRaw, cert.signature, "intermediate certificate");

    const ski = subjectKeyIdentifier(cert.publicKey);
    if (cert.exts.ski !== null && !bytesEqual(cert.exts.ski, ski)) {
      throw new Error("intermediate SubjectKeyIdentifier does not match public key");
    }

    const decremented = remainingPathLen !== null ? remainingPathLen - 1 : null;
    if (decremented !== null && bc.pathLenConstraint !== null) {
      remainingPathLen = Math.min(decremented, bc.pathLenConstraint);
    } else {
      remainingPathLen = decremented ?? bc.pathLenConstraint;
    }
    seenPubkeys.push(cert.publicKey);
    parentSubjectDer = cert.subjectRaw;
    parentPk = cert.publicKey;
    parentSki = ski;
    parentNotBefore = cert.notBeforeSec;
    parentNotAfter = cert.notAfterSec;
  }

  const leaf = certs[0] as ParsedCert;
  if (seenPubkeys.some((k) => bytesEqual(leaf.publicKey, k))) {
    throw new Error("certificate chain reuses an ancestor public key");
  }
  if (!bytesEqual(leaf.issuerRaw, parentSubjectDer)) {
    throw new Error("leaf certificate issuer does not match parent subject");
  }
  if (leaf.notBeforeSec < parentNotBefore || leaf.notAfterSec > parentNotAfter) {
    throw new Error("leaf certificate validity exceeds parent window");
  }
  if (leaf.notAfterSec - leaf.notBeforeSec > MAX_CERT_TTL_SECS) {
    throw new Error("leaf delegation certificate TTL exceeds maximum 48h");
  }
  const bc = leaf.exts.basicConstraints;
  if (bc === null || bc.ca) {
    throw new Error("leaf certificate must set BasicConstraints CA=false");
  }
  const ku = leaf.exts.keyUsage;
  if (
    ku === null ||
    !ku.hasBit(KU_DIGITAL_SIGNATURE) ||
    !ku.hasBit(KU_CONTENT_COMMITMENT) ||
    ku.hasBit(KU_KEY_CERT_SIGN)
  ) {
    throw new Error(
      "leaf certificate must allow digitalSignature + contentCommitment and forbid keyCertSign",
    );
  }
  if (leaf.exts.sanDnsNames === null || !leaf.exts.sanDnsNames.includes(SIGNER_SAN_DNS)) {
    throw new Error(`leaf SubjectAltName must include DNS:${SIGNER_SAN_DNS}`);
  }
  if (leaf.exts.aki === null || !bytesEqual(leaf.exts.aki, parentSki)) {
    throw new Error("leaf AuthorityKeyIdentifier does not match parent SKI");
  }
  const leafSki = subjectKeyIdentifier(leaf.publicKey);
  if (leaf.exts.ski !== null && !bytesEqual(leaf.exts.ski, leafSki)) {
    throw new Error("leaf SubjectKeyIdentifier does not match public key");
  }
  verifyMlDsa65(parentPk, leaf.tbsRaw, leaf.signature, "delegation cert");

  return {
    signerPublicKey: new Uint8Array(leaf.publicKey),
    signerKeyId: publicKeyId(leaf.publicKey),
    signerPublicKeySha256: publicKeySha256Hex(leaf.publicKey),
    sanDns: SIGNER_SAN_DNS,
    notBeforeSec: leaf.notBeforeSec,
    notAfterSec: leaf.notAfterSec,
  };
}
