# Rift Order Commitment Verification Specification (v1)

This document is the normative specification implemented identically by all four
verifiers in this repository (`rust/`, `ts/`, `go/`, `python/`).

Rift defines a **self-contained X.509 / ML-DSA-65 application profile** tailored
to order commitments (not general TLS PKIX). Every rule below is enforced
uniformly across all four implementations so that valid and invalid inputs
produce identical decisions and verified field outputs.

## 1. Trust Anchor, Cryptographic Primitives & Resource Bounds

| Parameter | Value |
| --- | --- |
| Signature algorithm | NIST FIPS 204 **ML-DSA-65** (pure mode, empty context `ctx = ""`) |
| `OrderCommitment.algorithm` | `"ml-dsa-65"` |
| X.509 AlgorithmIdentifier OID (RFC 9881) | `2.16.840.1.101.3.4.3.18` (`id-ml-dsa-65`), `parameters` **MUST be absent** |
| Raw public key size | `1,952` bytes |
| Raw signature size | `3,309` bytes |
| `key_id` | First 8 bytes of `SHA-256(raw_public_key)` encoded as 16 lowercase hex chars |
| `SubjectKeyIdentifier` (SKI) | `SHA-1(raw_public_key)` (20 bytes, RFC 5280 §4.2.1.2) |
| Payload signature domain prefix | ASCII bytes `"rift/order-commitment/v1\n"` (25 bytes) |
| Expected leaf SAN DNS name | `"order-commitment-signer.rift.internal"` |
| `ORDER_COMMITMENT_VERSION` | `1` |
| `MAX_CERT_CHAIN_LEN` | `4` certificates (excluding the pinned Root CA) |
| `MAX_CERT_TTL` | `48` hours (`172,800` seconds) for the leaf certificate |
| `MAX_CERT_DER_BYTES` | `16,384` bytes per DER certificate |
| `MAX_CERT_PEM_BYTES` | `32,768` bytes (`2 * MAX_CERT_DER_BYTES`) per individual PEM certificate block |
| `MAX_CHAIN_PEM_BYTES` | `131,072` bytes (128 KiB) for `certificate_chain` |
| `MAX_PAYLOAD_BYTES` | `16,384` bytes (16 KiB) for `commitment.payload` |
| `MAX_SIGNATURE_B64_BYTES` | `8,192` bytes for `commitment.signature` |
| `MAX_ORDER_JSON_BYTES` | `262,144` bytes (256 KiB) for raw outer order JSON |
| `MAX_DER_NESTING_DEPTH` | `32` levels per validated DER subtree |
| `MAX_JSON_NESTING_DEPTH` | `32` value-nesting levels (root `{}` is depth `0`; any child value at depth `> 32` is rejected) |
| `MAX_OID_CONTENT_BYTES` | `39` octets; each arc MUST fit in `uint32` (`<= 4,294,967,295`) |

### Production Root CA Fingerprint (`certs/prod-commitment-root.pem`)

- **Subject / Issuer:** `CN=Rift Order Commitment Root`
- **Validity:** `2026-01-01T00:00:00Z` through `2099-12-31T23:59:59Z`
- **Key ID:** `81f09783d35cbf87`
- **SKI:** `6D:59:F3:CD:B5:E1:F1:7E:7B:F4:95:6F:99:A5:D5:47:56:36:4A:B8`
- **DER SHA-256:** `cb6a66c19099035a7619fe4246190a6b778ab52bcdf08672458528782c5e47c0`
- **PEM SHA-256:** `0006687e15e85a8e3151c2311bc926c3e386f79d478233093e018ae99f69f78c`

Verifiers **MUST** obtain the Root CA certificate out of band (baked into the
verifier package or pinned in configuration) and **MUST NEVER** trust a root
certificate delivered in-band with an order response.

### Trust Model & Revocation Notes

- **No online revocation (CRL / OCSP):** Verification is strictly offline. Leaf
  delegation certificates are short-lived (`<= 48` hours). There is no online
  revocation mechanism for intermediate CAs; rotating a compromised CA requires
  updating the out-of-band pinned Root CA certificate.
- **Historical verification lacks freshness:** `*_historical` APIs verify that
  `signed_at` falls inside the leaf certificate's validity window, not against
  current wall-clock time. A compromised *expired* leaf key could therefore still
  sign historical-looking commitments dated inside its past validity window.
  Never use `*_historical` APIs to authorize a new deposit.

## 2. Strict PEM & Base64 Rules

### 2.1 Canonical Base64 (used for `OrderCommitment.signature` and PEM bodies)
- Standard RFC 4648 alphabet (`A-Z`, `a-z`, `0-9`, `+`, `/`) with `=` padding.
- Length MUST be a multiple of 4, zero whitespace characters permitted.
- Unused trailing pad bits MUST be zero (re-encoding the decoded bytes MUST
  equal the input string byte-for-byte).

### 2.2 Strict PEM (`root_cert_pem` and `OrderCommitment.certificate_chain`)
- Total `certificate_chain` UTF-8 byte length MUST NOT exceed `MAX_CHAIN_PEM_BYTES`
  (measured before trimming outer whitespace); a single root certificate PEM MUST
  NOT exceed `MAX_CERT_PEM_BYTES` (`32,768` bytes, measured before trimming outer
  whitespace), and each isolated block inside `certificate_chain` MUST NOT exceed
  `MAX_CERT_PEM_BYTES`.
- Outer leading/trailing ASCII whitespace (`' '`, `'\t'`, `'\r'`, `'\n'` only —
  never `\v`, `\f`, BOM, or Unicode whitespace) and inter-block ASCII whitespace
  are stripped.
- Every certificate block MUST begin with exact `-----BEGIN CERTIFICATE-----`
  followed by `\n` or `\r\n`, contain one or more non-empty base64 lines each
  terminated by `\n` or `\r\n` (no blank lines, no bare `\r`, no `\r\r\n`, no
  non-base64 characters, canonical padding and zero trailing pad bits when
  joined), and end immediately with exact `-----END CERTIFICATE-----`.
- Decoded DER length MUST NOT exceed `MAX_CERT_DER_BYTES`.
- No preamble text, comments, headers, trailing garbage, or non-`CERTIFICATE`
  PEM labels are permitted.
- A root certificate PEM MUST contain **exactly 1** block.
- `certificate_chain` MUST contain **1 to 4** blocks in **leaf-first** order
  (`[leaf, intermediate_1, ..., intermediate_k]`), omitting the Root CA.

## 3. Strict DER & X.509 v3 Certificate Profile

Every certificate (Root CA, intermediates, and leaf) MUST satisfy all of:

1. **Canonical DER encoding (ITU-T X.690 §10):**
   - Single-byte tags only (high-tag-number form forbidden); tag `0x00`
     (BER end-of-contents) is forbidden.
   - Universal primitive types (`BOOLEAN`, `INTEGER`, `BIT STRING`,
     `OCTET STRING`, `NULL`, `OID`, `UTF8String`, `PrintableString`,
     `IA5String`, `UTCTime`, `GeneralizedTime`) MUST NOT have the constructed
     bit (`0x20`) set; `SEQUENCE` (`0x30`) and `SET` (`0x31`) MUST have the
     constructed bit set (primitive `0x10`/`0x11` forbidden).
   - No indefinite lengths (`0x80`); length MUST use minimal encoding (short form
     `< 128`, long form `>= 128` with no leading `0x00` length octet).
   - No trailing bytes inside or after any TLV structure.
   - `BOOLEAN` MUST be length 1 (`0x00` or `0xFF`), and MUST be omitted when
     equal to its ASN.1 `DEFAULT` (`Extension.critical = FALSE`,
     `BasicConstraints.cA = FALSE`).
   - `INTEGER` MUST use minimal two's-complement encoding.
   - `OBJECT IDENTIFIER`: content length `1..=39` bytes; EVERY subidentifier
     (including the combined first subidentifier `40 * arc0 + arc1` or
     `80 + arc1`) MUST use minimal base-128 VLQ encoding (no leading `0x80`
     octet), and every resulting arc MUST be `<= 2^32 - 1`.
   - `BIT STRING` MUST have unused-bits octet in `0..=7` and zeroed trailing
     unused bits; named bit strings (`KeyUsage`) MUST trim trailing zero bits.
   - `UTF8String` (`0x0C`) MUST contain valid UTF-8.
   - `SET` elements MUST be sorted in canonical DER lexicographic octet order.
   - Nesting depth of each validated DER subtree MUST NOT exceed
     `MAX_DER_NESTING_DEPTH` (`32`).
2. **Version, Serial Number, and Unique IDs:**
   - `tbsCertificate.version` MUST be explicitly present and equal `v3` (`2`).
   - `tbsCertificate.serialNumber` MUST be a positive integer (`> 0`) whose
     **DER INTEGER content octets** (excluding any leading `0x00` sign octet)
     are `1..=20` octets (i.e. unsigned magnitude `<= 20` octets).
   - `issuerUniqueID` (`[1]`) and `subjectUniqueID` (`[2]`) are **FORBIDDEN**
     (RFC 5280 §4.1.2.8).
3. **RFC 9881 ML-DSA-65 Algorithm Identifiers:**
   - `Certificate.signatureAlgorithm`, `tbsCertificate.signature`, and
     `tbsCertificate.subjectPublicKeyInfo.algorithm` MUST all specify OID
     `2.16.840.1.101.3.4.3.18` with **`parameters` absent** (explicit ASN.1
     `NULL` is forbidden).
4. **Public Key & Signature Bit Strings:**
   - `subjectPublicKey` MUST have `unused_bits == 0` and length `1,952` bytes.
   - `signatureValue` MUST have `unused_bits == 0` and length `3,309` bytes.
5. **Validity Window (Rift RFC 5280 Profile):**
   - Years `1970..=2049` MUST be encoded as `UTCTime` (`YYMMDDHHMMSSZ`, where
     `00..=49` maps to `2000..=2049` and `70..=99` maps to `1970..=1999`; years
     `< 1970` are rejected).
   - Years `2050..=9999` MUST be encoded as `GeneralizedTime` (`YYYYMMDDHHMMSSZ`,
     no fractional seconds, UTC `Z` only).
   - Dates MUST be valid Gregorian calendar timestamps (no Feb 30, hour 24, or
     leap second 60).
   - MUST satisfy `notBefore < notAfter`.
6. **RFC 9881 §5 Algorithm-Level KeyUsage Restriction:**
   - Wherever `KeyUsage` (`2.5.29.15`) is present, it MUST be a non-empty
     canonical DER bit string of at most 9 bits (bits `0..=8` only; undefined
     bits `>= 9` are forbidden).
   - Per RFC 9881 §5, encryption and key-agreement usages are **PROHIBITED** on
     all ML-DSA-65 certificates: `keyEncipherment` (bit 2), `dataEncipherment`
     (bit 3), `keyAgreement` (bit 4), `encipherOnly` (bit 7), and `decipherOnly`
     (bit 8) MUST NOT be set.
7. **Extensions (Application Profile):**
   - Duplicate extension OIDs are forbidden.
   - Recognized extension OIDs are strictly:
     - `BasicConstraints` (`2.5.29.19`): `cA` (`DEFAULT FALSE`, omitted if false)
       and optional `pathLenConstraint` (`0..=255`, forbidden if `cA == false`).
     - `KeyUsage` (`2.5.29.15`): governed by §3.6 plus role-specific rules.
     - `SubjectAltName` (`2.5.29.17`): MUST be a non-empty `SEQUENCE OF GeneralName`
       whenever present (even on CA certificates). Every element MUST carry a
       valid RFC 5280 `GeneralName` tag (`0xA0`, `0x81`, `0x82`, `0xA3`, `0xA4`,
       `0xA5`, `0x86`, `0x87`, or `0x88`); `dNSName` (`0x82`) is validated as
       `IA5String`, and other `GeneralName` choices are validated as canonical
       DER trees.
     - `SubjectKeyIdentifier` (`2.5.29.14`): MUST be **non-critical** (RFC 5280
       §4.2.1.2) and contain a non-empty `OCTET STRING`.
     - `AuthorityKeyIdentifier` (`2.5.29.35`): MUST be **non-critical** (RFC 5280
       §4.2.1.1); if `keyIdentifier [0]` is present, it MUST be non-empty;
       optional `authorityCertIssuer [1]` (`0xA1`) and
       `authorityCertSerialNumber [2]` (`0x82`, canonical DER `INTEGER` content)
       MUST either **both** be present or **both** be absent (RFC 5280 §4.2.1.1).
   - **Unrecognized extensions (including `ExtendedKeyUsage 2.5.29.37`):**
     Rift order commitment certificates do not use TLS ExtendedKeyUsage; any
     unrecognized extension with `critical == true` MUST be rejected, and any
     unrecognized extension with `critical == false` is ignored (its `extnValue`
     OCTET STRING is not parsed).
8. **Distinguished Names (`issuer` and `subject`):**
   - Validated as RFC 5280 `Name`: `SEQUENCE` of non-empty canonically-sorted
     `SET`s (`RelativeDistinguishedName`), each containing `AttributeTypeAndValue`
     `SEQUENCE` elements of exact length 2 (`[OBJECT IDENTIFIER, value]`), where
     `value` is a canonical DER tree.
   - Compared by exact raw DER byte equality.

## 4. Root CA Validation

In addition to Section 3, a Root CA certificate MUST satisfy:
- Self-issued: `issuer` raw DER bytes == `subject` raw DER bytes.
- `BasicConstraints` present, `critical == true`, `cA == true`.
- `KeyUsage` present with `keyCertSign` (bit 5) set.
- If `SubjectKeyIdentifier` is present, it MUST equal `SHA-1(root_public_key)`.
- ML-DSA-65 signature over the exact raw `TBSCertificate` DER slice verifies
  under `root_public_key`.

## 5. Certificate Chain Validation (`verify_certificate_chain`)

Decode `certificate_chain` into `[leaf, inter_1, ..., inter_k]` (`1 <= len <= 4`)
and walk top-down starting from `parent = root`, tracking `seen_pubkeys = {root.public_key}`:

### 5.1 Intermediates (`certs[1..]` in reverse order, top-down)
For each intermediate certificate:
1. If `remaining_path_len == Some(0)`, reject (`pathLenConstraint` exceeded;
   note this profile counts every intermediate position in the chain).
2. `pk` MUST NOT appear in `seen_pubkeys` (key reuse / self-delegation forbidden).
3. `cert.issuer` raw DER bytes == `parent.subject` raw DER bytes.
4. Validity containment: `cert.notBefore >= parent.notBefore` AND
   `cert.notAfter <= parent.notAfter`.
5. `BasicConstraints` present, `critical == true`, `cA == true`.
6. `KeyUsage` present with `keyCertSign` (bit 5) set (and RFC 9881 §5 compliant).
7. If `AuthorityKeyIdentifier.keyIdentifier` is present, it MUST equal `parent.ski`.
8. ML-DSA-65 signature over the exact raw `cert.tbs_der` slice verifies under
   `parent.public_key`.
9. If `SubjectKeyIdentifier` is present, it MUST equal `SHA-1(pk)`.
10. Insert `pk` into `seen_pubkeys` and update
    `remaining_path_len = min(remaining_path_len - 1, cert.pathLenConstraint)`.

### 5.2 Leaf (`certs[0]`)
1. `leaf.public_key` MUST NOT appear in `seen_pubkeys` (cannot reuse root or any
   intermediate key).
2. `leaf.issuer` raw DER bytes == `parent.subject` raw DER bytes.
3. Validity containment: `leaf.notBefore >= parent.notBefore` AND
   `leaf.notAfter <= parent.notAfter`.
4. TTL bound: `leaf.notAfter - leaf.notBefore <= 172,800` seconds (48 hours).
5. `BasicConstraints` present with `cA == false` (and `pathLenConstraint` absent).
6. `KeyUsage` present with `digitalSignature` (bit 0) AND `contentCommitment`
   (bit 1) set, `keyCertSign` (bit 5) NOT set, and RFC 9881 §5 compliant.
7. `SubjectAltName` present and contains at least one `dNSName` (`[2]`) equal to
   `"order-commitment-signer.rift.internal"`.
8. `AuthorityKeyIdentifier` present with non-empty `keyIdentifier` equal to
   `parent.ski`.
9. If `SubjectKeyIdentifier` is present, it MUST equal `SHA-1(leaf.public_key)`.
10. ML-DSA-65 signature over the exact raw `leaf.tbs_der` slice verifies under
    `parent.public_key`.

## 6. Historical Commitment Verification (`verify_order_commitment_historical`)

1. Enforce size bounds: `len(certificate_chain) <= MAX_CHAIN_PEM_BYTES`,
   `len(payload) <= MAX_PAYLOAD_BYTES`, `len(signature) <= MAX_SIGNATURE_B64_BYTES`
   (UTF-8 byte lengths).
2. `commitment.payload` MUST be valid UTF-8 consisting solely of Unicode scalar
   values (no unpaired UTF-16 surrogates).
3. `commitment.algorithm == "ml-dsa-65"`.
4. Verify `commitment.certificate_chain` against the pinned Root CA (Section 5).
5. Decode `commitment.signature` as canonical base64 (Section 2.1) and verify
   length is `3,309` bytes.
6. Verify ML-DSA-65 signature (FIPS 204 pure mode, `ctx = ""`) over the exact
   raw UTF-8 bytes `"rift/order-commitment/v1\n" || UTF-8(commitment.payload)`
   under the verified leaf public key (never re-serialized JSON).
7. Parse `commitment.payload` strictly as a flat JSON **object** (`{...}`, never
   a JSON array):
   - **Duplicate decoded keys are forbidden** (including Unicode-escaped
     duplicates such as `\u0064eposit_address` alongside `deposit_address`).
   - **Unknown fields are forbidden.**
   - **Unpaired UTF-16 surrogate escapes (`\uD800`..`\uDFFF` without valid pair)
     are forbidden** in keys and string values (valid surrogate pairs such as
     `\uD83D\uDE00` are decoded to Unicode scalar values; no Unicode
     normalization is performed).
   - **Non-integer numbers (e.g. `1.0`, `1e0`, `-0`) and booleans are forbidden**
     for integer fields (`version`, `integrator_fee_bps`).
   - **Trailing tokens** after the root JSON object are forbidden.
   - Required fields:
     - `version`: integer `1`
     - `order_id`: canonical lowercase 36-char hyphenated UUID syntax
       `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`
     - `quote_id`: canonical lowercase 36-char hyphenated UUID syntax
     - `format`: JSON **string** `"raw"` or `"formatted"`
     - `deposit_address`, `from`, `to`, `to_address`: non-empty strings
     - `amount_in`:
       - If `format == "raw"`: ASCII base-10 integer with no leading zeros,
         `1 <= value <= 2^256 - 1`
       - If `format == "formatted"`: `<whole>` or `<whole>.<frac>` where `<whole>`
         is ASCII digits with no leading zero unless `"0"`, optional `<frac>` is
         non-empty ASCII digits, and the string contains at least one `'1'..'9'`
     - `deposit_deadline`: Rift RFC 3339 timestamp (Section 6.1)
     - `signed_at`: Rift RFC 3339 timestamp (Section 6.1)
   - Optional fields (`null` or omitted):
     - `refund_address`: `null`/omitted or non-empty string
     - `integrator_fee_bps`: `null`/omitted or integer in `1..=65535`
     - `integrator_fee_recipient`: `null`/omitted or non-empty string
8. Invariants:
   - `leaf.notBefore <= signed_at <= leaf.notAfter` (exact nanosecond comparison).
   - `(integrator_fee_bps, integrator_fee_recipient)` MUST either both be
     `null`/omitted, OR both be present with `bps > 0` and non-empty `recipient`.

### 6.1 Rift RFC 3339 Timestamp Profile
- Strict ASCII syntax: `YYYY-MM-DDTHH:MM:SS(.frac)?(Z|[+-]HH:MM)`
  - Uppercase `T` and `Z` only.
  - ASCII digits `[0-9]` only (never Unicode digits).
  - Optional fractional seconds: `1..=9` ASCII digits (nanosecond precision).
  - Valid Gregorian calendar date and time (`00..=23`, `00..=59`, `00..=59`;
    leap second `:60` forbidden).
  - Timezone offset `±HH:MM` with `00..=23` and `00..=59` (`-00:00` permitted as
    UTC offset 0).
  - Year MUST be in `0001..=9999` **both before and after converting to UTC**.

## 7. Pre-Deposit Verification (`verify_order_commitment_for_deposit`)

**CRITICAL — Binding to Caller Intent:** Verifying a signature alone only proves
that *some* order was signed by Rift. Without binding the signed payload to the
caller's intended trade parameters, a MITM on the API edge could substitute a
genuinely signed order whose `to_address` or `refund_address` belongs to the
attacker.

Therefore, every pre-deposit API **REQUIRES** both:
- `expected`: the caller's intended `ExpectedOrderTerms`:
  - `from`, `to`, `format`, `amount_in`, `to_address` (required, exact string match —
    e.g., `"0.5"` != `"0.50"`, EIP-55 address casing must match verbatim)
  - `refund_address` (nullable — omitting or passing `null`/`None` asserts the
    signed commitment has `refund_address == null`; never acts as a wildcard)
  - `integrator_fee_bps`, `integrator_fee_recipient` (nullable — omitting or
    passing `null`/`None` asserts the signed commitment has `null`; never acts
    as a wildcard)
  - `quote_id` (optional — checked if provided; **strongly recommended on `POST /order`**
    to prevent replay of another genuine order with identical trade terms)
  - `order_id` (optional — checked if provided; **strongly recommended on `GET /order/{id}`**)
- `now`: current wall-clock time (at least millisecond precision; explicit
  nanosecond/timestamp input supported for deterministic tests).

Pre-deposit verification performs:
1. Full offline verification (Section 6).
2. `leaf.notBefore <= now <= leaf.notAfter`.
3. `now < payload.deposit_deadline` (strict `<`, exact nanosecond instant).
4. Exact match of EVERY field in `expected` against the verified `payload`.

## 8. Outer Order Response Verification (`verify_order_response*`)

Callers consuming raw HTTP JSON from `/order` **SHOULD** use the raw-JSON entry
points (`verify_order_response_json_for_deposit` /
`verify_order_response_json_historical`) rather than pre-parsing with permissive
JSON decoders (such as Go's case-insensitive `encoding/json` or JS/Python
last-wins duplicate keys). In JavaScript/TypeScript, decode raw HTTP bytes with
`new TextDecoder("utf-8", { fatal: true }).decode(await res.arrayBuffer())`
rather than `res.text()` so invalid UTF-8 bytes fail closed instead of being
replaced with `U+FFFD`.

Raw-JSON outer verification enforces:
1. Input UTF-8 byte length `<= MAX_ORDER_JSON_BYTES`, valid UTF-8 / Unicode
   scalar values (no raw or `\uD800`..`\uDFFF` unpaired UTF-16 surrogates).
2. Strict JSON object parsing:
   - Root value MUST be a JSON object (`{...}`), never an array or scalar;
     `commitment` (if present and non-null) MUST be a JSON object, never an array.
   - Duplicate keys at ANY nesting level are forbidden.
   - Trailing tokens after the root object are forbidden.
   - Value nesting depth MUST NOT exceed `MAX_JSON_NESTING_DEPTH` (`32`), where
     the root object is depth `0` and every child value (container or scalar)
     inside an object or array increments depth by `1`.
   - Every JSON number token anywhere in the document MUST convert to a finite
     IEEE-754 64-bit floating-point number (overflowing literals such as `1e400`
     or 401-digit integers are rejected uniformly).
   - **ASCII-only case-collision rejection:** any top-level key whose ASCII
     lowercase (`'A'..'Z'` mapped to `'a'..'z'`, leaving all non-ASCII code
     points unchanged) equals one of the known outer fields (`id`, `quote_id`,
     `format`, `deposit_address`, `from`, `to`, `amount_in`, `to_address`,
     `refund_address`, `integrator_fee_bps`, `integrator_fee_recipient`,
     `deposit_deadline`, `commitment`) without equaling it verbatim (e.g.
     `"DEPOSIT_ADDRESS"`) is rejected.
3. `order.commitment` MUST be present (non-null).
4. Verify `order.commitment` (Section 6 for historical reads, Section 7 with
   `expected` + `now` before depositing).
5. Assert exact equality between outer fields and verified `payload` fields:
   - `order.id == payload.order_id`
   - `order.quote_id == payload.quote_id`
   - `order.format == payload.format` (JSON string `"raw"` or `"formatted"`)
   - `order.deposit_address == payload.deposit_address`
   - `order.from == payload.from`
   - `order.to == payload.to`
   - `order.amount_in == payload.amount_in`
   - `order.to_address == payload.to_address`
   - `order.integrator_fee_bps == payload.integrator_fee_bps`
   - `order.integrator_fee_recipient == payload.integrator_fee_recipient`
   - `parse_rfc3339(order.deposit_deadline) == payload.deposit_deadline` (exact instant)
   - `order.refund_address`:
     - In **for-deposit** mode: MUST strictly equal `payload.refund_address`.
     - In **historical** mode: if `payload.refund_address` is non-null, MUST
       equal `payload.refund_address` (if `payload.refund_address` is `null`,
       outer `order.refund_address` may contain the post-deposit observed sender).
6. Downstream callers **MUST** consume payment fields (`deposit_address`,
   `amount_in`, `to_address`, `deposit_deadline`, etc.) from the returned
   verified `payload` rather than the unverified outer response.

### API Summary Matrix

| API | Signature & Chain | Current Cert Validity | Deadline (`now <`) | Caller Intent (`expected`) | Outer Cross-Check |
| --- | --- | --- | --- | --- | --- |
| `verify_order_commitment_historical` | Yes | No | No | No | No |
| `verify_order_commitment_for_deposit` | Yes | Yes | Yes | **Yes (required)** | No |
| `verify_order_response[_json]_historical` | Yes | No | No | No | Yes (post-deposit refund allowed) |
| `verify_order_response[_json]_for_deposit` | Yes | Yes | Yes | **Yes (required)** | Yes (strict refund) |
