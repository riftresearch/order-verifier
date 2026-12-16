# Rift Order Commitment Verification Spec (v1)

Normative contract for all four verifiers (`rust/`, `ts/`, `go/`, `python/`).

Each verifier exposes a single `verify` (`Verify` in Go) function that takes the
`commitment` object returned by Rift's API (`?include_commitment=true`) and your
`ExpectedOrderTerms`, and returns the **verified `OrderPayload`**. Untrusted
outer HTTP order fields are never read — callers MUST consume `deposit_address`,
`amount_in`, `to_address`, and `deposit_deadline` solely from the returned
payload.

## 1. Constants & Pinned Production Root CA

| Parameter | Value |
| --- | --- |
| `algorithm` | `"ml-dsa-65"` (NIST FIPS 204 pure mode, `ctx = ""`) |
| RFC 9881 OID | `2.16.840.1.101.3.4.3.18` (`parameters` absent) |
| Raw public key / signature | `1,952` / `3,309` bytes |
| Domain prefix | `"rift/order-commitment/v1\n"` (25 ASCII bytes) |
| Leaf SAN DNS | `"order-commitment-signer.rift.internal"` |
| `version` | `1` |
| Max chain length | `4` certs (leaf-first, excluding Root CA) |
| Size bounds (UTF-8 bytes) | chain PEM `128 KiB`, cert DER `16 KiB`, payload `16 KiB`, sig base64 `8 KiB` |

Pinned production Root CA (`certs/prod-commitment-root.pem`, valid `2026-01-01` – `2099-12-31`):
- **Key ID:** `81f09783d35cbf87`
- **SKI:** `6D:59:F3:CD:B5:E1:F1:7E:7B:F4:95:6F:99:A5:D5:47:56:36:4A:B8`
- **DER SHA-256:** `cb6a66c19099035a7619fe4246190a6b778ab52bcdf08672458528782c5e47c0`
- **PEM SHA-256:** `0006687e15e85a8e3151c2311bc926c3e386f79d478233093e018ae99f69f78c`

Verifiers **MUST** anchor trust to an out-of-band `RootCert` (baked in as the
default production root, with a `RootCert` override for custom roots) and
**NEVER** trust a root delivered with an order response. Verification is offline
(no CRL/OCSP).

## 2. X.509 Certificate Chain Verification

To avoid custom X.509 logic, Rust, Go, and Python delegate PEM parsing and full
X.509 path verification directly to their standard chain verifiers (with
TypeScript using a minimal pure-JS DER reader and `@noble/post-quantum` so it
runs without requiring WebCrypto ML-DSA-65):

- **Rust:** `rustls-webpki` (`EndEntityCert::verify_for_usage(&[ML_DSA_65], ..., KeyUsage::server_auth())` + `verify_is_valid_for_subject_name`) + `rustls-pki-types` PEM.
- **Go 1.27+:** stdlib `crypto/x509` `leaf.Verify` (`ExtKeyUsageServerAuth`, `DNSName`) + `encoding/pem`.
- **Python:** PyCA `cryptography` `PolicyBuilder().store(...).time(now).build_server_verifier(DNSName(...)).verify(...)` + `load_pem_x509_certificates`.
- **TypeScript:** minimal DER/X.509 v3 chain verifier + `@noble/post-quantum/ml-dsa.js`.

Every verifier enforces:
1. Size bounds and certificate count (`1` cert for `RootCert`, `1..=4` for `certificate_chain`, leaf at index `0`).
2. Standard X.509 v3 server-auth path validation against the pinned `RootCert` at `now` (1-second X.509 precision; callers **MUST** supply `now` at or after the Unix epoch `1970-01-01T00:00:00Z`, and Rust and Go reject earlier timestamps directly), including `DNSName == "order-commitment-signer.rift.internal"`, non-CA leaf, `BasicConstraints` / `pathLenConstraint` on intermediates, and rejecting unrecognized critical extensions.
3. Every verified certificate and signature in the chain (up to the pinned root) uses **ML-DSA-65** (`2.16.840.1.101.3.4.3.18`) only.

## 3. Payload Signature, Schema & Caller Intent

1. Check `algorithm == "ml-dsa-65"`. In UTF-16 runtimes (TypeScript), reject
   unpaired surrogates (`payload.isWellFormed()`) before UTF-8 encoding so the
   verified bytes match the parsed string.
2. Base64-decode `signature` (`3,309` bytes) and verify ML-DSA-65 pure mode
   (`ctx = ""`) under the verified leaf public key over the exact raw bytes
   `"rift/order-commitment/v1\n" || UTF-8(commitment.payload)` (never
   re-serialized JSON).
3. Parse `payload` as a single JSON object (no unknown fields, no trailing
   tokens):
   - `version`: integer `1`
   - `format`: `"raw"` or `"formatted"`
   - `order_id`, `quote_id`, `deposit_address`, `from`, `to`, `amount_in`,
     `to_address`: non-empty strings
   - `refund_address`: optional `null` or string
   - `integrator_fee_bps`: optional `null` or integer in `0..=65535`
   - `integrator_fee_recipient`: optional `null` or string
   - `deposit_deadline`, `signed_at`: RFC 3339 timestamps (no leap second `:60`)
4. Assert exact byte-for-byte string / exact integer equality against
   `ExpectedOrderTerms` (`quote_id` and `order_id` checked when non-null;
   `null`/`None`/`nil` on `refund_address`, `integrator_fee_bps`, and
   `integrator_fee_recipient` asserts `null` — never wildcard).
5. Assert `now < payload.deposit_deadline` (strict `<`, exact nanosecond
   instant).

## 4. Parity

All four implementations **MUST** accept every commitment `tee-router` can issue
(returning identical payload fields and nanosecond timestamps) and **MUST**
reject every input lacking genuine CA + TEE signatures, every wrong/expired
cert, wrong SAN, mismatched `ExpectedOrderTerms`, and expired `deposit_deadline`.
Minor syntactic differences on malformed PEM/base64, non-canonical DER, or
genuinely signed inputs outside the issuer profile are governed by each
language's standard X.509/PEM/JSON library (for example, `rustls-webpki` treats
the pinned `TrustAnchor` without checking root `pathLenConstraint` or validity
dates and ignores intermediate `KeyUsage` outside CRL verification, whereas Go,
Python, and TypeScript check them).
