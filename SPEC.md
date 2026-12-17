# Rift Order Commitment Verification Spec (v1)

Normative contract for all four verifiers (`rust/`, `ts/`, `go/`, `python/`).

Each verifier exposes a single `verify` (`Verify` in Go) function that takes the
`commitment` object returned by Rift's API (`?include_commitment=true`) and your
`ExpectedOrderTerms`, and returns the **verified `OrderPayload`**. Untrusted
outer HTTP order fields are ignored; callers MUST consume `deposit_address`,
`quoted_amount_in`, `to_address`, and `deposit_deadline` solely from the returned
payload. `verify` does not enforce `now < deposit_deadline` (so historical and
re-signed orders remain verifiable); callers about to broadcast a deposit MUST
check `deposit_deadline` on the returned `OrderPayload`.

## 1. Constants & Root CA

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

Root CA (`certs/prod-commitment-root.pem`, valid `2026-01-01T00:00:00Z` – `2099-12-31T23:59:59Z`):
- **Key ID:** `81f09783d35cbf87`
- **SKI:** `6D:59:F3:CD:B5:E1:F1:7E:7B:F4:95:6F:99:A5:D5:47:56:36:4A:B8`
- **DER SHA-256:** `cb6a66c19099035a7619fe4246190a6b778ab52bcdf08672458528782c5e47c0`
- **PEM SHA-256:** `0006687e15e85a8e3151c2311bc926c3e386f79d478233093e018ae99f69f78c`
- **On-chain contract (Ethereum):** `0xCaBA9777CCfd63E7cd3AE09Fa7FB8D44ca34FBA0` (`PEM()` getter; deployed by Safe `0xa2dCA0F4FF73Ce633B6A1FA448Cf5f1764106609`, block 26645564, tx `0xeac7303e3c3025e8d1fc98e442a2d90f9010a4fb7ee321975ec3060139e482f0`)

Verifiers **MUST** anchor trust to an out-of-band `RootCert` (baked in as the
default root, with a `RootCert` override for custom roots) and
**MUST NOT** trust a root delivered with an order response. Verification is offline.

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
   `"rift/order-commitment/v1\n" || UTF-8(commitment.payload)` without
   re-serializing the JSON.
3. Parse `payload` as a single JSON object, rejecting unknown fields and trailing
   tokens:
   - `version`: integer `1`
   - `format`: `"raw"` or `"formatted"`
   - `order_id`, `quote_id`, `deposit_address`, `from`, `to`, `quoted_amount_in`,
     `to_address`: non-empty strings
   - `refund_address`: optional `null` or string (always the creation-time
     explicit `refund_address`, even if the outer order response later fills in
     an observed deposit sender)
   - `integrator_fee_bps`: optional `null` or integer in `0..=65535`
   - `integrator_fee_recipient`: optional `null` or string
   - `deposit_deadline`, `signed_at`: RFC 3339 timestamps; leap second `:60` is rejected
4. Assert exact string equality and exact integer equality against
   `ExpectedOrderTerms`, except two ASCII-case-insensitive rules (the
   returned `OrderPayload` retains the exact signed strings from `payload`):
   - `to_address`, `refund_address`, and `integrator_fee_recipient` match
     ASCII-case-insensitively when both strings are 42-character `0x`-prefixed
     EVM hex addresses (`^0x[0-9a-fA-F]{40}$`).
   - `from` and `to` (`<chain>.<asset>`, split on the first `.`) match
     ASCII-case-insensitively, except when `<chain>` is `solana`
     (ASCII-case-insensitive) and either `<asset>` matches a Base58 Solana mint
     (`^[1-9A-HJ-NP-Za-km-z]{32,44}$`), in which case `<asset>` must match
     strictly. Strings without `.` must match strictly.
   `quote_id` and `order_id` are skipped when `null`/`None`/`nil`;
   `null`/`None`/`nil` on `refund_address`, `integrator_fee_bps`, and
   `integrator_fee_recipient` requires `null` in the payload rather than
   skipping the check.

## 4. Parity

All four implementations **MUST** accept every commitment `tee-router` can issue
(returning identical payload fields and nanosecond timestamps) and **MUST**
reject every input lacking genuine CA + TEE signatures, every wrong/expired
cert, wrong SAN, and mismatched `ExpectedOrderTerms`.
Minor syntactic differences on malformed PEM/base64, non-canonical DER, or
genuinely signed inputs outside the issuer profile are governed by each
language's standard X.509/PEM/JSON library (for example, `rustls-webpki` treats
the pinned `TrustAnchor` without checking root `pathLenConstraint` or validity
dates and ignores intermediate `KeyUsage` outside CRL verification, whereas Go,
Python, and TypeScript check them).
