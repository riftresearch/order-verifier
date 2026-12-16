# Rift Order Verifier

Offline cryptographic verifiers for Rift's opt-in **ML-DSA-65 (NIST FIPS 204) +
RFC 9881 X.509** order commitments (`?include_commitment=true`).

Four small, readable, idiomatic native implementations sharing one normative
specification ([`SPEC.md`](./SPEC.md)), **143 Wycheproof-style conformance
vectors** ([`vectors/conformance.json`](./vectors/conformance.json)), and a
**4-way cross-language differential fuzzer** ([`fuzz/run_diff_fuzz.py`](./fuzz/run_diff_fuzz.py))
exercising 2,000+ conformance and structure-aware adversarial cases with 100%
agreement across four independent FIPS 204 ML-DSA-65 cryptographic backends:

- **Rust** — `aws-lc-rs` (BoringSSL / AWS-LC)
- **TypeScript** — `@noble/post-quantum` (pure JS, zero Node built-ins; runs in browsers, Node, Bun, Deno, Cloudflare Workers)
- **Go 1.27+** — stdlib `crypto/mldsa` only (zero third-party dependencies)
- **Python** — PyCA `cryptography>=50,<52` (`MLDSA65PublicKey`, OpenSSL)

## Pinned Production Root CA

The canonical out-of-band production Root CA certificate is checked into
[`certs/prod-commitment-root.pem`](./certs/prod-commitment-root.pem) and baked
into every SDK as the default trust anchor:

- **Subject / Issuer:** `CN=Rift Order Commitment Root`
- **Validity:** `2026-01-01T00:00:00Z` through `2099-12-31T23:59:59Z`
- **Key ID:** `81f09783d35cbf87`
- **Subject Key Identifier (SKI):** `6D:59:F3:CD:B5:E1:F1:7E:7B:F4:95:6F:99:A5:D5:47:56:36:4A:B8`
- **DER SHA-256:** `cb6a66c19099035a7619fe4246190a6b778ab52bcdf08672458528782c5e47c0`
- **PEM SHA-256:** `0006687e15e85a8e3151c2311bc926c3e386f79d478233093e018ae99f69f78c`

> **Root CA Pinning, Revocation & Freshness:**
> - Verifiers MUST obtain the Root CA certificate out of band (baked into this
>   package or pinned in deployment config) and MUST NEVER trust a root
>   certificate delivered in-band with an order response.
> - Verification is strictly offline with no CRL/OCSP revocation path; leaf
>   delegation certificates are short-lived (`<= 48h`). Rotating a compromised
>   CA requires updating the pinned Root CA certificate / package version.
> - Historical APIs (`*_historical`) verify signatures inside the leaf's past
>   validity window without checking wall-clock time; a compromised expired leaf
>   key could mint historical-looking commitments for its old validity window.
>   Never use `*_historical` to authorize a new deposit.

## Pre-Deposit Quickstarts (Recommended)

Always:
1. Request `?include_commitment=true` on `POST /order`, `GET /order/{id}`, or
   `GET /order?deposit_tx=...`.
2. Pass the **raw HTTP response body** (`verify_order_response_json_for_deposit`)
   together with your **intended trade parameters** (`ExpectedOrderTerms`).
   Always supply `quote_id` on `POST /order` (and `order_id` on `GET /order/{id}`)
   so a MITM cannot replay a different genuinely signed order with identical
   terms. Note that `amount_in` and addresses are matched as exact strings (e.g.
   `"0.5"` != `"0.50"`, EIP-55 casing must match verbatim), and omitting or
   passing `null`/`None` for `refund_address` or `integrator_fee_*` asserts
   `null` (never wildcard).
3. Consume `deposit_address`, `amount_in`, `to_address`, and `deposit_deadline`
   exclusively from the **returned verified `payload`**.

### TypeScript (Node, Browser, Bun, Deno, Workers — pure JS, no WASM)

Decode raw HTTP bytes with `fatal: true` so invalid UTF-8 fails closed instead
of silently converting to `U+FFFD`:

```ts
import { verifyOrderResponseJsonForDeposit } from "@riftresearch/order-verifier";

const res = await fetch("https://api.rift.trade/order?include_commitment=true", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(orderRequest),
});
const rawJson = new TextDecoder("utf-8", { fatal: true }).decode(await res.arrayBuffer());

const { payload } = verifyOrderResponseJsonForDeposit(rawJson, {
  quote_id: orderRequest.quote_id,
  format: orderRequest.format,
  from: orderRequest.from,
  to: orderRequest.to,
  amount_in: orderRequest.amount_in,
  to_address: orderRequest.to_address,
  refund_address: orderRequest.refund_address ?? null,
  integrator_fee_bps: orderRequest.integrator_fee_bps ?? null,
  integrator_fee_recipient: orderRequest.integrator_fee_recipient ?? null,
});
// Safe to broadcast: use payload.deposit_address & payload.amount_in
```

### Go (Go 1.27+ stdlib only — zero third-party dependencies)

```go
import (
	"time"
	verifier "github.com/riftresearch/order-verifier/go"
)

verified, err := verifier.VerifyOrderResponseJSONForDeposit(
	verifier.ProdRootCert(),
	rawResponseBodyBytes,
	&verifier.ExpectedOrderTerms{
		QuoteID:                &quoteID,
		Format:                 "raw",
		From:                   fromAsset,
		To:                     toAsset,
		AmountIn:               amountIn,
		ToAddress:              toAddress,
		RefundAddress:          refundAddress,          // nil asserts commitment has null
		IntegratorFeeBps:       integratorFeeBps,       // nil asserts commitment has null
		IntegratorFeeRecipient: integratorFeeRecipient, // nil asserts commitment has null
	},
	time.Now().UTC(),
)
if err != nil {
	return err
}
// Safe to broadcast: use verified.Payload.DepositAddress & verified.Payload.AmountIn
```

### Rust

```rust
use chrono::Utc;
use rift_order_verifier::{
    AmountFormat, ExpectedOrderTerms, prod_root_cert, verify_order_response_json_for_deposit,
};

let expected = ExpectedOrderTerms {
    quote_id: Some(quote_id),
    order_id: None,
    format: AmountFormat::Raw,
    from: from_asset,
    to: to_asset,
    amount_in,
    to_address,
    refund_address,
    integrator_fee_bps,
    integrator_fee_recipient,
};

let verified = verify_order_response_json_for_deposit(
    prod_root_cert(),
    &raw_response_body,
    &expected,
    Utc::now(),
)?;
// Safe to broadcast: use verified.payload.deposit_address & verified.payload.amount_in
```

### Python (`cryptography>=50,<52`)

```python
from rift_order_verifier import (
    ExpectedOrderTerms,
    verify_order_response_json_for_deposit,
)

expected = ExpectedOrderTerms(
    quote_id=quote_id,
    format="raw",
    from_asset=from_asset,
    to_asset=to_asset,
    amount_in=amount_in,
    to_address=to_address,
    refund_address=refund_address,
    integrator_fee_bps=integrator_fee_bps,
    integrator_fee_recipient=integrator_fee_recipient,
)

verified = verify_order_response_json_for_deposit(raw_response_bytes, expected)
# Safe to broadcast: use verified.payload.deposit_address & verified.payload.amount_in
```

## API Summary Matrix

| API | Signature & Chain | Current Cert Validity | Deadline (`now <`) | Caller Intent (`expected`) | Outer Cross-Check |
| --- | --- | --- | --- | --- | --- |
| `verify_order_commitment_historical` | Yes | No | No | No | No |
| `verify_order_commitment_for_deposit` | Yes | Yes | Yes | **Yes (required)** | No |
| `verify_order_response[_json]_historical` | Yes | No | No | No | Yes (post-deposit refund allowed) |
| `verify_order_response[_json]_for_deposit` | Yes | Yes | Yes | **Yes (required)** | Yes (strict refund) |

## Running Tests & 4-Way Differential Fuzzer

```bash
# Rust (without and with test-helpers)
(cd rust && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo clippy --locked --all-targets --all-features -- -D warnings && cargo test --locked)

# TypeScript
(cd ts && npm ci --ignore-scripts && npm run typecheck && npm test)

# Go 1.27+
(cd go && go vet ./... && go test -race -count=1 ./...)

# Python
(cd python && PYTHONPATH=src uv run --with "cryptography>=50,<52" --with "pytest>=8,<9" --with "mypy>=1.14,<2" bash -c "pytest -q && mypy --strict src/rift_order_verifier")

# 4-way cross-language differential fuzzer (143 conformance vectors + 2,000+ adversarial cases)
(cd rust && cargo build --locked --release --features test-helpers --bin diff-oracle --bin fuzz-gen)
(cd go && go build -o diff-oracle-bin ./cmd/diff-oracle)
uv run --with "cryptography>=50,<52" python fuzz/run_diff_fuzz.py 2000
```
