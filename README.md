# Rift Order Verifier

Offline verifiers for Rift's opt-in **ML-DSA-65 (FIPS 204) + RFC 9881 X.509** order commitments (`?include_commitment=true`). See [`SPEC.md`](./SPEC.md) for the full specification.

Go, Rust, and Python delegate X.509 chain validation to their standard verifiers; TypeScript uses a minimal pure-JS DER reader (no WASM, no WebCrypto ML-DSA-65).

| Language | File | LOC (SLOC) | Backend |
| --- | --- | ---: | --- |
| Go 1.27+ | [`go/verifier.go`](./go/verifier.go) | 201 (183) | stdlib `crypto/x509` + `crypto/mldsa` (zero deps) |
| Rust | [`rust/src/lib.rs`](./rust/src/lib.rs) | 217 (196) | `rustls-webpki` (`aws-lc-rs`) + `rustls-pki-types` |
| Python 3.10+ | [`python/src/rift_order_verifier/__init__.py`](./python/src/rift_order_verifier/__init__.py) | 283 (249) | `cryptography>=50,<52` (`PolicyBuilder`) |
| TypeScript | [`ts/src/index.ts`](./ts/src/index.ts) | 511 (472) | `@noble/post-quantum` + pure-JS DER (Node ≥ 20.19, browsers, Workers) |

## Usage

1. Request `?include_commitment=true` on `POST /order`, `GET /order/{id}`, or `GET /order?deposit_tx=...`.
2. Call `verify` (`Verify` in Go) with `commitment` and your `ExpectedOrderTerms`:
   - Pass `quote_id` on `POST /order` (and `order_id` on `GET /order/{id}`) to prevent replay.
   - Strings match byte-for-byte (`"0.5"` != `"0.50"`, exact EIP-55 case).
   - `null`/`None`/`nil` on `refund_address` or `integrator_fee_*` asserts `null`, not a wildcard.
   - `now` must be `>= 1970-01-01T00:00:00Z` (defaults to current UTC time in TS and Python).
3. Read `deposit_address`, `amount_in`, `to_address`, and `deposit_deadline` **only** from the returned `OrderPayload` — ignore untrusted outer response fields.

### TypeScript

```ts
import { verify } from "@riftresearch/order-verifier";

const res = await fetch("https://api.rift.trade/order?include_commitment=true", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(orderRequest),
});
const { commitment } = JSON.parse(
  new TextDecoder("utf-8", { fatal: true }).decode(await res.arrayBuffer()),
);

const order = verify(commitment, {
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
// Override root/clock: verify(commitment, expected, { root: RootCert.fromPem(pem), now })
```

### Go

```go
import (
	"time"
	verifier "github.com/riftresearch/order-verifier/go"
)

order, err := verifier.Verify(
	verifier.ProdRootCert(), // or verifier.ParseRootCert(pem)
	&resp.Commitment,
	&verifier.ExpectedOrderTerms{
		QuoteID:                &quoteID,
		Format:                 "raw",
		From:                   fromAsset,
		To:                     toAsset,
		AmountIn:               amountIn,
		ToAddress:              toAddress,
		RefundAddress:          refundAddress,
		IntegratorFeeBps:       integratorFeeBps,
		IntegratorFeeRecipient: integratorFeeRecipient,
	},
	time.Now().UTC(),
)
```

### Rust

```rust
use chrono::Utc;
use rift_order_verifier::{AmountFormat, ExpectedOrderTerms, prod_root_cert, verify};

let order = verify(
    prod_root_cert(), // or &RootCert::from_pem(pem)?
    &commitment,
    &ExpectedOrderTerms {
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
    },
    Utc::now(),
)?;
```

### Python

```python
from rift_order_verifier import ExpectedOrderTerms, verify

order = verify(
    resp["commitment"],
    ExpectedOrderTerms(
        quote_id=quote_id,
        format="raw",
        from_asset=from_asset,
        to_asset=to_asset,
        amount_in=amount_in,
        to_address=to_address,
        refund_address=refund_address,
        integrator_fee_bps=integrator_fee_bps,
        integrator_fee_recipient=integrator_fee_recipient,
    ),
)
# Override root/clock: verify(commitment, expected, root=RootCert.from_pem(pem), now=now)
```

## What `verify` Checks

- Input size bounds and 1–4 cert chain length.
- X.509 v3 server-auth chain to the pinned `RootCert` at `now`, `DNS:order-commitment-signer.rift.internal`, non-CA leaf, no unrecognized critical extensions, ML-DSA-65 only.
- ML-DSA-65 signature over `"rift/order-commitment/v1\n" || UTF-8(payload)`.
- Strict `OrderPayload` JSON (no unknown fields or trailing tokens).
- Exact match against `ExpectedOrderTerms`.
- `now < deposit_deadline` (strict, nanosecond precision).

## Pinned Production Root CA

[`certs/prod-commitment-root.pem`](./certs/prod-commitment-root.pem) is embedded in every SDK as the default trust anchor. Never trust a root delivered in-band.

- **Subject / Issuer:** `CN=Rift Order Commitment Root` (`2026-01-01T00:00:00Z` – `2099-12-31T23:59:59Z`)
- **Key ID:** `81f09783d35cbf87`
- **SKI:** `6D:59:F3:CD:B5:E1:F1:7E:7B:F4:95:6F:99:A5:D5:47:56:36:4A:B8`
- **DER SHA-256:** `cb6a66c19099035a7619fe4246190a6b778ab52bcdf08672458528782c5e47c0`
- **PEM SHA-256:** `0006687e15e85a8e3151c2311bc926c3e386f79d478233093e018ae99f69f78c`

Verification is offline (no CRL/OCSP). Leaf certs are short-lived (~24h, rotated hourly); rotating a compromised CA requires updating the pinned root. To re-verify an archived commitment, pass the time you received it as `now` (a compromised expired leaf key can backdate signatures inside its old window).

## Tests

[`vectors/conformance.json`](./vectors/conformance.json) contains 64 conformance vectors (including 1 expired live prod order). [`fuzz/run_diff_fuzz.py`](./fuzz/run_diff_fuzz.py) runs those plus 2,002 seeded, re-signed mutations against all four verifiers and checks identical output. All checks run in [CI](./.github/workflows/ci.yml):

```bash
# Rust
(cd rust && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo clippy --locked --all-targets --all-features -- -D warnings && cargo test --locked)

# TypeScript
(cd ts && npm ci --ignore-scripts && npm run fmt:check && npm run typecheck && npm test)

# Go
(cd go && test -z "$(gofmt -l .)" && go vet ./... && go test -race -count=1 ./...)

# Python
(cd python && PYTHONPATH=src uv run --no-project --with "cryptography>=50,<52" --with "pytest==8.4.2" --with "mypy==1.20.2" --with "ruff==0.17.7" bash -c "ruff format --check . ../fuzz/run_diff_fuzz.py && ruff check . ../fuzz/run_diff_fuzz.py && pytest -q && mypy --strict src/rift_order_verifier")

# 4-way differential test
(cd rust && cargo build --locked --release --features test-helpers --bin diff-oracle --bin fuzz-gen)
(cd go && go build -o diff-oracle-bin ./cmd/diff-oracle)
uv run --no-project --with "cryptography>=50,<52" python fuzz/run_diff_fuzz.py 2000
```
