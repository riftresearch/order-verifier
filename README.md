# Rift Order Verifier

Offline verifiers for Rift's opt-in **ML-DSA-65 (FIPS 204) + RFC 9881 X.509** order commitments (`?include_commitment=true`). See [`SPEC.md`](./SPEC.md) for the full specification.

Go, Rust, and Python delegate X.509 chain validation to their standard verifiers; TypeScript uses a minimal pure-JS DER reader.

| Language | File | Backend |
| --- | --- | --- |
| Go 1.27+ | [`go/verifier.go`](./go/verifier.go) | stdlib `crypto/x509` + `crypto/mldsa` (zero deps) |
| Rust 1.85+ | [`rust/src/lib.rs`](./rust/src/lib.rs) | `rustls-webpki` (`aws-lc-rs`, needs `cc`/`cmake`) + `rustls-pki-types` |
| Python 3.10+ | [`python/src/rift_order_verifier/__init__.py`](./python/src/rift_order_verifier/__init__.py) | `cryptography>=50,<52` (`PolicyBuilder`) |
| TypeScript | [`ts/src/index.ts`](./ts/src/index.ts) | `@noble/post-quantum` + pure-JS DER (Node ≥ 20.19, browsers, Workers) |

## Usage

1. Request `?include_commitment=true` on `POST /order`, `GET /order/{id}`, or `GET /order?deposit_tx=...` (base URL `https://api.rift.trade`).
2. Call `verify` (`Verify` in Go) with `commitment` and your `ExpectedOrderTerms`, populated from your own `POST /quote` (`format`, `from`, `to`, `amount_in`, `integrator_fee_*`) and `POST /order` (`quote_id`, `to_address`, `refund_address`) requests:
   - `quote_id` and `order_id` are **skipped** when `null`/`None`/`nil`. On `POST /order`, pass `quote_id` and leave `order_id` unset (the server generates `order_id`; do not copy the unverified `id` from the same response). On `GET /order/{id}`, pass your saved `order_id` to prevent replay.
   - `refund_address`, `integrator_fee_bps`, and `integrator_fee_recipient` require `null` in the payload when passed as `null`/`None`/`nil`. `payload.refund_address` stays the creation-time explicit `refund_address`, even if the outer order response later populates the observed deposit sender (including on delivered orders).
   - `format` must match `POST /quote` (`"formatted"` if omitted, or `"raw"`).
   - Strings must match exactly (`"0.5"` != `"0.50"`), except:
     - 42-character `0x`-prefixed EVM addresses in `to_address`, `refund_address`, and `integrator_fee_recipient` match ASCII-case-insensitively.
     - `from` and `to` (`<chain>.<asset>`) match ASCII-case-insensitively, except Base58 Solana mint addresses after `solana.`, which stay case-sensitive.
     - Use the same asset form as `format` (token-list alias vs `evm:<id>.0x…` raw address) and trim trailing zeros on formatted `quoted_amount_in` (`"0.00030"` → `"0.0003"`). `OrderPayload` retains the exact signed strings (EVM addresses are lowercase, so wrap `order.deposit_address` with `Web3.to_checksum_address` in `web3.py`).
   - `now` must be `>= 1970-01-01T00:00:00Z`. TypeScript accepts `Date` or an RFC 3339 string, and Python accepts a timezone-aware `datetime` or an RFC 3339 string (both default to current UTC time and reject numeric timestamps). Go and Rust take `time.Time` / `std::time::SystemTime` explicitly.
3. Read `deposit_address`, `quoted_amount_in`, `to_address`, and `deposit_deadline` **only** from the returned `OrderPayload` — ignore untrusted outer response fields — and check that `deposit_deadline` has not passed before sending funds (`verify` does not enforce `deposit_deadline`, so historical orders remain verifiable).

### TypeScript

```bash
npm install github:riftresearch/order-verifier#v0.3.0
```

Requires lifecycle scripts (`prepare` compiles `ts/src`); omit `--ignore-scripts` and allow the package in pnpm v10's `onlyBuiltDependencies`.

```ts
import { verify } from "@riftresearch/order-verifier";

// quoteReq = body sent to POST /quote; orderReq = { quote_id, to_address, refund_address? }
const res = await fetch("https://api.rift.trade/order?include_commitment=true", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(orderReq),
});
if (!res.ok) throw new Error(await res.text());
// fatal: true rejects invalid UTF-8 bytes so verified bytes match parsed text.
const { commitment } = JSON.parse(
  new TextDecoder("utf-8", { fatal: true }).decode(await res.arrayBuffer()),
);

const order = verify(commitment, {
  quote_id: orderReq.quote_id,
  order_id: null, // unknown on POST /order; set saved order_id on GET /order/{id}
  format: quoteReq.format ?? "formatted", // "formatted" (POST /quote default) or "raw"
  from: quoteReq.from,
  to: quoteReq.to,
  quoted_amount_in: quoteReq.amount_in,
  to_address: orderReq.to_address,
  refund_address: orderReq.refund_address ?? null,
  integrator_fee_bps: quoteReq.integrator_fee_bps ?? null,
  integrator_fee_recipient: quoteReq.integrator_fee_recipient ?? null,
});
if (BigInt(Date.now()) * 1_000_000n >= order.deposit_deadline_ns) {
  throw new Error("deposit deadline passed");
}
// send funds only to order.deposit_address
// Override root/clock (import RootCert): verify(commitment, expected, { root: RootCert.fromPem(pem), now })
```

### Go

```bash
go get github.com/riftresearch/order-verifier/go@v0.3.0
```

Requires Go 1.27+ (`GOTOOLCHAIN=auto` downloads it automatically).

```go
import (
	"cmp"
	"errors"
	"time"

	verifier "github.com/riftresearch/order-verifier/go"
)

// resp.Commitment is *verifier.OrderCommitment (nil when omitted; Verify rejects nil).
order, err := verifier.Verify(
	verifier.ProdRootCert(), // or verifier.ParseRootCert(pem)
	resp.Commitment,
	&verifier.ExpectedOrderTerms{
		QuoteID:                &orderReq.QuoteID,
		OrderID:                nil,                                 // unknown on POST /order; set saved order ID on GET /order/{id}
		Format:                 cmp.Or(quoteReq.Format, "formatted"), // "formatted" (POST /quote default) or "raw"
		From:                   quoteReq.From,
		To:                     quoteReq.To,
		QuotedAmountIn:         quoteReq.AmountIn,
		ToAddress:              orderReq.ToAddress,
		RefundAddress:          orderReq.RefundAddress,
		IntegratorFeeBps:       quoteReq.IntegratorFeeBps,
		IntegratorFeeRecipient: quoteReq.IntegratorFeeRecipient,
	},
	time.Now(),
)
if err != nil {
	return err
}
if !time.Now().Before(order.DepositDeadline) {
	return errors.New("deposit deadline passed")
}
// send funds only to order.DepositAddress
```

### Rust

```bash
cargo add --git https://github.com/riftresearch/order-verifier --tag v0.3.0 rift-order-verifier
```

```rust
use std::time::SystemTime;
use rift_order_verifier::{AmountFormat, ExpectedOrderTerms, prod_root_cert, verify};

let order = verify(
    prod_root_cert(), // or &RootCert::from_pem(pem)? (import RootCert)
    &commitment,      // &OrderCommitment
    &ExpectedOrderTerms {
        quote_id: Some(order_req.quote_id),
        order_id: None, // unknown on POST /order; set saved order_id on GET /order/{id}
        format: quote_req.format.unwrap_or(AmountFormat::Formatted), // POST /quote default or Raw
        from: quote_req.from,
        to: quote_req.to,
        quoted_amount_in: quote_req.amount_in,
        to_address: order_req.to_address,
        refund_address: order_req.refund_address,
        integrator_fee_bps: quote_req.integrator_fee_bps,
        integrator_fee_recipient: quote_req.integrator_fee_recipient,
    },
    SystemTime::now(),
)?;
if SystemTime::now() >= order.deposit_deadline {
    return Err("deposit deadline passed".into());
}
// send funds only to order.deposit_address
```

### Python

```bash
uv add "rift-order-verifier @ git+https://github.com/riftresearch/order-verifier@v0.3.0#subdirectory=python"
```

```python
import time
from rift_order_verifier import ExpectedOrderTerms, verify

order = verify(
    resp["commitment"],
    ExpectedOrderTerms(
        quote_id=order_req["quote_id"],
        order_id=None,  # unknown on POST /order; set saved order_id on GET /order/{id}
        format=quote_req.get("format", "formatted"),  # "formatted" (POST /quote default) or "raw"
        from_asset=quote_req["from"],  # renamed from `from` (Python keyword)
        to_asset=quote_req["to"],
        quoted_amount_in=quote_req["amount_in"],
        to_address=order_req["to_address"],
        refund_address=order_req.get("refund_address"),
        integrator_fee_bps=quote_req.get("integrator_fee_bps"),
        integrator_fee_recipient=quote_req.get("integrator_fee_recipient"),
    ),
)
if time.time_ns() >= order.deposit_deadline_ns:
    raise RuntimeError("deposit deadline passed")
# send funds only to order.deposit_address (wrap with Web3.to_checksum_address in web3.py)
# Override root/clock (import RootCert): verify(commitment, expected, root=RootCert.from_pem(pem), now=now)
```

## What `verify` Checks

- Input size bounds and 1–4 cert chain length.
- X.509 v3 server-auth chain to the pinned `RootCert` at `now`, `DNS:order-commitment-signer.rift.internal`, non-CA leaf, rejecting unrecognized critical extensions, ML-DSA-65 only.
- ML-DSA-65 signature over `"rift/order-commitment/v1\n" || UTF-8(payload)`.
- Strict `OrderPayload` JSON; unknown fields and trailing tokens are rejected.
- Match against `ExpectedOrderTerms` (exact, except ASCII-case-insensitive for `0x` EVM addresses and non-Solana-mint `from`/`to` assets).

## Root CA

[`certs/prod-commitment-root.pem`](./certs/prod-commitment-root.pem) is embedded in every SDK as the default trust anchor.

- **Subject / Issuer:** `CN=Rift Order Commitment Root` (`2026-01-01T00:00:00Z` – `2099-12-31T23:59:59Z`)
- **Key ID:** `81f09783d35cbf87`
- **SKI:** `6D:59:F3:CD:B5:E1:F1:7E:7B:F4:95:6F:99:A5:D5:47:56:36:4A:B8`
- **DER SHA-256:** `cb6a66c19099035a7619fe4246190a6b778ab52bcdf08672458528782c5e47c0`
- **PEM SHA-256:** `0006687e15e85a8e3151c2311bc926c3e386f79d478233093e018ae99f69f78c`
- **On-chain contract (Ethereum):** [`0xCaBA9777CCfd63E7cd3AE09Fa7FB8D44ca34FBA0`](https://etherscan.io/address/0xCaBA9777CCfd63E7cd3AE09Fa7FB8D44ca34FBA0#readContract) — call `PEM()` (`cast call 0xCaBA9777CCfd63E7cd3AE09Fa7FB8D44ca34FBA0 "PEM()(string)" --rpc-url "${ETH_RPC_URL:-https://ethereum-rpc.publicnode.com}" | jq -j .`). Deployed by Safe [`0xa2dCA0F4FF73Ce633B6A1FA448Cf5f1764106609`](https://etherscan.io/address/0xa2dCA0F4FF73Ce633B6A1FA448Cf5f1764106609) in block 26645564 ([tx](https://etherscan.io/tx/0xeac7303e3c3025e8d1fc98e442a2d90f9010a4fb7ee321975ec3060139e482f0)).

Verification is offline. Leaf certs are short-lived (24h TTL by default, rotated hourly; capped at 48h); rotating a compromised CA requires updating the pinned root. To re-verify an archived commitment, pass the time you received it as `now` (a compromised expired leaf key can backdate signatures inside its old window), or re-fetch it via `GET /order/{id}?include_commitment=true` to obtain one signed under the current leaf cert.

## Tests

[`vectors/conformance.json`](./vectors/conformance.json) contains 71 conformance vectors (including 1 live prod order). [`fuzz/run_diff_fuzz.py`](./fuzz/run_diff_fuzz.py) runs those plus 2,002 seeded, re-signed mutations against all four verifiers and checks identical output. All checks run in [CI](./.github/workflows/ci.yml):

```bash
# Rust
(cd rust && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo clippy --locked --all-targets --all-features -- -D warnings && cargo test --locked)

# TypeScript
npm ci --ignore-scripts && npm run fmt:check && npm run typecheck && npm test

# Go
(cd go && test -z "$(gofmt -l .)" && go vet ./... && go test -race -count=1 ./...)

# Python
(cd python && PYTHONPATH=src uv run --no-project --with "cryptography>=50,<52" --with "pytest==8.4.2" --with "mypy==1.20.2" --with "ruff==0.17.7" bash -c "ruff format --check . ../fuzz/run_diff_fuzz.py && ruff check . ../fuzz/run_diff_fuzz.py && pytest -q && mypy --strict src/rift_order_verifier")

# 4-way differential test
(cd rust && cargo build --locked --release --features test-helpers --bin diff-oracle --bin fuzz-gen)
(cd go && go build -o diff-oracle-bin ./cmd/diff-oracle)
uv run --no-project --with "cryptography>=50,<52" python fuzz/run_diff_fuzz.py 2000
```
