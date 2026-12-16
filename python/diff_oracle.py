from __future__ import annotations

import json
import sys
from typing import Any

from rift_order_verifier import (
    CommitmentRootCert,
    ExpectedOrderTerms,
    format_nanos_as_rfc3339,
    verify_order_commitment_for_deposit,
    verify_order_commitment_historical,
    verify_order_response_for_deposit,
    verify_order_response_historical,
    verify_order_response_json_for_deposit,
    verify_order_response_json_historical,
)


def parse_expected_terms(raw: dict[str, Any] | None) -> ExpectedOrderTerms:
    if not isinstance(raw, dict):
        raise ValueError("missing expected_terms")
    return ExpectedOrderTerms(
        quote_id=raw.get("quote_id"),
        order_id=raw.get("order_id"),
        format=raw["format"],
        from_asset=raw["from"],
        to_asset=raw["to"],
        amount_in=raw["amount_in"],
        to_address=raw["to_address"],
        refund_address=raw.get("refund_address"),
        integrator_fee_bps=raw.get("integrator_fee_bps"),
        integrator_fee_recipient=raw.get("integrator_fee_recipient"),
    )


def eval_one(req: dict[str, Any]) -> dict[str, Any]:
    try:
        root = CommitmentRootCert.from_pem(req["root_cert_pem"])
        mode = req["mode"]
        if mode == "root_cert":
            return {
                "valid": True,
                "verified_root": {
                    "root_key_id": root.key_id,
                    "der_sha256": root.der_sha256,
                    "ski": root.ski_hex,
                    "not_before": format_nanos_as_rfc3339(root.not_before_sec * 1_000_000_000),
                    "not_after": format_nanos_as_rfc3339(root.not_after_sec * 1_000_000_000),
                },
            }
        if mode == "commitment_historical":
            v = verify_order_commitment_historical(root, req["commitment"])
        elif mode == "commitment_for_deposit":
            expected = parse_expected_terms(req.get("expected_terms"))
            v = verify_order_commitment_for_deposit(root, req["commitment"], expected, req["now"])
        elif mode == "order_response_historical":
            v = verify_order_response_historical(req["order_response"], root)
        elif mode == "order_response_for_deposit":
            expected = parse_expected_terms(req.get("expected_terms"))
            v = verify_order_response_for_deposit(req["order_response"], expected, root, req["now"])
        elif mode == "order_response_json_historical":
            v = verify_order_response_json_historical(req["order_response_json"], root)
        elif mode == "order_response_json_for_deposit":
            expected = parse_expected_terms(req.get("expected_terms"))
            v = verify_order_response_json_for_deposit(
                req["order_response_json"], expected, root, req["now"]
            )
        else:
            return {"valid": False, "error": f"unknown mode {mode}"}

        p = v.payload
        return {
            "valid": True,
            "verified": {
                "version": p.version,
                "root_key_id": root.key_id,
                "signer_key_id": v.cert.signer_key_id,
                "signer_public_key_sha256": v.cert.signer_public_key_sha256,
                "san_dns": v.cert.san_dns,
                "not_before": format_nanos_as_rfc3339(v.cert.not_before_sec * 1_000_000_000),
                "not_after": format_nanos_as_rfc3339(v.cert.not_after_sec * 1_000_000_000),
                "order_id": p.order_id,
                "quote_id": p.quote_id,
                "format": p.format,
                "deposit_address": p.deposit_address,
                "from": p.from_asset,
                "to": p.to_asset,
                "amount_in": p.amount_in,
                "to_address": p.to_address,
                "refund_address": p.refund_address,
                "integrator_fee_bps": p.integrator_fee_bps,
                "integrator_fee_recipient": p.integrator_fee_recipient,
                "deposit_deadline": p.deposit_deadline,
                "deposit_deadline_ns": str(p.deposit_deadline_ns),
                "signed_at": p.signed_at,
                "signed_at_ns": str(p.signed_at_ns),
            },
        }
    except Exception as exc:
        return {"valid": False, "error": str(exc)}


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            resp = eval_one(req)
        except Exception as exc:
            resp = {"valid": False, "error": f"invalid oracle json: {exc}"}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
