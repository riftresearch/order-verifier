from __future__ import annotations

import datetime
import hashlib
import json
import pathlib
from typing import Any

import pytest
from cryptography import x509
from cryptography.x509.verification import PolicyBuilder, Store

from rift_order_verifier import (
    PROD_COMMITMENT_ROOT_CERT_PEM,
    CommitmentRootCert,
    CommitmentVerificationError,
    ExpectedOrderTerms,
    format_nanos_as_rfc3339,
    parse_rfc3339_to_nanos,
    prod_root_cert,
    verify_order_commitment_for_deposit,
    verify_order_commitment_historical,
    verify_order_response_for_deposit,
    verify_order_response_historical,
    verify_order_response_json_for_deposit,
    verify_order_response_json_historical,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SUITE = json.loads((REPO_ROOT / "vectors" / "conformance.json").read_text(encoding="utf-8"))


def _build_expected_terms(raw: dict[str, Any]) -> ExpectedOrderTerms:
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


def test_prod_root_cert_matches_canonical_and_fingerprints() -> None:
    canonical = (REPO_ROOT / "certs" / "prod-commitment-root.pem").read_text(encoding="utf-8")
    assert PROD_COMMITMENT_ROOT_CERT_PEM == canonical
    assert (
        hashlib.sha256(PROD_COMMITMENT_ROOT_CERT_PEM.encode("utf-8")).hexdigest()
        == "0006687e15e85a8e3151c2311bc926c3e386f79d478233093e018ae99f69f78c"
    )
    root = prod_root_cert()
    assert root.key_id == "81f09783d35cbf87"
    assert root.ski_hex == "6d59f3cdb5e1f17e7bf4956f99a5d54756364ab8"
    assert root.der_sha256 == "cb6a66c19099035a7619fe4246190a6b778ab52bcdf08672458528782c5e47c0"


def test_root_cert_constructor_protected_and_immutable() -> None:
    with pytest.raises(CommitmentVerificationError):
        CommitmentRootCert()
    root = prod_root_cert()
    with pytest.raises(AttributeError):
        root.key_id = "deadbeef"  # type: ignore[misc]


def test_rfc3339_extreme_dates_roundtrip() -> None:
    for ts in (
        "0001-01-01T00:00:00Z",
        "1970-01-01T00:00:00Z",
        "2000-02-29T23:59:59.123456789Z",
        "9999-12-31T23:59:59.999999999Z",
    ):
        ns = parse_rfc3339_to_nanos(ts)
        assert format_nanos_as_rfc3339(ns) == ts
    with pytest.raises(CommitmentVerificationError):
        parse_rfc3339_to_nanos("0001-01-01T00:00:00+01:00")
    with pytest.raises(CommitmentVerificationError):
        parse_rfc3339_to_nanos("9999-12-31T23:59:59-01:00")


def test_prod_live_order_cross_verified_with_pyca_policy_builder() -> None:
    raw = (REPO_ROOT / "vectors" / "prod-live-order.json").read_text(encoding="utf-8")
    verified = verify_order_response_json_historical(raw)
    order = json.loads(raw)
    root_x509 = x509.load_pem_x509_certificate(PROD_COMMITMENT_ROOT_CERT_PEM.encode("utf-8"))
    certs = x509.load_pem_x509_certificates(
        order["commitment"]["certificate_chain"].encode("utf-8")
    )
    signed_at_dt = datetime.datetime.fromtimestamp(
        verified.payload.signed_at_ns // 1_000_000_000, tz=datetime.timezone.utc
    )
    PolicyBuilder().store(Store([root_x509])).time(signed_at_dt).build_client_verifier().verify(
        certs[0], certs[1:]
    )


@pytest.mark.parametrize("v", SUITE["vectors"], ids=lambda v: v["id"])
def test_conformance_vector(v: dict[str, Any]) -> None:
    mode = v["mode"]
    if mode == "root_cert":
        if v["expect_valid"]:
            root = CommitmentRootCert.from_pem(v["root_cert_pem"])
            exp_root = v["expected_root"]
            assert root.key_id == exp_root["root_key_id"]
            assert root.der_sha256 == exp_root["der_sha256"]
            assert root.ski_hex == exp_root["ski"]
            assert format_nanos_as_rfc3339(root.not_before_sec * 1_000_000_000) == exp_root["not_before"]
            assert format_nanos_as_rfc3339(root.not_after_sec * 1_000_000_000) == exp_root["not_after"]
        else:
            with pytest.raises(CommitmentVerificationError):
                CommitmentRootCert.from_pem(v["root_cert_pem"])
        return

    root = CommitmentRootCert.from_pem(v["root_cert_pem"])

    def run():
        if mode == "commitment_historical":
            return verify_order_commitment_historical(root, v["commitment"])
        if mode == "commitment_for_deposit":
            return verify_order_commitment_for_deposit(
                root, v["commitment"], _build_expected_terms(v["expected_terms"]), v["now"]
            )
        if mode == "order_response_historical":
            return verify_order_response_historical(v["order_response"], root)
        if mode == "order_response_for_deposit":
            return verify_order_response_for_deposit(
                v["order_response"], _build_expected_terms(v["expected_terms"]), root, v["now"]
            )
        if mode == "order_response_json_historical":
            return verify_order_response_json_historical(v["order_response_json"], root)
        if mode == "order_response_json_for_deposit":
            return verify_order_response_json_for_deposit(
                v["order_response_json"], _build_expected_terms(v["expected_terms"]), root, v["now"]
            )
        raise AssertionError(f"unknown mode {mode}")

    if not v["expect_valid"]:
        with pytest.raises(CommitmentVerificationError):
            run()
        return

    verified = run()
    exp = v["expected"]
    assert verified.payload.version == exp["version"]
    assert root.key_id == exp["root_key_id"]
    assert verified.cert.signer_key_id == exp["signer_key_id"]
    assert verified.cert.signer_public_key_sha256 == exp["signer_public_key_sha256"]
    assert verified.cert.san_dns == exp["san_dns"]
    assert format_nanos_as_rfc3339(verified.cert.not_before_sec * 1_000_000_000) == exp["not_before"]
    assert format_nanos_as_rfc3339(verified.cert.not_after_sec * 1_000_000_000) == exp["not_after"]
    p = verified.payload
    assert p.order_id == exp["order_id"]
    assert p.quote_id == exp["quote_id"]
    assert p.format == exp["format"]
    assert p.deposit_address == exp["deposit_address"]
    assert p.from_asset == exp["from"]
    assert p.to_asset == exp["to"]
    assert p.amount_in == exp["amount_in"]
    assert p.to_address == exp["to_address"]
    assert p.refund_address == exp["refund_address"]
    assert p.integrator_fee_bps == exp["integrator_fee_bps"]
    assert p.integrator_fee_recipient == exp["integrator_fee_recipient"]
    assert p.deposit_deadline == exp["deposit_deadline"]
    assert str(p.deposit_deadline_ns) == exp["deposit_deadline_ns"]
    assert p.signed_at == exp["signed_at"]
    assert str(p.signed_at_ns) == exp["signed_at_ns"]
