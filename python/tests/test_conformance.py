from __future__ import annotations

import datetime
import json
import pathlib
from typing import Any

import pytest
from cryptography import x509
from cryptography.x509.verification import PolicyBuilder, Store

from rift_order_verifier import (
    PROD_ROOT_CERT_PEM,
    ExpectedOrderTerms,
    RootCert,
    VerificationError,
    prod_root_cert,
    verify,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SUITE = json.loads((REPO_ROOT / "vectors" / "conformance.json").read_text("utf-8"))
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def _fmt_ns(ns: int) -> str:
    secs, rem = divmod(ns, 1_000_000_000)
    dt = _EPOCH + datetime.timedelta(seconds=secs)
    base = (
        f"{dt.year:04d}-{dt.month:02d}-{dt.day:02d}T{dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}"
    )
    if rem == 0:
        return base + "Z"
    frac = f"{rem:09d}"
    n = len(frac.rstrip("0"))
    return f"{base}.{frac[: 3 if n <= 3 else (6 if n <= 6 else 9)]}Z"


def _fmt(dt: datetime.datetime) -> str:
    d = dt.astimezone(datetime.timezone.utc) - _EPOCH
    return _fmt_ns((d.days * 86400 + d.seconds) * 1_000_000_000)


def _exp(raw: dict[str, Any]) -> ExpectedOrderTerms:
    return ExpectedOrderTerms(
        quote_id=raw.get("quote_id"),
        order_id=raw.get("order_id"),
        format=raw["format"],
        from_asset=raw["from"],
        to_asset=raw["to"],
        quoted_amount_in=raw["quoted_amount_in"],
        to_address=raw["to_address"],
        refund_address=raw.get("refund_address"),
        integrator_fee_bps=raw.get("integrator_fee_bps"),
        integrator_fee_recipient=raw.get("integrator_fee_recipient"),
    )


def test_prod_root_and_live_order_policy_builder() -> None:
    assert PROD_ROOT_CERT_PEM == (REPO_ROOT / "certs" / "prod-commitment-root.pem").read_text(
        "utf-8"
    )
    assert prod_root_cert() is not None
    order = json.loads((REPO_ROOT / "vectors" / "prod-live-order.json").read_text("utf-8"))
    for bad_bps in (True, 1.0):
        with pytest.raises(VerificationError):
            verify(
                order["commitment"],
                ExpectedOrderTerms(
                    "raw",
                    "a",
                    "b",
                    "1",
                    "c",
                    integrator_fee_bps=bad_bps,  # type: ignore[arg-type]
                ),
                now="2026-12-16T02:43:00Z",
            )
    root_x = x509.load_pem_x509_certificate(PROD_ROOT_CERT_PEM.encode())
    certs = x509.load_pem_x509_certificates(order["commitment"]["certificate_chain"].encode())
    PolicyBuilder().store(Store([root_x])).time(
        certs[0].not_valid_before_utc
    ).build_client_verifier().verify(certs[0], certs[1:])


@pytest.mark.parametrize("v", SUITE["vectors"], ids=lambda v: v["id"])
def test_conformance_vector(v: dict[str, Any]) -> None:
    if v["mode"] == "root_cert":
        if v["expect_valid"]:
            RootCert.from_pem(v["root_cert_pem"])
        else:
            with pytest.raises(VerificationError):
                RootCert.from_pem(v["root_cert_pem"])
        return
    assert v["mode"] == "verify"
    root = RootCert.from_pem(v["root_cert_pem"])

    if not v["expect_valid"]:
        with pytest.raises(VerificationError) as exc_info:
            verify(v["commitment"], _exp(v["expected_terms"]), root=root, now=v["now"])
        if v.get("expect_error"):
            assert str(exc_info.value) == v["expect_error"]
        return
    p = verify(v["commitment"], _exp(v["expected_terms"]), root=root, now=v["now"])
    if v["id"] == "valid_live_prod_order":
        for bad_now in (1_797_388_980_000_000_000, datetime.datetime(2026, 12, 16, 2, 43)):
            with pytest.raises(VerificationError):
                verify(
                    v["commitment"],
                    _exp(v["expected_terms"]),
                    root=root,
                    now=bad_now,  # type: ignore[arg-type]
                )
    if v.get("expected") is not None:
        assert {
            "version": p.version,
            "order_id": p.order_id,
            "quote_id": p.quote_id,
            "format": p.format,
            "deposit_address": p.deposit_address,
            "from": p.from_asset,
            "to": p.to_asset,
            "quoted_amount_in": p.quoted_amount_in,
            "to_address": p.to_address,
            "refund_address": p.refund_address,
            "integrator_fee_bps": p.integrator_fee_bps,
            "integrator_fee_recipient": p.integrator_fee_recipient,
            "deposit_deadline": _fmt_ns(p.deposit_deadline_ns),
            "deposit_deadline_ns": str(p.deposit_deadline_ns),
            "signed_at": _fmt_ns(p.signed_at_ns),
            "signed_at_ns": str(p.signed_at_ns),
        } == v["expected"]
