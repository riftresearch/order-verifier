from __future__ import annotations

import datetime
import json
import sys
from typing import Any

from rift_order_verifier import (
    ExpectedOrderTerms,
    RootCert,
    verify,
)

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


def eval_one(req: dict[str, Any]) -> dict[str, Any]:
    try:
        root = RootCert.from_pem(req["root_cert_pem"])
        mode = req["mode"]
        if mode == "root_cert":
            return {"valid": True}
        if mode != "verify":
            return {"valid": False, "error": f"unknown mode {mode}"}
        raw = req["expected_terms"]
        exp = ExpectedOrderTerms(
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
        p = verify(req["commitment"], exp, root=root, now=req["now"])
        return {
            "valid": True,
            "verified": {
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
            },
        }
    except Exception as exc:  # noqa: BLE001
        return {"valid": False, "error": str(exc)}


for line in sys.stdin:
    if line.strip():
        sys.stdout.write(json.dumps(eval_one(json.loads(line))) + "\n")
        sys.stdout.flush()
