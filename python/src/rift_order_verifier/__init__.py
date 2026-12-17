"""Offline verifier for Rift ML-DSA-65 (FIPS 204) + RFC 9881 X.509 order commitments (SPEC.md)."""

from __future__ import annotations

import base64
import datetime
import functools
import importlib.resources
import json
import re
from dataclasses import dataclass
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.verification import PolicyBuilder, Store

ALGORITHM = "ml-dsa-65"
SIGNER_SAN_DNS = "order-commitment-signer.rift.internal"
DOMAIN_PREFIX = b"rift/order-commitment/v1\n"
ML_DSA_65_OID = "2.16.840.1.101.3.4.3.18"
MAX_CHAIN_LEN = 4
MAX_CHAIN_PEM_BYTES = 128 * 1024
MAX_CERT_DER_BYTES = 16 * 1024
MAX_PAYLOAD_BYTES = 16 * 1024
MAX_SIG_B64_BYTES = 8 * 1024
PROD_ROOT_CERT_PEM = (
    importlib.resources.files(__package__).joinpath("prod-commitment-root.pem").read_text("utf-8")
)

_RFC3339_RE = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,9}))?([Zz]|([+-])([0-9]{2}):([0-9]{2}))",
    re.ASCII,
)
_EVM_ADDR_RE = re.compile(r"0x[0-9a-fA-F]{40}", re.ASCII)
_SOL_MINT_RE = re.compile(r"[1-9A-HJ-NP-Za-km-z]{32,44}", re.ASCII)
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_ASSET_FIELDS = frozenset({"from", "to"})
_ADDR_FIELDS = frozenset({"to_address", "refund_address", "integrator_fee_recipient"})
_REQ_KEYS = (
    "order_id",
    "quote_id",
    "format",
    "deposit_address",
    "from",
    "to",
    "quoted_amount_in",
    "to_address",
    "deposit_deadline",
    "signed_at",
)
_PAYLOAD_KEYS = frozenset(
    (*_REQ_KEYS, "version", "refund_address", "integrator_fee_bps", "integrator_fee_recipient")
)
_TERM_FIELDS = (
    ("format", "format"),
    ("from_asset", "from"),
    ("to_asset", "to"),
    ("quoted_amount_in", "quoted_amount_in"),
    ("to_address", "to_address"),
    ("refund_address", "refund_address"),
    ("integrator_fee_bps", "integrator_fee_bps"),
    ("integrator_fee_recipient", "integrator_fee_recipient"),
)
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


class VerificationError(ValueError):
    """Raised when any commitment verification check fails."""


@dataclass(frozen=True, slots=True)
class RootCert:
    _store: Store

    @classmethod
    def from_pem(cls, pem: str) -> RootCert:
        try:
            certs = _parse_pem(pem, 1)
            return cls(Store(certs))
        except VerificationError:
            raise
        except Exception as exc:
            raise VerificationError(str(exc) or type(exc).__name__) from exc


@dataclass(frozen=True, slots=True)
class ExpectedOrderTerms:
    format: str
    from_asset: str
    to_asset: str
    quoted_amount_in: str
    to_address: str
    refund_address: str | None = None
    integrator_fee_bps: int | None = None
    integrator_fee_recipient: str | None = None
    quote_id: str | None = None
    order_id: str | None = None


@dataclass(frozen=True, slots=True)
class OrderPayload:
    version: int
    order_id: str
    quote_id: str
    format: str
    deposit_address: str
    from_asset: str
    to_asset: str
    quoted_amount_in: str
    to_address: str
    refund_address: str | None
    integrator_fee_bps: int | None
    integrator_fee_recipient: str | None
    deposit_deadline: str
    deposit_deadline_ns: int
    signed_at: str
    signed_at_ns: int


@functools.lru_cache(maxsize=1)
def prod_root_cert() -> RootCert:
    return RootCert.from_pem(PROD_ROOT_CERT_PEM)


def verify(
    commitment: dict[str, Any],
    expected: ExpectedOrderTerms,
    *,
    root: RootCert | None = None,
    now: datetime.datetime | str | None = None,
) -> OrderPayload:
    try:
        r = prod_root_cert() if root is None else root
        _ensure(isinstance(r, RootCert) and type(commitment) is dict, "invalid root or commitment")
        _ensure(isinstance(expected, ExpectedOrderTerms), "expected must be ExpectedOrderTerms")
        _ensure(
            expected.integrator_fee_bps is None or type(expected.integrator_fee_bps) is int,
            "expected.integrator_fee_bps must be int or None",
        )
        now_ns = _now_to_ns(now)
        alg, chain_pem, payload_s, sig_s = (
            commitment.get(k) for k in ("algorithm", "certificate_chain", "payload", "signature")
        )
        _ensure(all(type(x) is str for x in (alg, chain_pem, payload_s, sig_s)), "must be strings")
        assert isinstance(chain_pem, str) and isinstance(payload_s, str) and isinstance(sig_s, str)
        _ensure(len(payload_s) <= MAX_PAYLOAD_BYTES and len(sig_s) <= MAX_SIG_B64_BYTES, "too big")
        payload_b = payload_s.encode("utf-8")
        _ensure(len(payload_b) <= MAX_PAYLOAD_BYTES, "payload too large")
        _ensure(alg == ALGORITHM, "unsupported algorithm")

        certs = _parse_pem(chain_pem, MAX_CHAIN_LEN)
        now_sec = _EPOCH + datetime.timedelta(seconds=now_ns // 1_000_000_000)
        chain = (
            PolicyBuilder()
            .store(r._store)
            .time(now_sec)
            .build_server_verifier(x509.DNSName(SIGNER_SAN_DNS))
            .verify(certs[0], certs[1:])
        )
        _ensure(
            all(c.signature_algorithm_oid.dotted_string == ML_DSA_65_OID for c in chain[:-1]),
            "certificate chain must use ML-DSA-65",
        )
        pk = chain[0].public_key()
        _ensure(isinstance(pk, MLDSA65PublicKey), "leaf key must be ML-DSA-65")
        assert isinstance(pk, MLDSA65PublicKey)
        sig = base64.b64decode(sig_s.encode("ascii"), validate=True)
        _ensure(len(sig) == 3309, "invalid signature length")
        pk.verify(sig, DOMAIN_PREFIX + payload_b)

        p = _parse_payload(payload_s)
        for attr in ("quote_id", "order_id"):
            want = getattr(expected, attr)
            _ensure(
                want is None or want == getattr(p, attr),
                f"expected order term mismatch: {attr}",
            )
        for attr, wire in _TERM_FIELDS:
            _ensure(
                _same_term(wire, getattr(expected, attr), getattr(p, attr)),
                f"expected order term mismatch: {wire}",
            )
        return p
    except VerificationError:
        raise
    except Exception as exc:
        raise VerificationError(str(exc) or type(exc).__name__) from exc


def _parse_pem(pem: str, max_blocks: int) -> list[x509.Certificate]:
    _ensure(type(pem) is str and len(pem) <= MAX_CHAIN_PEM_BYTES, "invalid PEM")
    raw = pem.encode("utf-8")
    _ensure(len(raw) <= MAX_CHAIN_PEM_BYTES, "PEM too large")
    certs = x509.load_pem_x509_certificates(raw)
    _ensure(1 <= len(certs) <= max_blocks, "invalid certificate count")
    _ensure(
        all(len(c.public_bytes(Encoding.DER)) <= MAX_CERT_DER_BYTES for c in certs),
        "cert DER too large",
    )
    return certs


def _parse_payload(s: str) -> OrderPayload:
    obj = json.loads(s)
    _ensure(type(obj) is dict and obj.keys() <= _PAYLOAD_KEYS, "invalid payload JSON object")
    _ensure(type(obj.get("version")) is int and obj["version"] == 1, "unsupported version")
    vals = [x for k in _REQ_KEYS if type(x := obj.get(k)) is str and x]
    _ensure(len(vals) == len(_REQ_KEYS), "invalid required payload string")
    oid, qid, fmt, dep, src, dst, amt, to_addr, dl_s, sa_s = vals
    _ensure(fmt in ("raw", "formatted"), "invalid format")
    ref, bps, recip = (
        obj.get("refund_address"),
        obj.get("integrator_fee_bps"),
        obj.get("integrator_fee_recipient"),
    )
    _ensure(ref is None or type(ref) is str, "invalid refund_address")
    _ensure(bps is None or (type(bps) is int and 0 <= bps <= 65535), "invalid integrator_fee_bps")
    _ensure(recip is None or type(recip) is str, "invalid integrator_fee_recipient")
    return OrderPayload(
        1,
        oid,
        qid,
        fmt,
        dep,
        src,
        dst,
        amt,
        to_addr,
        ref,
        bps,
        recip,
        dl_s,
        parse_rfc3339_ns(dl_s),
        sa_s,
        parse_rfc3339_ns(sa_s),
    )


def _dt_to_ns(dt: datetime.datetime) -> int:
    d = dt.astimezone(datetime.timezone.utc) - _EPOCH
    return (d.days * 86400 + d.seconds) * 1_000_000_000 + d.microseconds * 1_000


def parse_rfc3339_ns(s: str) -> int:
    m = _RFC3339_RE.fullmatch(s)
    _ensure(m is not None, "invalid RFC 3339")
    assert m is not None
    y, mo, d, h, mi, se = (int(m.group(i)) for i in range(1, 7))
    off = 0
    if m.group(8) not in ("Z", "z"):
        oh, om = int(m.group(10)), int(m.group(11))
        _ensure(oh <= 23 and om <= 59, "invalid offset")
        off = (1 if m.group(9) == "+" else -1) * (oh * 3600 + om * 60)
    utc = datetime.datetime(y, mo, d, h, mi, se, tzinfo=datetime.timezone.utc) - datetime.timedelta(
        seconds=off
    )
    return _dt_to_ns(utc) + int((m.group(7) or "").ljust(9, "0"))


def _now_to_ns(now: datetime.datetime | str | None) -> int:
    if now is None:
        return _dt_to_ns(datetime.datetime.now(datetime.timezone.utc))
    if type(now) is str:
        return parse_rfc3339_ns(now)
    if isinstance(now, datetime.datetime) and now.tzinfo is not None:
        return _dt_to_ns(now)
    raise VerificationError("invalid now")


def _same_asset(a: str, b: str) -> bool:
    if "." not in a or "." not in b:
        return False
    ca, ta = a.split(".", 1)
    cb, tb = b.split(".", 1)
    cal = ca.translate(_ASCII_LOWER)
    if cal != cb.translate(_ASCII_LOWER):
        return False
    if cal == "solana" and (
        _SOL_MINT_RE.fullmatch(ta) is not None or _SOL_MINT_RE.fullmatch(tb) is not None
    ):
        return ta == tb
    return ta.translate(_ASCII_LOWER) == tb.translate(_ASCII_LOWER)


def _same_term(field: str, a: object, b: object) -> bool:
    if a == b:
        return True
    if type(a) is not str or type(b) is not str:
        return False
    if field in _ASSET_FIELDS:
        return _same_asset(a, b)
    return (
        field in _ADDR_FIELDS
        and _EVM_ADDR_RE.fullmatch(a) is not None
        and _EVM_ADDR_RE.fullmatch(b) is not None
        and a.lower() == b.lower()
    )


def _ensure(cond: bool, msg: str) -> None:
    if not cond:
        raise VerificationError(msg)


__all__ = [
    "ALGORITHM",
    "DOMAIN_PREFIX",
    "PROD_ROOT_CERT_PEM",
    "SIGNER_SAN_DNS",
    "ExpectedOrderTerms",
    "OrderPayload",
    "RootCert",
    "VerificationError",
    "parse_rfc3339_ns",
    "prod_root_cert",
    "verify",
]
