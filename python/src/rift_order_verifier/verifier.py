"""Offline verifier for Rift ML-DSA-65 RFC 9881 X.509 order commitments (SPEC.md)."""

from __future__ import annotations

import base64
import datetime
import functools
import hashlib
import hmac
import importlib.resources
import json
import math
import re
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

from .der import (
    TAG_BIT_STRING,
    TAG_BOOLEAN,
    TAG_INTEGER,
    TAG_OCTET_STRING,
    TAG_SEQUENCE,
    DerElement,
    calendar_to_epoch_seconds,
    epoch_seconds_to_calendar,
    parse_der_bit_string,
    parse_der_boolean,
    parse_der_ia5_string,
    parse_der_non_negative_small_int,
    parse_der_oid,
    parse_der_time_strict,
    parse_exact_der_element,
    read_children,
    validate_canonical_der_tree,
    validate_der_integer_bytes,
    validate_positive_serial,
    validate_x500_name,
)

ML_DSA_65_OID = "2.16.840.1.101.3.4.3.18"
ROOT_CA_COMMON_NAME = "Rift Order Commitment Root"
SIGNER_SAN_DNS = "order-commitment-signer.rift.internal"

COMMITMENT_ALGORITHM = "ml-dsa-65"
ORDER_COMMITMENT_VERSION = 1
ORDER_COMMITMENT_DOMAIN_PREFIX = b"rift/order-commitment/v1\n"

ML_DSA_65_PUBLIC_KEY_LEN = 1952
ML_DSA_65_SIGNATURE_LEN = 3309
MAX_CERT_CHAIN_LEN = 4
MAX_CERT_TTL_SECS = 48 * 3600

MAX_CERT_DER_BYTES = 16 * 1024
MAX_CHAIN_PEM_BYTES = 128 * 1024
MAX_PAYLOAD_BYTES = 16 * 1024
MAX_SIGNATURE_B64_BYTES = 8 * 1024
MAX_ORDER_JSON_BYTES = 256 * 1024
MAX_JSON_NESTING_DEPTH = 32

OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_KEY_USAGE = "2.5.29.15"
OID_SUBJECT_ALT_NAME = "2.5.29.17"
OID_SUBJECT_KEY_IDENTIFIER = "2.5.29.14"
OID_AUTHORITY_KEY_IDENTIFIER = "2.5.29.35"

PEM_BEGIN = "-----BEGIN CERTIFICATE-----"
PEM_END = "-----END CERTIFICATE-----"

KU_DIGITAL_SIGNATURE = 0
KU_CONTENT_COMMITMENT = 1
KU_KEY_ENCIPHERMENT = 2
KU_DATA_ENCIPHERMENT = 3
KU_KEY_AGREEMENT = 4
KU_KEY_CERT_SIGN = 5
KU_ENCIPHER_ONLY = 7
KU_DECIPHER_ONLY = 8

FORBIDDEN_ML_DSA_KU_BITS = (
    KU_KEY_ENCIPHERMENT,
    KU_DATA_ENCIPHERMENT,
    KU_KEY_AGREEMENT,
    KU_ENCIPHER_ONLY,
    KU_DECIPHER_ONLY,
)

U256_MAX_DECIMAL = (
    "115792089237316195423570985008687907853269984665640564039457584007913129639935"
)
CANONICAL_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.ASCII
)
RFC3339_RE = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,9}))?(Z|([+-])([0-9]{2}):([0-9]{2}))$",
    re.ASCII,
)
B64_CHARS_RE = re.compile(r"^[A-Za-z0-9+/=]*$", re.ASCII)

ALLOWED_PAYLOAD_KEYS = frozenset(
    {
        "version",
        "order_id",
        "quote_id",
        "format",
        "deposit_address",
        "from",
        "to",
        "amount_in",
        "to_address",
        "refund_address",
        "integrator_fee_bps",
        "integrator_fee_recipient",
        "deposit_deadline",
        "signed_at",
    }
)
KNOWN_OUTER_FIELDS = frozenset(
    {
        "id",
        "quote_id",
        "format",
        "deposit_address",
        "from",
        "to",
        "amount_in",
        "to_address",
        "refund_address",
        "integrator_fee_bps",
        "integrator_fee_recipient",
        "deposit_deadline",
        "commitment",
    }
)

_PROD_COMMITMENT_ROOT_CERT_PEM: str = (
    importlib.resources.files(__package__)
    .joinpath("prod-commitment-root.pem")
    .read_text(encoding="utf-8")
)
PROD_COMMITMENT_ROOT_CERT_PEM: str = _PROD_COMMITMENT_ROOT_CERT_PEM

_ROOT_CERT_TOKEN = object()
_NEG_ZERO = object()


class CommitmentVerificationError(ValueError):
    """Raised whenever any cryptographic or structural verification check fails."""


@dataclass(frozen=True, slots=True)
class _ParsedExtensions:
    basic_constraints: tuple[bool, bool, int | None] | None  # (critical, ca, path_len)
    key_usage_bits: tuple[int, bytes] | None  # (total_bits, data)
    san_dns_names: list[str] | None
    ski: bytes | None
    aki: bytes | None

    def ku_has_bit(self, bit: int) -> bool:
        if self.key_usage_bits is None:
            return False
        total_bits, data = self.key_usage_bits
        if bit < 0 or bit >= total_bits:
            return False
        return (data[bit >> 3] & (0x80 >> (bit & 7))) != 0


@dataclass(frozen=True, slots=True)
class _ParsedCert:
    tbs_raw: bytes
    issuer_raw: bytes
    subject_raw: bytes
    pub_key: MLDSA65PublicKey
    pub_key_raw: bytes
    sig_raw: bytes
    not_before_sec: int
    not_after_sec: int
    exts: _ParsedExtensions


class CommitmentRootCert:
    """Validated pinned ML-DSA-65 Root CA certificate.

    Construct exclusively via ``CommitmentRootCert.from_pem()``, ``from_der()``,
    or ``prod_root_cert()``. Direct instantiation raises ``CommitmentVerificationError``.
    """

    __slots__ = (
        "_pem",
        "_der",
        "_der_sha256",
        "_subject_der",
        "_public_key",
        "_public_key_raw",
        "_key_id",
        "_ski",
        "_ski_hex",
        "_not_before_sec",
        "_not_after_sec",
        "_path_len_constraint",
    )

    _pem: str
    _der: bytes
    _der_sha256: str
    _subject_der: bytes
    _public_key: MLDSA65PublicKey
    _public_key_raw: bytes
    _key_id: str
    _ski: bytes
    _ski_hex: str
    _not_before_sec: int
    _not_after_sec: int
    _path_len_constraint: int | None

    def __init__(
        self,
        *,
        _token: object = None,
        pem: str = "",
        der: bytes = b"",
        der_sha256: str = "",
        subject_der: bytes = b"",
        public_key: MLDSA65PublicKey | None = None,
        public_key_raw: bytes = b"",
        key_id: str = "",
        ski: bytes = b"",
        ski_hex: str = "",
        not_before_sec: int = 0,
        not_after_sec: int = 0,
        path_len_constraint: int | None = None,
    ) -> None:
        if _token is not _ROOT_CERT_TOKEN or public_key is None:
            raise CommitmentVerificationError(
                "CommitmentRootCert must be constructed via from_pem() or from_der()"
            )
        object.__setattr__(self, "_pem", pem)
        object.__setattr__(self, "_der", der)
        object.__setattr__(self, "_der_sha256", der_sha256)
        object.__setattr__(self, "_subject_der", subject_der)
        object.__setattr__(self, "_public_key", public_key)
        object.__setattr__(self, "_public_key_raw", public_key_raw)
        object.__setattr__(self, "_key_id", key_id)
        object.__setattr__(self, "_ski", ski)
        object.__setattr__(self, "_ski_hex", ski_hex)
        object.__setattr__(self, "_not_before_sec", not_before_sec)
        object.__setattr__(self, "_not_after_sec", not_after_sec)
        object.__setattr__(self, "_path_len_constraint", path_len_constraint)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("CommitmentRootCert is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("CommitmentRootCert is immutable")

    @property
    def pem(self) -> str:
        return self._pem

    @property
    def der(self) -> bytes:
        return self._der

    @property
    def der_sha256(self) -> str:
        return self._der_sha256

    @property
    def subject_der(self) -> bytes:
        return self._subject_der

    @property
    def public_key(self) -> MLDSA65PublicKey:
        return self._public_key

    @property
    def public_key_raw(self) -> bytes:
        return self._public_key_raw

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def ski(self) -> bytes:
        return self._ski

    @property
    def ski_hex(self) -> str:
        return self._ski_hex

    @property
    def not_before_sec(self) -> int:
        return self._not_before_sec

    @property
    def not_after_sec(self) -> int:
        return self._not_after_sec

    @property
    def path_len_constraint(self) -> int | None:
        return self._path_len_constraint

    @classmethod
    def from_pem(cls, pem: str) -> CommitmentRootCert:
        try:
            der = decode_strict_pem_der(pem)
            return _parse_and_validate_root_der(der, pem)
        except CommitmentVerificationError:
            raise
        except Exception as exc:
            raise CommitmentVerificationError(str(exc)) from exc

    @classmethod
    def from_der(cls, der: bytes) -> CommitmentRootCert:
        try:
            if not isinstance(der, (bytes, bytearray)):
                raise CommitmentVerificationError("DER certificate must be bytes")
            return _parse_and_validate_root_der(bytes(der), "")
        except CommitmentVerificationError:
            raise
        except Exception as exc:
            raise CommitmentVerificationError(str(exc)) from exc


@dataclass(frozen=True, slots=True)
class VerifiedDelegationCert:
    signer_public_key: MLDSA65PublicKey
    signer_public_key_raw: bytes
    signer_key_id: str
    signer_public_key_sha256: str
    san_dns: str
    not_before_sec: int
    not_after_sec: int


@dataclass(frozen=True, slots=True)
class OrderCommitmentPayload:
    version: int
    order_id: str
    quote_id: str
    format: str
    deposit_address: str
    from_asset: str
    to_asset: str
    amount_in: str
    to_address: str
    refund_address: str | None
    integrator_fee_bps: int | None
    integrator_fee_recipient: str | None
    deposit_deadline: str
    deposit_deadline_ns: int
    signed_at: str
    signed_at_ns: int


@dataclass(frozen=True, slots=True)
class VerifiedOrderCommitment:
    cert: VerifiedDelegationCert
    payload: OrderCommitmentPayload


@dataclass(frozen=True, slots=True)
class ExpectedOrderTerms:
    """Caller's intended trade parameters, required by all pre-deposit APIs (SPEC §7).

    ``refund_address``, ``integrator_fee_bps``, and ``integrator_fee_recipient``
    are ALWAYS matched strictly (passing ``None`` asserts the signed commitment
    also has ``None``). ``quote_id`` and ``order_id`` are checked if provided.
    """

    format: str
    from_asset: str
    to_asset: str
    amount_in: str
    to_address: str
    refund_address: str | None = None
    integrator_fee_bps: int | None = None
    integrator_fee_recipient: str | None = None
    quote_id: str | None = None
    order_id: str | None = None


@functools.lru_cache(maxsize=1)
def prod_root_cert() -> CommitmentRootCert:
    return CommitmentRootCert.from_pem(_PROD_COMMITMENT_ROOT_CERT_PEM)


def _compute_sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _compute_key_id(raw_pk: bytes) -> str:
    return hashlib.sha256(raw_pk).digest()[:8].hex()


def _compute_ski(raw_pk: bytes) -> bytes:
    return hashlib.sha1(raw_pk).digest()


def _contains_surrogate(s: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in s)


def _encode_strict_utf8(s: str, field: str) -> bytes:
    if not isinstance(s, str):
        raise CommitmentVerificationError(f"{field} must be a string")
    if _contains_surrogate(s):
        raise CommitmentVerificationError(f"{field} contains unpaired UTF-16 surrogate")
    return s.encode("utf-8")


def _trim_ascii_ws(s: str) -> str:
    return s.strip(" \t\r\n")


def _trim_left_ascii_ws(s: str) -> str:
    return s.lstrip(" \t\r\n")


def decode_canonical_base64(encoded: str, field: str) -> bytes:
    if not isinstance(encoded, str):
        raise CommitmentVerificationError(f"invalid base64 for {field}: expected string")
    if len(encoded) % 4 != 0 or B64_CHARS_RE.fullmatch(encoded) is None:
        raise CommitmentVerificationError(f"invalid base64 for {field}")
    try:
        raw = base64.b64decode(encoded.encode("ascii"), validate=True)
    except Exception as exc:
        raise CommitmentVerificationError(f"invalid base64 for {field}") from exc
    if base64.b64encode(raw).decode("ascii") != encoded:
        raise CommitmentVerificationError(f"non-canonical base64 encoding for {field}")
    return raw


def decode_strict_pem_der(pem: str) -> bytes:
    if not isinstance(pem, str):
        raise CommitmentVerificationError("PEM certificate must be a string")
    if len(pem) > MAX_CERT_DER_BYTES * 2:
        raise CommitmentVerificationError("PEM certificate exceeds maximum allowed size")
    raw_pem_bytes = _encode_strict_utf8(pem, "PEM certificate")
    if len(raw_pem_bytes) > MAX_CERT_DER_BYTES * 2:
        raise CommitmentVerificationError("PEM certificate exceeds maximum allowed size")
    trimmed = _trim_ascii_ws(pem)
    if not trimmed.startswith(PEM_BEGIN):
        raise CommitmentVerificationError("expected a single PEM CERTIFICATE block")
    rest = trimmed[len(PEM_BEGIN) :]
    if rest.startswith("\r\n"):
        rest = rest[2:]
    elif rest.startswith("\n"):
        rest = rest[1:]
    else:
        raise CommitmentVerificationError("PEM BEGIN header must be followed by a newline")
    if not rest.endswith(PEM_END):
        raise CommitmentVerificationError("expected a single PEM CERTIFICATE block")
    rest = rest[: -len(PEM_END)]
    if rest.endswith("\n"):
        rest = rest[:-1]
    else:
        raise CommitmentVerificationError("PEM END footer must be preceded by a newline")
    if not rest:
        raise CommitmentVerificationError("empty PEM CERTIFICATE body")

    parts: list[str] = []
    for raw_line in rest.split("\n"):
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        if not line or "\r" in line:
            raise CommitmentVerificationError(
                "invalid line ending or blank line inside PEM CERTIFICATE body"
            )
        parts.append(line)
    der = decode_canonical_base64("".join(parts), "certificate")
    if len(der) > MAX_CERT_DER_BYTES:
        raise CommitmentVerificationError(
            f"certificate DER exceeds maximum {MAX_CERT_DER_BYTES} bytes"
        )
    return der


def decode_strict_pem_chain(pem: str) -> list[bytes]:
    if not isinstance(pem, str):
        raise CommitmentVerificationError("certificate_chain must be a string")
    if len(pem) > MAX_CHAIN_PEM_BYTES:
        raise CommitmentVerificationError(
            f"certificate_chain exceeds maximum {MAX_CHAIN_PEM_BYTES} bytes"
        )
    raw_chain_bytes = _encode_strict_utf8(pem, "certificate_chain")
    if len(raw_chain_bytes) > MAX_CHAIN_PEM_BYTES:
        raise CommitmentVerificationError(
            f"certificate_chain exceeds maximum {MAX_CHAIN_PEM_BYTES} bytes"
        )
    rest = _trim_ascii_ws(pem)
    if not rest:
        raise CommitmentVerificationError("certificate_chain must not be empty")
    ders: list[bytes] = []
    while rest:
        if not rest.startswith(PEM_BEGIN):
            raise CommitmentVerificationError(
                "certificate_chain must contain only PEM CERTIFICATE blocks"
            )
        end_pos = rest.find(PEM_END)
        if end_pos < 0:
            raise CommitmentVerificationError(
                "unterminated PEM CERTIFICATE block in certificate_chain"
            )
        block_end = end_pos + len(PEM_END)
        if len(ders) >= MAX_CERT_CHAIN_LEN:
            raise CommitmentVerificationError(
                f"certificate_chain exceeds maximum length {MAX_CERT_CHAIN_LEN}"
            )
        after = rest[block_end:]
        if after and after[0] not in (" ", "\t", "\r", "\n"):
            raise CommitmentVerificationError("trailing garbage after PEM END footer")
        ders.append(decode_strict_pem_der(rest[:block_end]))
        rest = _trim_left_ascii_ws(after)
    return ders


def _check_ml_dsa_65_alg(el: DerElement, field: str) -> None:
    if el.tag != TAG_SEQUENCE:
        raise CommitmentVerificationError(f"{field}: expected AlgorithmIdentifier SEQUENCE")
    children = read_children(el)
    if len(children) != 1:
        raise CommitmentVerificationError(
            f"{field} must be RFC 9881 ML-DSA-65 with absent parameters"
        )
    oid = parse_der_oid(children[0])
    if oid != ML_DSA_65_OID:
        raise CommitmentVerificationError(
            f"{field} must be RFC 9881 ML-DSA-65 ({ML_DSA_65_OID}), got {oid}"
        )


def _parse_basic_constraints(raw: bytes) -> tuple[bool, int | None]:
    seq = parse_exact_der_element(raw, TAG_SEQUENCE)
    children = read_children(seq)
    idx = 0
    ca = False
    path_len: int | None = None
    if idx < len(children) and children[idx].tag == TAG_BOOLEAN:
        val = parse_der_boolean(children[idx])
        if not val:
            raise CommitmentVerificationError("BasicConstraints: non-canonical explicit cA=FALSE")
        ca = True
        idx += 1
    if idx < len(children) and children[idx].tag == TAG_INTEGER:
        path_len = parse_der_non_negative_small_int(children[idx], 255)
        idx += 1
    if idx != len(children):
        raise CommitmentVerificationError("BasicConstraints: unexpected trailing element")
    if not ca and path_len is not None:
        raise CommitmentVerificationError(
            "BasicConstraints: pathLenConstraint forbidden when cA=false"
        )
    return ca, path_len


def _parse_key_usage(raw: bytes) -> tuple[int, bytes]:
    el = parse_exact_der_element(raw, TAG_BIT_STRING)
    unused, data = parse_der_bit_string(el)
    if not data:
        raise CommitmentVerificationError("KeyUsage must not be empty")
    if (data[-1] & (1 << unused)) == 0:
        raise CommitmentVerificationError("KeyUsage: non-canonical DER bit string")
    total_bits = len(data) * 8 - unused
    if total_bits > 9:
        raise CommitmentVerificationError("KeyUsage contains undefined bits beyond bit 8")
    for bit in FORBIDDEN_ML_DSA_KU_BITS:
        if bit < total_bits and (data[bit >> 3] & (0x80 >> (bit & 7))) != 0:
            raise CommitmentVerificationError(
                "KeyUsage sets a bit prohibited for ML-DSA by RFC 9881 §5"
            )
    return total_bits, data


_VALID_OTHER_GENERAL_NAME_TAGS = frozenset({0xA0, 0x81, 0xA3, 0xA4, 0xA5, 0x86, 0x87, 0x88})


def _parse_san(raw: bytes) -> list[str]:
    seq = parse_exact_der_element(raw, TAG_SEQUENCE)
    children = read_children(seq)
    if not children:
        raise CommitmentVerificationError("SubjectAltName must not be empty")
    dns_names: list[str] = []
    for gn in children:
        if gn.tag == 0x82:
            dns_names.append(parse_der_ia5_string(gn))
        elif gn.tag in _VALID_OTHER_GENERAL_NAME_TAGS:
            validate_canonical_der_tree(gn)
        else:
            raise CommitmentVerificationError(
                f"SubjectAltName: unexpected GeneralName tag 0x{gn.tag:02x}"
            )
    return dns_names


def _parse_ski(raw: bytes) -> bytes:
    el = parse_exact_der_element(raw, TAG_OCTET_STRING)
    if not el.value:
        raise CommitmentVerificationError("SubjectKeyIdentifier must not be empty")
    return el.value


def _parse_aki(raw: bytes) -> bytes | None:
    seq = parse_exact_der_element(raw, TAG_SEQUENCE)
    children = read_children(seq)
    key_id: bytes | None = None
    has_issuer = False
    has_serial = False
    last_order = -1
    for child in children:
        if child.tag == 0x80:
            if last_order >= 0:
                raise CommitmentVerificationError(
                    "AuthorityKeyIdentifier: duplicate/out-of-order keyIdentifier"
                )
            if not child.value:
                raise CommitmentVerificationError(
                    "AuthorityKeyIdentifier keyIdentifier must not be empty"
                )
            last_order = 0
            key_id = child.value
        elif child.tag == 0xA1:
            if last_order >= 1:
                raise CommitmentVerificationError(
                    "AuthorityKeyIdentifier: duplicate/out-of-order issuer"
                )
            last_order = 1
            has_issuer = True
            validate_canonical_der_tree(child)
        elif child.tag == 0x82:
            if last_order >= 2:
                raise CommitmentVerificationError(
                    "AuthorityKeyIdentifier: duplicate/out-of-order serial"
                )
            validate_der_integer_bytes(child.value)
            last_order = 2
            has_serial = True
        else:
            raise CommitmentVerificationError(
                f"AuthorityKeyIdentifier: unexpected tag 0x{child.tag:02x}"
            )
    if has_issuer != has_serial:
        raise CommitmentVerificationError(
            "AuthorityKeyIdentifier: issuer and serial must both be present or both be absent"
        )
    return key_id


def _parse_extensions(ext_wrapper: DerElement) -> _ParsedExtensions:
    w_children = read_children(ext_wrapper)
    if len(w_children) != 1 or w_children[0].tag != TAG_SEQUENCE:
        raise CommitmentVerificationError("X.509 extensions wrapper must contain a single SEQUENCE")
    exts = read_children(w_children[0])
    if not exts:
        raise CommitmentVerificationError("X.509 extensions SEQUENCE must not be empty")

    seen: set[str] = set()
    bc: tuple[bool, bool, int | None] | None = None
    ku: tuple[int, bytes] | None = None
    san: list[str] | None = None
    ski: bytes | None = None
    aki: bytes | None = None

    for ext_el in exts:
        if ext_el.tag != TAG_SEQUENCE:
            raise CommitmentVerificationError("X.509 extension must be a SEQUENCE")
        fields = read_children(ext_el)
        if len(fields) not in (2, 3):
            raise CommitmentVerificationError("X.509 extension must have 2 or 3 fields")
        oid = parse_der_oid(fields[0])
        if oid in seen:
            raise CommitmentVerificationError(f"duplicate X.509 extension {oid}")
        seen.add(oid)
        critical = False
        val_idx = 1
        if len(fields) == 3:
            c = parse_der_boolean(fields[1])
            if not c:
                raise CommitmentVerificationError(
                    f"extension {oid}: non-canonical explicit critical=FALSE"
                )
            critical = True
            val_idx = 2
        if fields[val_idx].tag != TAG_OCTET_STRING:
            raise CommitmentVerificationError(f"extension {oid}: extnValue must be OCTET STRING")
        raw = fields[val_idx].value
        if oid == OID_BASIC_CONSTRAINTS:
            ca, pl = _parse_basic_constraints(raw)
            bc = (critical, ca, pl)
        elif oid == OID_KEY_USAGE:
            ku = _parse_key_usage(raw)
        elif oid == OID_SUBJECT_ALT_NAME:
            san = _parse_san(raw)
        elif oid == OID_SUBJECT_KEY_IDENTIFIER:
            if critical:
                raise CommitmentVerificationError(
                    "SubjectKeyIdentifier must be non-critical (RFC 5280 §4.2.1.2)"
                )
            ski = _parse_ski(raw)
        elif oid == OID_AUTHORITY_KEY_IDENTIFIER:
            if critical:
                raise CommitmentVerificationError(
                    "AuthorityKeyIdentifier must be non-critical (RFC 5280 §4.2.1.1)"
                )
            aki = _parse_aki(raw)
        elif critical:
            raise CommitmentVerificationError(f"unrecognized critical X.509 extension {oid}")

    return _ParsedExtensions(
        basic_constraints=bc,
        key_usage_bits=ku,
        san_dns_names=san,
        ski=ski,
        aki=aki,
    )


def _parse_strict_der_cert(der: bytes) -> _ParsedCert:
    if len(der) > MAX_CERT_DER_BYTES:
        raise CommitmentVerificationError(
            f"certificate DER exceeds maximum {MAX_CERT_DER_BYTES} bytes"
        )
    cert_seq = parse_exact_der_element(der, TAG_SEQUENCE)
    top = read_children(cert_seq)
    if len(top) != 3:
        raise CommitmentVerificationError("X.509 Certificate must contain 3 fields")
    tbs_el, sig_alg_el, sig_val_el = top
    if tbs_el.tag != TAG_SEQUENCE:
        raise CommitmentVerificationError("TBSCertificate must be a SEQUENCE")
    _check_ml_dsa_65_alg(sig_alg_el, "signatureAlgorithm")
    sig_unused, sig_raw = parse_der_bit_string(sig_val_el)
    if sig_unused != 0 or len(sig_raw) != ML_DSA_65_SIGNATURE_LEN:
        raise CommitmentVerificationError("invalid ML-DSA-65 certificate signature bit string")

    tbs_fields = read_children(tbs_el)
    idx = 0
    if idx >= len(tbs_fields) or tbs_fields[idx].tag != 0xA0:
        raise CommitmentVerificationError("X.509 certificate must be v3")
    ver_children = read_children(tbs_fields[idx])
    if len(ver_children) != 1 or parse_der_non_negative_small_int(ver_children[0], 255) != 2:
        raise CommitmentVerificationError("X.509 certificate must be v3")
    idx += 1

    if idx >= len(tbs_fields):
        raise CommitmentVerificationError("missing serialNumber")
    validate_positive_serial(tbs_fields[idx])
    idx += 1

    if idx >= len(tbs_fields):
        raise CommitmentVerificationError("missing tbsCertificate.signature")
    _check_ml_dsa_65_alg(tbs_fields[idx], "tbsCertificate.signature")
    idx += 1

    if idx >= len(tbs_fields) or tbs_fields[idx].tag != TAG_SEQUENCE:
        raise CommitmentVerificationError("invalid issuer")
    issuer_el = tbs_fields[idx]
    validate_x500_name(issuer_el)
    idx += 1

    if idx >= len(tbs_fields) or tbs_fields[idx].tag != TAG_SEQUENCE:
        raise CommitmentVerificationError("invalid validity")
    val_children = read_children(tbs_fields[idx])
    if len(val_children) != 2:
        raise CommitmentVerificationError("validity must contain 2 timestamps")
    not_before_sec = parse_der_time_strict(val_children[0])
    not_after_sec = parse_der_time_strict(val_children[1])
    if not_before_sec >= not_after_sec:
        raise CommitmentVerificationError("invalid certificate validity window")
    idx += 1

    if idx >= len(tbs_fields) or tbs_fields[idx].tag != TAG_SEQUENCE:
        raise CommitmentVerificationError("invalid subject")
    subject_el = tbs_fields[idx]
    validate_x500_name(subject_el)
    idx += 1

    if idx >= len(tbs_fields) or tbs_fields[idx].tag != TAG_SEQUENCE:
        raise CommitmentVerificationError("invalid subjectPublicKeyInfo")
    spki_children = read_children(tbs_fields[idx])
    if len(spki_children) != 2:
        raise CommitmentVerificationError("subjectPublicKeyInfo must have 2 fields")
    _check_ml_dsa_65_alg(spki_children[0], "subjectPublicKeyInfo.algorithm")
    pk_unused, pk_raw = parse_der_bit_string(spki_children[1])
    if pk_unused != 0 or len(pk_raw) != ML_DSA_65_PUBLIC_KEY_LEN:
        raise CommitmentVerificationError("invalid ML-DSA-65 subjectPublicKey bit string")
    pub_key = MLDSA65PublicKey.from_public_bytes(pk_raw)
    idx += 1

    # RFC 5280 §4.1.2.8: issuerUniqueID [1] and subjectUniqueID [2] are forbidden.
    exts = _ParsedExtensions(None, None, None, None, None)
    if idx < len(tbs_fields) and tbs_fields[idx].tag == 0xA3:
        exts = _parse_extensions(tbs_fields[idx])
        idx += 1
    if idx != len(tbs_fields):
        raise CommitmentVerificationError("unexpected or forbidden trailing field in TBSCertificate")

    return _ParsedCert(
        tbs_raw=tbs_el.raw,
        issuer_raw=issuer_el.raw,
        subject_raw=subject_el.raw,
        pub_key=pub_key,
        pub_key_raw=pk_raw,
        sig_raw=sig_raw,
        not_before_sec=not_before_sec,
        not_after_sec=not_after_sec,
        exts=exts,
    )


def _parse_and_validate_root_der(der: bytes, pem: str) -> CommitmentRootCert:
    parsed = _parse_strict_der_cert(der)
    if not hmac.compare_digest(parsed.issuer_raw, parsed.subject_raw):
        raise CommitmentVerificationError("root CA certificate must be self-issued")
    bc = parsed.exts.basic_constraints
    if bc is None or not bc[0] or not bc[1]:
        raise CommitmentVerificationError(
            "root CA certificate must set critical BasicConstraints CA=true"
        )
    if not parsed.exts.ku_has_bit(KU_KEY_CERT_SIGN):
        raise CommitmentVerificationError("root CA certificate must include KeyUsage keyCertSign")
    expected_ski = _compute_ski(parsed.pub_key_raw)
    if parsed.exts.ski is not None and not hmac.compare_digest(parsed.exts.ski, expected_ski):
        raise CommitmentVerificationError("root CA SubjectKeyIdentifier does not match public key")
    try:
        parsed.pub_key.verify(parsed.sig_raw, parsed.tbs_raw)
    except Exception as exc:
        raise CommitmentVerificationError("invalid root CA certificate signature") from exc

    return CommitmentRootCert(
        _token=_ROOT_CERT_TOKEN,
        pem=pem,
        der=der,
        der_sha256=_compute_sha256_hex(der),
        subject_der=parsed.subject_raw,
        public_key=parsed.pub_key,
        public_key_raw=parsed.pub_key_raw,
        key_id=_compute_key_id(parsed.pub_key_raw),
        ski=expected_ski,
        ski_hex=expected_ski.hex(),
        not_before_sec=parsed.not_before_sec,
        not_after_sec=parsed.not_after_sec,
        path_len_constraint=bc[2],
    )


def _ensure_root_cert(root: CommitmentRootCert | None) -> CommitmentRootCert:
    if root is None:
        return prod_root_cert()
    if not isinstance(root, CommitmentRootCert):
        raise CommitmentVerificationError("root must be a CommitmentRootCert")
    return root


def verify_certificate_chain(
    root: CommitmentRootCert, certificate_chain_pem: str
) -> VerifiedDelegationCert:
    try:
        if not isinstance(root, CommitmentRootCert):
            raise CommitmentVerificationError("root must be a CommitmentRootCert")
        ders = decode_strict_pem_chain(certificate_chain_pem)
        certs = [_parse_strict_der_cert(d) for d in ders]

        parent_subject_der = root.subject_der
        parent_pk = root.public_key
        parent_ski = root.ski
        parent_not_before = root.not_before_sec
        parent_not_after = root.not_after_sec
        remaining_path_len = root.path_len_constraint
        seen_pubkeys: list[bytes] = [root.public_key_raw]

        def has_seen_pubkey(pk: bytes) -> bool:
            return any(hmac.compare_digest(k, pk) for k in seen_pubkeys)

        for cert in reversed(certs[1:]):
            if remaining_path_len == 0:
                raise CommitmentVerificationError(
                    "intermediate certificate exceeds BasicConstraints pathLenConstraint"
                )
            if has_seen_pubkey(cert.pub_key_raw):
                raise CommitmentVerificationError(
                    "certificate chain reuses an ancestor public key"
                )
            if not hmac.compare_digest(cert.issuer_raw, parent_subject_der):
                raise CommitmentVerificationError(
                    "intermediate certificate issuer does not match parent subject"
                )
            if cert.not_before_sec < parent_not_before or cert.not_after_sec > parent_not_after:
                raise CommitmentVerificationError(
                    "intermediate certificate validity exceeds parent window"
                )
            bc = cert.exts.basic_constraints
            if bc is None or not bc[0] or not bc[1]:
                raise CommitmentVerificationError(
                    "intermediate certificate must set critical BasicConstraints CA=true"
                )
            if not cert.exts.ku_has_bit(KU_KEY_CERT_SIGN):
                raise CommitmentVerificationError(
                    "intermediate certificate must include KeyUsage keyCertSign"
                )
            if cert.exts.aki is not None and not hmac.compare_digest(cert.exts.aki, parent_ski):
                raise CommitmentVerificationError(
                    "intermediate AuthorityKeyIdentifier does not match parent SKI"
                )
            try:
                parent_pk.verify(cert.sig_raw, cert.tbs_raw)
            except Exception as exc:
                raise CommitmentVerificationError(
                    "invalid intermediate certificate signature"
                ) from exc

            ski = _compute_ski(cert.pub_key_raw)
            if cert.exts.ski is not None and not hmac.compare_digest(cert.exts.ski, ski):
                raise CommitmentVerificationError(
                    "intermediate SubjectKeyIdentifier does not match public key"
                )

            decremented = remaining_path_len - 1 if remaining_path_len is not None else None
            if decremented is not None and bc[2] is not None:
                remaining_path_len = min(decremented, bc[2])
            else:
                remaining_path_len = decremented if decremented is not None else bc[2]

            seen_pubkeys.append(cert.pub_key_raw)
            parent_subject_der = cert.subject_raw
            parent_pk = cert.pub_key
            parent_ski = ski
            parent_not_before = cert.not_before_sec
            parent_not_after = cert.not_after_sec

        leaf = certs[0]
        if has_seen_pubkey(leaf.pub_key_raw):
            raise CommitmentVerificationError("certificate chain reuses an ancestor public key")
        if not hmac.compare_digest(leaf.issuer_raw, parent_subject_der):
            raise CommitmentVerificationError(
                "leaf certificate issuer does not match parent subject"
            )
        if leaf.not_before_sec < parent_not_before or leaf.not_after_sec > parent_not_after:
            raise CommitmentVerificationError("leaf certificate validity exceeds parent window")
        if leaf.not_after_sec - leaf.not_before_sec > MAX_CERT_TTL_SECS:
            raise CommitmentVerificationError("leaf delegation certificate TTL exceeds maximum 48h")
        bc = leaf.exts.basic_constraints
        if bc is None or bc[1]:
            raise CommitmentVerificationError("leaf certificate must set BasicConstraints CA=false")
        if (
            not leaf.exts.ku_has_bit(KU_DIGITAL_SIGNATURE)
            or not leaf.exts.ku_has_bit(KU_CONTENT_COMMITMENT)
            or leaf.exts.ku_has_bit(KU_KEY_CERT_SIGN)
        ):
            raise CommitmentVerificationError(
                "leaf certificate must allow digitalSignature + contentCommitment and forbid keyCertSign"
            )
        if leaf.exts.san_dns_names is None or SIGNER_SAN_DNS not in leaf.exts.san_dns_names:
            raise CommitmentVerificationError(
                f"leaf SubjectAltName must include DNS:{SIGNER_SAN_DNS}"
            )
        if leaf.exts.aki is None or not hmac.compare_digest(leaf.exts.aki, parent_ski):
            raise CommitmentVerificationError(
                "leaf AuthorityKeyIdentifier does not match parent SKI"
            )
        leaf_ski = _compute_ski(leaf.pub_key_raw)
        if leaf.exts.ski is not None and not hmac.compare_digest(leaf.exts.ski, leaf_ski):
            raise CommitmentVerificationError(
                "leaf SubjectKeyIdentifier does not match public key"
            )
        try:
            parent_pk.verify(leaf.sig_raw, leaf.tbs_raw)
        except Exception as exc:
            raise CommitmentVerificationError("invalid delegation cert signature") from exc

        return VerifiedDelegationCert(
            signer_public_key=leaf.pub_key,
            signer_public_key_raw=leaf.pub_key_raw,
            signer_key_id=_compute_key_id(leaf.pub_key_raw),
            signer_public_key_sha256=_compute_sha256_hex(leaf.pub_key_raw),
            san_dns=SIGNER_SAN_DNS,
            not_before_sec=leaf.not_before_sec,
            not_after_sec=leaf.not_after_sec,
        )
    except CommitmentVerificationError:
        raise
    except Exception as exc:
        raise CommitmentVerificationError(str(exc)) from exc


def verify_order_commitment_historical(
    root: CommitmentRootCert, commitment: dict[str, Any]
) -> VerifiedOrderCommitment:
    """Offline historical commitment verification (no wall-clock expiry, deadline, or intent check).

    Payers MUST use ``verify_order_response_json_for_deposit`` or
    ``verify_order_commitment_for_deposit`` before broadcasting funds.
    """
    try:
        if not isinstance(root, CommitmentRootCert):
            raise CommitmentVerificationError("root must be a CommitmentRootCert")
        if type(commitment) is not dict:
            raise CommitmentVerificationError("commitment must be a dict")
        alg = commitment.get("algorithm")
        chain_pem = commitment.get("certificate_chain")
        payload_str = commitment.get("payload")
        sig_str = commitment.get("signature")
        if not (
            type(alg) is str
            and type(chain_pem) is str
            and type(payload_str) is str
            and type(sig_str) is str
        ):
            raise CommitmentVerificationError("commitment fields must be strings")

        if len(chain_pem) > MAX_CHAIN_PEM_BYTES:
            raise CommitmentVerificationError(
                f"certificate_chain exceeds maximum {MAX_CHAIN_PEM_BYTES} bytes"
            )
        if len(payload_str) > MAX_PAYLOAD_BYTES:
            raise CommitmentVerificationError(
                f"payload exceeds maximum {MAX_PAYLOAD_BYTES} bytes"
            )
        if len(sig_str) > MAX_SIGNATURE_B64_BYTES:
            raise CommitmentVerificationError(
                f"signature exceeds maximum {MAX_SIGNATURE_B64_BYTES} bytes"
            )
        chain_bytes = _encode_strict_utf8(chain_pem, "certificate_chain")
        payload_bytes = _encode_strict_utf8(payload_str, "payload")
        sig_b64_bytes = _encode_strict_utf8(sig_str, "signature")
        if len(chain_bytes) > MAX_CHAIN_PEM_BYTES:
            raise CommitmentVerificationError(
                f"certificate_chain exceeds maximum {MAX_CHAIN_PEM_BYTES} bytes"
            )
        if len(payload_bytes) > MAX_PAYLOAD_BYTES:
            raise CommitmentVerificationError(
                f"payload exceeds maximum {MAX_PAYLOAD_BYTES} bytes"
            )
        if len(sig_b64_bytes) > MAX_SIGNATURE_B64_BYTES:
            raise CommitmentVerificationError(
                f"signature exceeds maximum {MAX_SIGNATURE_B64_BYTES} bytes"
            )
        if alg != COMMITMENT_ALGORITHM:
            raise CommitmentVerificationError(
                f"unsupported algorithm {alg!r}, expected {COMMITMENT_ALGORITHM!r}"
            )

        cert = verify_certificate_chain(root, chain_pem)
        sig_bytes = decode_canonical_base64(sig_str, "signature")
        if len(sig_bytes) != ML_DSA_65_SIGNATURE_LEN:
            raise CommitmentVerificationError(
                f"invalid signature length: expected {ML_DSA_65_SIGNATURE_LEN}, got {len(sig_bytes)}"
            )
        msg = ORDER_COMMITMENT_DOMAIN_PREFIX + payload_bytes
        try:
            cert.signer_public_key.verify(sig_bytes, msg)
        except Exception as exc:
            raise CommitmentVerificationError("invalid order commitment signature") from exc

        payload = _parse_and_validate_payload(payload_str, cert.not_before_sec, cert.not_after_sec)
        return VerifiedOrderCommitment(cert=cert, payload=payload)
    except CommitmentVerificationError:
        raise
    except Exception as exc:
        raise CommitmentVerificationError(str(exc)) from exc


def verify_order_commitment_for_deposit(
    root: CommitmentRootCert,
    commitment: dict[str, Any],
    expected: ExpectedOrderTerms,
    now: datetime.datetime | str | int | None = None,
) -> VerifiedOrderCommitment:
    """Pre-deposit verification: checks chain, signature, active cert window, deadline, and caller intent."""
    try:
        if not isinstance(expected, ExpectedOrderTerms):
            raise CommitmentVerificationError("expected trade terms must be ExpectedOrderTerms")
        now_ns = _normalize_now_to_nanos(now)
        verified = verify_order_commitment_historical(root, commitment)
        if (
            now_ns < verified.cert.not_before_sec * 1_000_000_000
            or now_ns > verified.cert.not_after_sec * 1_000_000_000
        ):
            raise CommitmentVerificationError("delegation certificate is not active at now")
        if now_ns >= verified.payload.deposit_deadline_ns:
            raise CommitmentVerificationError("order deposit deadline has passed")
        _check_expected_terms(expected, verified.payload)
        return verified
    except CommitmentVerificationError:
        raise
    except Exception as exc:
        raise CommitmentVerificationError(str(exc)) from exc


def verify_order_response_historical(
    order: dict[str, Any], root: CommitmentRootCert | None = None
) -> VerifiedOrderCommitment:
    """Historical verification of a pre-parsed order response dict.

    Prefer ``verify_order_response_json_historical`` when consuming raw HTTP JSON.
    """
    try:
        if type(order) is not dict:
            raise CommitmentVerificationError("order response must be a dict")
        commitment = order.get("commitment")
        if commitment is None:
            raise CommitmentVerificationError("order response is missing commitment")
        effective_root = _ensure_root_cert(root)
        verified = verify_order_commitment_historical(effective_root, commitment)
        _check_outer_order_fields(order, verified.payload, for_deposit=False)
        return verified
    except CommitmentVerificationError:
        raise
    except Exception as exc:
        raise CommitmentVerificationError(str(exc)) from exc


def verify_order_response_for_deposit(
    order: dict[str, Any],
    expected: ExpectedOrderTerms,
    root: CommitmentRootCert | None = None,
    now: datetime.datetime | str | int | None = None,
) -> VerifiedOrderCommitment:
    """Pre-deposit verification of a pre-parsed order response dict.

    Prefer ``verify_order_response_json_for_deposit`` when consuming raw HTTP JSON.
    """
    try:
        if type(order) is not dict:
            raise CommitmentVerificationError("order response must be a dict")
        if not isinstance(expected, ExpectedOrderTerms):
            raise CommitmentVerificationError("expected trade terms must be ExpectedOrderTerms")
        commitment = order.get("commitment")
        if commitment is None:
            raise CommitmentVerificationError("order response is missing commitment")
        effective_root = _ensure_root_cert(root)
        verified = verify_order_commitment_for_deposit(effective_root, commitment, expected, now)
        _check_outer_order_fields(order, verified.payload, for_deposit=True)
        return verified
    except CommitmentVerificationError:
        raise
    except Exception as exc:
        raise CommitmentVerificationError(str(exc)) from exc


def verify_order_response_json_historical(
    raw_json: str | bytes, root: CommitmentRootCert | None = None
) -> VerifiedOrderCommitment:
    """Recommended historical entry point for raw HTTP JSON from ``GET /order/{id}``."""
    try:
        order = _parse_strict_order_response_json(raw_json)
        return verify_order_response_historical(order, root)
    except CommitmentVerificationError:
        raise
    except Exception as exc:
        raise CommitmentVerificationError(str(exc)) from exc


def verify_order_response_json_for_deposit(
    raw_json: str | bytes,
    expected: ExpectedOrderTerms,
    root: CommitmentRootCert | None = None,
    now: datetime.datetime | str | int | None = None,
) -> VerifiedOrderCommitment:
    """Recommended pre-deposit entry point for raw HTTP JSON from ``POST /order?include_commitment=true``."""
    try:
        if not isinstance(expected, ExpectedOrderTerms):
            raise CommitmentVerificationError("expected trade terms must be ExpectedOrderTerms")
        order = _parse_strict_order_response_json(raw_json)
        return verify_order_response_for_deposit(order, expected, root, now)
    except CommitmentVerificationError:
        raise
    except Exception as exc:
        raise CommitmentVerificationError(str(exc)) from exc


def _check_expected_terms(expected: ExpectedOrderTerms, p: OrderCommitmentPayload) -> None:
    if expected.quote_id is not None:
        if type(expected.quote_id) is not str or expected.quote_id != p.quote_id:
            raise CommitmentVerificationError("expected trade term 'quote_id' mismatch")
    if expected.order_id is not None:
        if type(expected.order_id) is not str or expected.order_id != p.order_id:
            raise CommitmentVerificationError("expected trade term 'order_id' mismatch")
    for field, exp, signed in (
        ("format", expected.format, p.format),
        ("from", expected.from_asset, p.from_asset),
        ("to", expected.to_asset, p.to_asset),
        ("amount_in", expected.amount_in, p.amount_in),
        ("to_address", expected.to_address, p.to_address),
    ):
        if type(exp) is not str or exp != signed:
            raise CommitmentVerificationError(f"expected trade term {field!r} mismatch")
    if expected.refund_address is not None and type(expected.refund_address) is not str:
        raise CommitmentVerificationError("expected trade term 'refund_address' invalid type")
    if expected.refund_address != p.refund_address:
        raise CommitmentVerificationError("expected trade term 'refund_address' mismatch")
    if expected.integrator_fee_bps is not None and type(expected.integrator_fee_bps) is not int:
        raise CommitmentVerificationError("expected trade term 'integrator_fee_bps' invalid type")
    if expected.integrator_fee_bps != p.integrator_fee_bps:
        raise CommitmentVerificationError("expected trade term 'integrator_fee_bps' mismatch")
    if (
        expected.integrator_fee_recipient is not None
        and type(expected.integrator_fee_recipient) is not str
    ):
        raise CommitmentVerificationError(
            "expected trade term 'integrator_fee_recipient' invalid type"
        )
    if expected.integrator_fee_recipient != p.integrator_fee_recipient:
        raise CommitmentVerificationError("expected trade term 'integrator_fee_recipient' mismatch")


def _check_outer_order_fields(
    order: dict[str, Any], p: OrderCommitmentPayload, *, for_deposit: bool
) -> None:
    for field, signed in (
        ("id", p.order_id),
        ("quote_id", p.quote_id),
        ("format", p.format),
        ("deposit_address", p.deposit_address),
        ("from", p.from_asset),
        ("to", p.to_asset),
        ("amount_in", p.amount_in),
        ("to_address", p.to_address),
    ):
        outer = order.get(field)
        if type(outer) is not str or outer != signed:
            raise CommitmentVerificationError(f"order response field {field!r} mismatch")

    outer_refund = order.get("refund_address")
    if outer_refund is not None and type(outer_refund) is not str:
        raise CommitmentVerificationError("order response field 'refund_address' invalid type")
    if (for_deposit or p.refund_address is not None) and outer_refund != p.refund_address:
        raise CommitmentVerificationError("order response field 'refund_address' mismatch")

    outer_fee_bps = order.get("integrator_fee_bps")
    if outer_fee_bps is not None:
        if type(outer_fee_bps) is not int or outer_fee_bps < 0 or outer_fee_bps > 65535:
            raise CommitmentVerificationError(
                "order response field 'integrator_fee_bps' invalid type"
            )
    if outer_fee_bps != p.integrator_fee_bps:
        raise CommitmentVerificationError("order response field 'integrator_fee_bps' mismatch")

    outer_fee_recipient = order.get("integrator_fee_recipient")
    if outer_fee_recipient is not None and type(outer_fee_recipient) is not str:
        raise CommitmentVerificationError(
            "order response field 'integrator_fee_recipient' invalid type"
        )
    if outer_fee_recipient != p.integrator_fee_recipient:
        raise CommitmentVerificationError(
            "order response field 'integrator_fee_recipient' mismatch"
        )

    outer_deadline_str = order.get("deposit_deadline")
    if type(outer_deadline_str) is not str:
        raise CommitmentVerificationError("order response field 'deposit_deadline' must be string")
    if parse_rfc3339_to_nanos(outer_deadline_str) != p.deposit_deadline_ns:
        raise CommitmentVerificationError("order response field 'deposit_deadline' mismatch")


def _prescan_strict_json(s: str) -> None:
    """Single-pass scan rejecting raw surrogates, unpaired \\uD800..\\uDFFF escapes, and excess nesting."""
    if _contains_surrogate(s):
        raise CommitmentVerificationError("JSON text contains unpaired UTF-16 surrogate")
    in_string = False
    depth = 0
    n = len(s)
    i = 0
    while i < n:
        c = s[i]
        if not in_string:
            if c == '"':
                in_string = True
            elif c == "{" or c == "[":
                depth += 1
                if depth > MAX_JSON_NESTING_DEPTH + 1:
                    raise CommitmentVerificationError("JSON nesting depth exceeded")
            elif c == "}" or c == "]":
                depth -= 1
            i += 1
            continue
        if c == '"':
            in_string = False
            i += 1
            continue
        if c != "\\":
            i += 1
            continue
        i += 1
        if i >= n:
            raise CommitmentVerificationError("unterminated escape in JSON string")
        if s[i] != "u":
            i += 1
            continue
        if i + 4 >= n:
            raise CommitmentVerificationError("truncated \\u escape in JSON string")
        hex_part = s[i + 1 : i + 5]
        try:
            code = int(hex_part, 16)
        except ValueError as exc:
            raise CommitmentVerificationError("invalid \\u escape in JSON string") from exc
        i += 5
        if 0xD800 <= code <= 0xDBFF:
            if i + 5 >= n or s[i] != "\\" or s[i + 1] != "u":
                raise CommitmentVerificationError(
                    "unpaired high UTF-16 surrogate escape in JSON string"
                )
            try:
                low = int(s[i + 2 : i + 6], 16)
            except ValueError as exc:
                raise CommitmentVerificationError("invalid \\u escape in JSON string") from exc
            if not (0xDC00 <= low <= 0xDFFF):
                raise CommitmentVerificationError(
                    "unpaired high UTF-16 surrogate escape in JSON string"
                )
            i += 6
        elif 0xDC00 <= code <= 0xDFFF:
            raise CommitmentVerificationError("unpaired low UTF-16 surrogate escape in JSON string")


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise CommitmentVerificationError(f"duplicate JSON key {k!r}")
        obj[k] = v
    return obj


def _strict_parse_int(token: str) -> Any:
    try:
        f = float(token)
    except (OverflowError, ValueError) as exc:
        raise CommitmentVerificationError("JSON number out of finite float64 range") from exc
    if not math.isfinite(f):
        raise CommitmentVerificationError("JSON number out of finite float64 range")
    if token == "-0":
        return _NEG_ZERO
    return int(token)


def _strict_parse_float(token: str) -> float:
    f = float(token)
    if not math.isfinite(f):
        raise CommitmentVerificationError("JSON number out of finite float64 range")
    return f


def _check_json_value_depth(val: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_NESTING_DEPTH:
        raise CommitmentVerificationError("JSON nesting depth exceeded")
    if type(val) is dict:
        for v in val.values():
            _check_json_value_depth(v, depth + 1)
    elif type(val) is list:
        for item in val:
            _check_json_value_depth(item, depth + 1)


def _reject_json_constant(constant: str) -> Any:
    raise CommitmentVerificationError(f"invalid JSON constant {constant!r}")


def _ascii_lower(s: str) -> str:
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def _parse_strict_order_response_json(raw_json: str | bytes) -> dict[str, Any]:
    if isinstance(raw_json, (bytes, bytearray)):
        raw_bytes = bytes(raw_json)
        if len(raw_bytes) > MAX_ORDER_JSON_BYTES:
            raise CommitmentVerificationError(
                f"order response JSON exceeds maximum {MAX_ORDER_JSON_BYTES} bytes"
            )
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CommitmentVerificationError("order response JSON is not valid UTF-8") from exc
    elif isinstance(raw_json, str):
        if len(raw_json) > MAX_ORDER_JSON_BYTES:
            raise CommitmentVerificationError(
                f"order response JSON exceeds maximum {MAX_ORDER_JSON_BYTES} bytes"
            )
        raw_bytes = _encode_strict_utf8(raw_json, "order_response_json")
        if len(raw_bytes) > MAX_ORDER_JSON_BYTES:
            raise CommitmentVerificationError(
                f"order response JSON exceeds maximum {MAX_ORDER_JSON_BYTES} bytes"
            )
        text = raw_json
    else:
        raise CommitmentVerificationError("order_response_json must be str or bytes")

    _prescan_strict_json(text)
    try:
        obj = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys_hook,
            parse_int=_strict_parse_int,
            parse_float=_strict_parse_float,
            parse_constant=_reject_json_constant,
        )
    except CommitmentVerificationError:
        raise
    except Exception as exc:
        raise CommitmentVerificationError(f"invalid order response JSON: {exc}") from exc

    if type(obj) is not dict:
        raise CommitmentVerificationError("order response must be a JSON object")
    _check_json_value_depth(obj, 0)

    for k in obj:
        lower = _ascii_lower(k)
        if lower in KNOWN_OUTER_FIELDS and k != lower:
            raise CommitmentVerificationError(f"case-colliding outer JSON key {k!r}")

    return obj


def _parse_and_validate_payload(
    payload_json: str, cert_not_before_sec: int, cert_not_after_sec: int
) -> OrderCommitmentPayload:
    _prescan_strict_json(payload_json)
    try:
        obj = json.loads(
            payload_json,
            object_pairs_hook=_no_duplicate_keys_hook,
            parse_int=_strict_parse_int,
            parse_float=_strict_parse_float,
            parse_constant=_reject_json_constant,
        )
    except CommitmentVerificationError:
        raise
    except Exception as exc:
        raise CommitmentVerificationError(f"invalid order commitment JSON payload: {exc}") from exc

    if type(obj) is not dict:
        raise CommitmentVerificationError("order commitment payload must be a JSON object")
    _check_json_value_depth(obj, 0)
    for k in obj:
        if k not in ALLOWED_PAYLOAD_KEYS:
            raise CommitmentVerificationError(f"unknown field {k!r} in order commitment payload")

    ver = obj.get("version")
    if type(ver) is not int or ver < 0 or ver > 0xFFFFFFFF:
        raise CommitmentVerificationError("field 'version' must be a uint32 integer")
    if ver != ORDER_COMMITMENT_VERSION:
        raise CommitmentVerificationError(f"unsupported order commitment version {ver}")

    def req_str(key: str) -> str:
        v = obj.get(key)
        if type(v) is not str:
            raise CommitmentVerificationError(f"field {key!r} must be a string")
        return v

    order_id = req_str("order_id")
    if CANONICAL_UUID_RE.fullmatch(order_id) is None:
        raise CommitmentVerificationError(f"invalid UUID for 'order_id': {order_id!r}")
    quote_id = req_str("quote_id")
    if CANONICAL_UUID_RE.fullmatch(quote_id) is None:
        raise CommitmentVerificationError(f"invalid UUID for 'quote_id': {quote_id!r}")
    fmt = req_str("format")
    if fmt not in ("raw", "formatted"):
        raise CommitmentVerificationError(f"invalid format {fmt!r}")

    deposit_address = req_str("deposit_address")
    from_asset = req_str("from")
    to_asset = req_str("to")
    amount_in = req_str("amount_in")
    to_address = req_str("to_address")
    for field, val in (
        ("deposit_address", deposit_address),
        ("from", from_asset),
        ("to", to_asset),
        ("to_address", to_address),
    ):
        if not val:
            raise CommitmentVerificationError(f"order commitment field {field!r} must not be empty")
    _validate_amount_in(amount_in, fmt)

    refund_address = obj.get("refund_address")
    if refund_address is not None:
        if type(refund_address) is not str or not refund_address:
            raise CommitmentVerificationError(
                "order commitment field 'refund_address' must be non-empty string or null"
            )

    fee_bps = obj.get("integrator_fee_bps")
    if fee_bps is not None:
        if type(fee_bps) is not int or fee_bps < 0 or fee_bps > 65535:
            raise CommitmentVerificationError(
                "field 'integrator_fee_bps' must be uint16 integer or null"
            )

    fee_recipient = obj.get("integrator_fee_recipient")
    if fee_recipient is not None and type(fee_recipient) is not str:
        raise CommitmentVerificationError(
            "field 'integrator_fee_recipient' must be string or null"
        )

    fee_consistent = (fee_bps is None and fee_recipient is None) or (
        fee_bps is not None and fee_bps > 0 and fee_recipient is not None and len(fee_recipient) > 0
    )
    if not fee_consistent:
        raise CommitmentVerificationError(
            "integrator_fee_bps and integrator_fee_recipient must both be set (with bps > 0) or both be absent"
        )

    deadline_ns = parse_rfc3339_to_nanos(req_str("deposit_deadline"))
    signed_at_ns = parse_rfc3339_to_nanos(req_str("signed_at"))

    if (
        signed_at_ns < cert_not_before_sec * 1_000_000_000
        or signed_at_ns > cert_not_after_sec * 1_000_000_000
    ):
        raise CommitmentVerificationError(
            "commitment signed_at is outside delegation cert validity window"
        )

    return OrderCommitmentPayload(
        version=ver,
        order_id=order_id,
        quote_id=quote_id,
        format=fmt,
        deposit_address=deposit_address,
        from_asset=from_asset,
        to_asset=to_asset,
        amount_in=amount_in,
        to_address=to_address,
        refund_address=refund_address,
        integrator_fee_bps=fee_bps,
        integrator_fee_recipient=fee_recipient,
        deposit_deadline=format_nanos_as_rfc3339(deadline_ns),
        deposit_deadline_ns=deadline_ns,
        signed_at=format_nanos_as_rfc3339(signed_at_ns),
        signed_at_ns=signed_at_ns,
    )


def _is_ascii_digits(s: str) -> bool:
    return bool(s) and all("0" <= c <= "9" for c in s)


def _validate_amount_in(amount_in: str, fmt: str) -> None:
    if fmt == "raw":
        valid = (
            bool(amount_in)
            and amount_in[0] in "123456789"
            and _is_ascii_digits(amount_in)
            and (
                len(amount_in) < len(U256_MAX_DECIMAL)
                or (len(amount_in) == len(U256_MAX_DECIMAL) and amount_in <= U256_MAX_DECIMAL)
            )
        )
    else:
        parts = amount_in.split(".")
        if len(parts) == 1:
            whole = parts[0]
            valid = (
                bool(whole)
                and (len(whole) == 1 or not whole.startswith("0"))
                and _is_ascii_digits(whole)
                and any(c in "123456789" for c in amount_in)
            )
        elif len(parts) == 2:
            whole, frac = parts
            valid = (
                bool(whole)
                and (len(whole) == 1 or not whole.startswith("0"))
                and _is_ascii_digits(whole)
                and _is_ascii_digits(frac)
                and any(c in "123456789" for c in amount_in)
            )
        else:
            valid = False
    if not valid:
        raise CommitmentVerificationError(f"invalid order amount_in {amount_in!r} for format {fmt!r}")


def parse_rfc3339_to_nanos(s: str) -> int:
    if type(s) is not str:
        raise CommitmentVerificationError("RFC 3339 timestamp must be a string")
    m = RFC3339_RE.fullmatch(s)
    if m is None:
        raise CommitmentVerificationError(f"invalid RFC 3339 timestamp {s!r}")
    year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
    hour, minute, second = int(m.group(4)), int(m.group(5)), int(m.group(6))
    frac = m.group(7)
    tz = m.group(8)
    offset_secs = 0
    if tz != "Z":
        sign = 1 if m.group(9) == "+" else -1
        oh, om = int(m.group(10)), int(m.group(11))
        if oh > 23 or om > 59:
            raise CommitmentVerificationError(f"invalid RFC 3339 offset in {s!r}")
        offset_secs = sign * (oh * 3600 + om * 60)
    try:
        base_secs = calendar_to_epoch_seconds(year, month, day, hour, minute, second) - offset_secs
    except ValueError as exc:
        raise CommitmentVerificationError(str(exc)) from exc
    utc_year = epoch_seconds_to_calendar(base_secs)[0]
    if not (1 <= utc_year <= 9999):
        raise CommitmentVerificationError(
            f"RFC 3339 UTC year {utc_year} outside 0001..=9999"
        )
    nanos = int(frac.ljust(9, "0")) if frac is not None else 0
    return base_secs * 1_000_000_000 + nanos


def format_nanos_as_rfc3339(epoch_ns: int) -> str:
    secs, nanos = divmod(epoch_ns, 1_000_000_000)
    year, month, day, hour, minute, second = epoch_seconds_to_calendar(secs)
    base = f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}"
    if nanos == 0:
        return base + "Z"
    frac = f"{nanos:09d}"
    trimmed = frac.rstrip("0")
    if len(trimmed) <= 3:
        return f"{base}.{frac[:3]}Z"
    if len(trimmed) <= 6:
        return f"{base}.{frac[:6]}Z"
    return f"{base}.{frac}Z"


def _normalize_now_to_nanos(now: datetime.datetime | str | int | None) -> int:
    if now is None:
        dt = datetime.datetime.now(datetime.timezone.utc)
        secs = calendar_to_epoch_seconds(
            dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
        )
        return secs * 1_000_000_000 + dt.microsecond * 1_000
    if type(now) is int:
        return now
    if type(now) is str:
        return parse_rfc3339_to_nanos(now)
    if isinstance(now, datetime.datetime):
        if now.tzinfo is None:
            raise CommitmentVerificationError("now datetime must be timezone-aware")
        utc_dt = now.astimezone(datetime.timezone.utc)
        secs = calendar_to_epoch_seconds(
            utc_dt.year, utc_dt.month, utc_dt.day, utc_dt.hour, utc_dt.minute, utc_dt.second
        )
        return secs * 1_000_000_000 + utc_dt.microsecond * 1_000
    raise CommitmentVerificationError("invalid type for now")
