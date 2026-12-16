//! Offline verifier for Rift ML-DSA-65 (NIST FIPS 204) order commitments
//! backed by RFC 9881 X.509 delegation certificate chains.
//!
//! See `SPEC.md` for the normative verification rules shared identically across
//! the Rust, TypeScript, Go, and Python implementations.

mod der;
pub mod x509;

use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, OnceLock};

use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::{DateTime, Datelike as _, Duration, TimeZone as _, Utc};
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

pub use x509::{ML_DSA_65_OID, ROOT_CA_COMMON_NAME, SIGNER_SAN_DNS};

/// Pinned Rift production Order Commitment Root CA certificate (`key_id = 81f09783d35cbf87`).
pub const PROD_COMMITMENT_ROOT_CERT_PEM: &str = include_str!("../prod-commitment-root.pem");

pub const COMMITMENT_ALGORITHM: &str = "ml-dsa-65";
pub const ORDER_COMMITMENT_VERSION: u32 = 1;
pub const ORDER_COMMITMENT_DOMAIN_PREFIX: &[u8] = b"rift/order-commitment/v1\n";

pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

pub const MAX_CERT_TTL: Duration = Duration::hours(48);
pub const MAX_CERT_CHAIN_LEN: usize = 4;
pub const MAX_CERT_DER_BYTES: usize = 16 * 1024;
pub const MAX_CHAIN_PEM_BYTES: usize = 128 * 1024;
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
pub const MAX_SIGNATURE_B64_BYTES: usize = 8 * 1024;
pub const MAX_ORDER_JSON_BYTES: usize = 256 * 1024;

const U256_MAX_DECIMAL: &str =
    "115792089237316195423570985008687907853269984665640564039457584007913129639935";

const KNOWN_OUTER_FIELDS: &[&str] = &[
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
];

/// Returns the parsed, validated pinned Rift production Root CA certificate.
pub fn prod_root_cert() -> &'static CommitmentRootCert {
    static PROD_ROOT: OnceLock<CommitmentRootCert> = OnceLock::new();
    PROD_ROOT.get_or_init(|| {
        CommitmentRootCert::from_pem(PROD_COMMITMENT_ROOT_CERT_PEM)
            .expect("pinned production commitment root cert is valid")
    })
}

#[derive(Debug, Error)]
pub enum CommitmentError {
    #[error("input `{field}` exceeds maximum allowed size ({max_bytes} bytes)")]
    InputTooLarge {
        field: &'static str,
        max_bytes: usize,
    },

    #[error("invalid base64 for {field}")]
    InvalidBase64 { field: &'static str },

    #[error("non-canonical base64 encoding for {field}")]
    NonCanonicalBase64 { field: &'static str },

    #[error("invalid {field} length: expected {expected} bytes, got {actual}")]
    InvalidLength {
        field: &'static str,
        expected: usize,
        actual: usize,
    },

    #[error("unsupported algorithm `{algorithm}`, expected `{COMMITMENT_ALGORITHM}`")]
    UnsupportedAlgorithm { algorithm: String },

    #[error("invalid {kind} signature")]
    InvalidSignature { kind: &'static str },

    #[error("invalid X.509 certificate: {detail}")]
    InvalidCertificate { detail: String },

    #[error("invalid X.509 certificate chain: {detail}")]
    InvalidCertificateChain { detail: String },

    #[error("invalid {kind} JSON payload: {detail}")]
    InvalidPayloadJson { kind: &'static str, detail: String },

    #[error("unsupported {kind} version {version}, expected {expected}")]
    UnsupportedVersion {
        kind: &'static str,
        version: u32,
        expected: u32,
    },

    #[error("certificate chain reuses an ancestor public key (self-delegation)")]
    SelfDelegation,

    #[error("invalid delegation validity window ({not_before} .. {not_after})")]
    InvalidCertWindow {
        not_before: DateTime<Utc>,
        not_after: DateTime<Utc>,
    },

    #[error("delegation certificate TTL {ttl_secs}s exceeds maximum {}s", MAX_CERT_TTL.num_seconds())]
    CertTtlTooLong { ttl_secs: i64 },

    #[error(
        "commitment signed_at {signed_at} is outside delegation cert window [{not_before}, {not_after}]"
    )]
    SignedOutsideCertWindow {
        signed_at: DateTime<Utc>,
        not_before: DateTime<Utc>,
        not_after: DateTime<Utc>,
    },

    #[error("delegation certificate is not active at {now} (valid [{not_before}, {not_after}])")]
    DelegationCertNotActive {
        now: DateTime<Utc>,
        not_before: DateTime<Utc>,
        not_after: DateTime<Utc>,
    },

    #[error("order commitment field `{field}` must not be empty")]
    EmptyField { field: &'static str },

    #[error("invalid UUID for `{field}`: `{value}`")]
    InvalidUuid { field: &'static str, value: String },

    #[error("invalid RFC 3339 timestamp for `{field}`: `{value}`")]
    InvalidTimestamp { field: &'static str, value: String },

    #[error("invalid order amount_in `{amount_in}` for format `{format}`")]
    InvalidAmount {
        amount_in: String,
        format: AmountFormat,
    },

    #[error(
        "integrator_fee_bps and integrator_fee_recipient must both be set (with bps > 0) or both be absent"
    )]
    InconsistentIntegratorFee,

    #[error("order deposit deadline {deposit_deadline} has passed at {now}")]
    DepositDeadlinePassed {
        deposit_deadline: DateTime<Utc>,
        now: DateTime<Utc>,
    },

    #[error("order response is missing commitment")]
    MissingCommitment,

    #[error("order response field `{field}` mismatch: outer `{outer}` != signed `{signed}`")]
    FieldMismatch {
        field: &'static str,
        outer: String,
        signed: String,
    },

    #[error("expected trade term `{field}` mismatch: expected `{expected}` != signed `{signed}`")]
    ExpectedTermsMismatch {
        field: &'static str,
        expected: String,
        signed: String,
    },
}

/// Amount rendering format used in Rift order requests and responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AmountFormat {
    Raw,
    Formatted,
}

// Strict string-only Deserialize: rejects externally-tagged enum maps like `{"raw": null}`.
impl<'de> Deserialize<'de> for AmountFormat {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AmountFormatVisitor;
        impl Visitor<'_> for AmountFormatVisitor {
            type Value = AmountFormat;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("string \"raw\" or \"formatted\"")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                match v {
                    "raw" => Ok(AmountFormat::Raw),
                    "formatted" => Ok(AmountFormat::Formatted),
                    other => Err(de::Error::invalid_value(de::Unexpected::Str(other), &self)),
                }
            }
        }
        deserializer.deserialize_str(AmountFormatVisitor)
    }
}

impl fmt::Display for AmountFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Raw => f.write_str("raw"),
            Self::Formatted => f.write_str("formatted"),
        }
    }
}

/// Raw 1,952-byte FIPS 204 ML-DSA-65 public key.
#[derive(Clone, PartialEq, Eq)]
pub struct CommitmentPublicKey([u8; ML_DSA_65_PUBLIC_KEY_LEN]);

impl CommitmentPublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CommitmentError> {
        let arr: [u8; ML_DSA_65_PUBLIC_KEY_LEN] =
            bytes
                .try_into()
                .map_err(|_| CommitmentError::InvalidLength {
                    field: "public_key",
                    expected: ML_DSA_65_PUBLIC_KEY_LEN,
                    actual: bytes.len(),
                })?;
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; ML_DSA_65_PUBLIC_KEY_LEN] {
        &self.0
    }

    pub fn to_base64(&self) -> String {
        BASE64.encode(self.0)
    }

    /// Short stable identifier: first 8 bytes of `SHA-256(raw_public_key)` as 16 lowercase hex chars.
    pub fn key_id(&self) -> String {
        let digest = Sha256::digest(self.0);
        hex::encode(&digest[..8])
    }

    /// Full 32-byte `SHA-256(raw_public_key)` as 64 lowercase hex chars.
    pub fn sha256_hex(&self) -> String {
        hex::encode(Sha256::digest(self.0))
    }

    pub(crate) fn verify_raw(
        &self,
        message: &[u8],
        signature: &[u8],
        kind: &'static str,
    ) -> Result<(), CommitmentError> {
        if signature.len() != ML_DSA_65_SIGNATURE_LEN {
            return Err(CommitmentError::InvalidLength {
                field: "signature",
                expected: ML_DSA_65_SIGNATURE_LEN,
                actual: signature.len(),
            });
        }
        UnparsedPublicKey::new(&ML_DSA_65, &self.0)
            .verify(message, signature)
            .map_err(|_| CommitmentError::InvalidSignature { kind })
    }
}

impl fmt::Debug for CommitmentPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CommitmentPublicKey({})", self.key_id())
    }
}

/// Validated self-signed RFC 9881 ML-DSA-65 Root CA X.509 certificate.
#[derive(Clone, PartialEq, Eq)]
pub struct CommitmentRootCert {
    inner: Arc<x509::ParsedRootCert>,
}

impl CommitmentRootCert {
    pub fn from_pem(pem: &str) -> Result<Self, CommitmentError> {
        Ok(Self {
            inner: Arc::new(x509::parse_and_validate_root_pem(pem)?),
        })
    }

    pub fn from_der(der: &[u8]) -> Result<Self, CommitmentError> {
        Ok(Self {
            inner: Arc::new(x509::parse_and_validate_root_der(der, None)?),
        })
    }

    pub fn to_pem(&self) -> &str {
        &self.inner.pem
    }

    pub fn to_der(&self) -> &[u8] {
        &self.inner.der
    }

    pub fn der_sha256_hex(&self) -> String {
        hex::encode(Sha256::digest(&self.inner.der))
    }

    pub fn ski_hex(&self) -> String {
        hex::encode(self.inner.ski)
    }

    pub fn public_key(&self) -> &CommitmentPublicKey {
        &self.inner.public_key
    }

    pub fn key_id(&self) -> String {
        self.inner.public_key.key_id()
    }

    pub fn not_before(&self) -> DateTime<Utc> {
        self.inner.not_before
    }

    pub fn not_after(&self) -> DateTime<Utc> {
        self.inner.not_after
    }
}

impl fmt::Debug for CommitmentRootCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CommitmentRootCert({})", self.key_id())
    }
}

impl FromStr for CommitmentRootCert {
    type Err = CommitmentError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_pem(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDelegationCert {
    pub signer_public_key: CommitmentPublicKey,
    pub san_dns: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

/// Signed order commitment attached to Rift `/order` responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderCommitment {
    pub algorithm: String,
    pub certificate_chain: String,
    pub payload: String,
    pub signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOrderCommitmentPayload {
    version: u32,
    order_id: String,
    quote_id: String,
    format: AmountFormat,
    deposit_address: String,
    from: String,
    to: String,
    amount_in: String,
    to_address: String,
    #[serde(default)]
    refund_address: Option<String>,
    #[serde(default)]
    integrator_fee_bps: Option<u16>,
    #[serde(default)]
    integrator_fee_recipient: Option<String>,
    deposit_deadline: String,
    signed_at: String,
}

/// Authenticated order terms extracted from `OrderCommitment.payload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderCommitmentPayload {
    pub version: u32,
    pub order_id: String,
    pub quote_id: String,
    pub format: AmountFormat,
    pub deposit_address: String,
    pub from: String,
    pub to: String,
    pub amount_in: String,
    pub to_address: String,
    pub refund_address: Option<String>,
    pub integrator_fee_bps: Option<u16>,
    pub integrator_fee_recipient: Option<String>,
    pub deposit_deadline: DateTime<Utc>,
    pub signed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOrderCommitment {
    pub cert: VerifiedDelegationCert,
    pub payload: OrderCommitmentPayload,
}

/// Caller's intended trade parameters required by all pre-deposit verification APIs (SPEC §7).
///
/// Prevents an edge/proxy MITM from substituting a genuinely signed order whose
/// `to_address`, `refund_address`, assets, amount, or fees belong to the attacker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedOrderTerms {
    /// Expected `quote_id` (optional; strongly recommended for `POST /order`).
    #[serde(default)]
    pub quote_id: Option<String>,
    /// Expected `order_id` (optional; recommended for `GET /order/{id}`).
    #[serde(default)]
    pub order_id: Option<String>,
    pub format: AmountFormat,
    pub from: String,
    pub to: String,
    pub amount_in: String,
    pub to_address: String,
    /// Explicit expected creation-time refund address (`None` if you did not pass one).
    #[serde(default)]
    pub refund_address: Option<String>,
    #[serde(default)]
    pub integrator_fee_bps: Option<u16>,
    #[serde(default)]
    pub integrator_fee_recipient: Option<String>,
}

/// Subset of fields from a Rift `/order` JSON response needed for outer-vs-signed cross-checking.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OrderResponse {
    pub id: String,
    pub quote_id: String,
    pub format: AmountFormat,
    pub deposit_address: String,
    pub from: String,
    pub to: String,
    pub amount_in: String,
    pub to_address: String,
    #[serde(default)]
    pub refund_address: Option<String>,
    #[serde(default)]
    pub integrator_fee_bps: Option<u16>,
    #[serde(default)]
    pub integrator_fee_recipient: Option<String>,
    pub deposit_deadline: String,
    #[serde(default)]
    pub commitment: Option<OrderCommitment>,
}

/// Verifies a leaf-first PEM-encoded RFC 9881 X.509 `certificate_chain` bundle
/// offline against the pinned [`CommitmentRootCert`].
pub fn verify_certificate_chain(
    root_cert: &CommitmentRootCert,
    certificate_chain: &str,
) -> Result<VerifiedDelegationCert, CommitmentError> {
    x509::verify_certificate_chain(&root_cert.inner, certificate_chain)
}

/// Verifies an [`OrderCommitment`] offline (X.509 chain + ML-DSA-65 signature + payload invariants).
///
/// Suitable **only** for historical `GET /order/{id}` auditing. Does **not** check
/// wall-clock cert expiry, `deposit_deadline`, or caller intent — payers **MUST** call
/// [`verify_order_commitment_for_deposit`] or [`verify_order_response_json_for_deposit`]
/// before broadcasting funds.
pub fn verify_order_commitment_historical(
    root_cert: &CommitmentRootCert,
    commitment: &OrderCommitment,
) -> Result<VerifiedOrderCommitment, CommitmentError> {
    if commitment.certificate_chain.len() > MAX_CHAIN_PEM_BYTES {
        return Err(CommitmentError::InputTooLarge {
            field: "certificate_chain",
            max_bytes: MAX_CHAIN_PEM_BYTES,
        });
    }
    if commitment.payload.len() > MAX_PAYLOAD_BYTES {
        return Err(CommitmentError::InputTooLarge {
            field: "payload",
            max_bytes: MAX_PAYLOAD_BYTES,
        });
    }
    if commitment.signature.len() > MAX_SIGNATURE_B64_BYTES {
        return Err(CommitmentError::InputTooLarge {
            field: "signature",
            max_bytes: MAX_SIGNATURE_B64_BYTES,
        });
    }
    if commitment.algorithm != COMMITMENT_ALGORITHM {
        return Err(CommitmentError::UnsupportedAlgorithm {
            algorithm: commitment.algorithm.clone(),
        });
    }
    let cert = verify_certificate_chain(root_cert, &commitment.certificate_chain)?;
    let sig_bytes = decode_canonical_base64(&commitment.signature, "signature")?;
    let message = prefixed_message(ORDER_COMMITMENT_DOMAIN_PREFIX, &commitment.payload);
    cert.signer_public_key
        .verify_raw(&message, &sig_bytes, "order commitment")?;

    // Reject JSON arrays (serde structs otherwise deserialize positional arrays!).
    if !first_non_ws_is_brace(&commitment.payload) {
        return Err(CommitmentError::InvalidPayloadJson {
            kind: "order commitment",
            detail: "payload must be a JSON object".to_owned(),
        });
    }
    let raw: RawOrderCommitmentPayload =
        serde_json::from_str(&commitment.payload).map_err(|err| {
            CommitmentError::InvalidPayloadJson {
                kind: "order commitment",
                detail: err.to_string(),
            }
        })?;
    let payload = validate_and_parse_payload(raw, cert.not_before, cert.not_after)?;

    Ok(VerifiedOrderCommitment { cert, payload })
}

/// Pre-deposit verification against caller intent `expected` and wall clock `now`:
/// verifies the RFC 9881 X.509 chain and ML-DSA-65 signature, enforces that the
/// delegation certificate is active at `now`, enforces `now < deposit_deadline`,
/// and checks that every field in `expected` matches the signed payload.
pub fn verify_order_commitment_for_deposit(
    root_cert: &CommitmentRootCert,
    commitment: &OrderCommitment,
    expected: &ExpectedOrderTerms,
    now: DateTime<Utc>,
) -> Result<VerifiedOrderCommitment, CommitmentError> {
    let verified = verify_order_commitment_historical(root_cert, commitment)?;
    let not_before = verified.cert.not_before;
    let not_after = verified.cert.not_after;
    if now < not_before || now > not_after {
        return Err(CommitmentError::DelegationCertNotActive {
            now,
            not_before,
            not_after,
        });
    }
    if now >= verified.payload.deposit_deadline {
        return Err(CommitmentError::DepositDeadlinePassed {
            deposit_deadline: verified.payload.deposit_deadline,
            now,
        });
    }
    check_expected_terms(expected, &verified.payload)?;
    Ok(verified)
}

/// Historical verification of a pre-parsed [`OrderResponse`].
///
/// Prefer [`verify_order_response_json_historical`] when consuming raw HTTP JSON.
pub fn verify_order_response_historical(
    root_cert: &CommitmentRootCert,
    order: &OrderResponse,
) -> Result<VerifiedOrderCommitment, CommitmentError> {
    let commitment = order
        .commitment
        .as_ref()
        .ok_or(CommitmentError::MissingCommitment)?;
    let verified = verify_order_commitment_historical(root_cert, commitment)?;
    check_outer_order_fields(order, &verified.payload, false)?;
    Ok(verified)
}

/// Pre-deposit verification of a pre-parsed [`OrderResponse`] against caller intent `expected` and wall clock `now`.
///
/// Prefer [`verify_order_response_json_for_deposit`] when consuming raw HTTP JSON.
pub fn verify_order_response_for_deposit(
    root_cert: &CommitmentRootCert,
    order: &OrderResponse,
    expected: &ExpectedOrderTerms,
    now: DateTime<Utc>,
) -> Result<VerifiedOrderCommitment, CommitmentError> {
    let commitment = order
        .commitment
        .as_ref()
        .ok_or(CommitmentError::MissingCommitment)?;
    let verified = verify_order_commitment_for_deposit(root_cert, commitment, expected, now)?;
    check_outer_order_fields(order, &verified.payload, true)?;
    Ok(verified)
}

/// Recommended historical entry point for raw HTTP JSON from `GET /order/{id}`.
///
/// Rejects duplicate keys, case-insensitive key collisions with known outer fields,
/// top-level JSON arrays, and trailing tokens before verifying the commitment.
pub fn verify_order_response_json_historical(
    root_cert: &CommitmentRootCert,
    raw_json: &str,
) -> Result<VerifiedOrderCommitment, CommitmentError> {
    let order = parse_strict_order_response_json(raw_json)?;
    verify_order_response_historical(root_cert, &order)
}

/// Recommended pre-deposit entry point for raw HTTP JSON from `POST /order?include_commitment=true`.
///
/// Enforces strict raw-JSON outer parsing, full cryptographic verification, active
/// certificate & deadline checks against `now`, and exact binding to `expected`.
pub fn verify_order_response_json_for_deposit(
    root_cert: &CommitmentRootCert,
    raw_json: &str,
    expected: &ExpectedOrderTerms,
    now: DateTime<Utc>,
) -> Result<VerifiedOrderCommitment, CommitmentError> {
    let order = parse_strict_order_response_json(raw_json)?;
    verify_order_response_for_deposit(root_cert, &order, expected, now)
}

fn first_non_ws_is_brace(s: &str) -> bool {
    s.bytes()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        == Some(b'{')
}

struct StrictOuterJsonVal {
    depth: usize,
    require_object: bool,
    allow_null: bool,
}

impl StrictOuterJsonVal {
    fn check_scalar<E: de::Error>(require_object: bool) -> Result<(), E> {
        if require_object {
            return Err(de::Error::custom("expected JSON object"));
        }
        Ok(())
    }
}

impl<'de> Visitor<'de> for StrictOuterJsonVal {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("strict JSON value")
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        Self::check_scalar(self.require_object)
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        Self::check_scalar(self.require_object)
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        Self::check_scalar(self.require_object)
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        Self::check_scalar(self.require_object)
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
        Self::check_scalar(self.require_object)
    }
    fn visit_none<E: de::Error>(self) -> Result<(), E> {
        Self::check_scalar(self.require_object && !self.allow_null)
    }
    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Self::check_scalar(self.require_object && !self.allow_null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        if self.require_object {
            return Err(de::Error::custom("expected JSON object, got array"));
        }
        while seq
            .next_element_seed(StrictOuterJsonVal {
                depth: self.depth + 1,
                require_object: false,
                allow_null: true,
            })?
            .is_some()
        {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen: HashSet<String> = HashSet::new();
        let top_level = self.depth == 0;
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom(format!("duplicate JSON key `{key}`")));
            }
            if top_level {
                let lower = key.to_ascii_lowercase();
                if KNOWN_OUTER_FIELDS.contains(&lower.as_str()) && key != lower {
                    return Err(de::Error::custom(format!(
                        "case-colliding outer JSON key `{key}`"
                    )));
                }
            }
            let is_commitment = top_level && key == "commitment";
            map.next_value_seed(StrictOuterJsonVal {
                depth: self.depth + 1,
                require_object: is_commitment,
                allow_null: is_commitment,
            })?;
        }
        Ok(())
    }
}

impl<'de> serde::de::DeserializeSeed<'de> for StrictOuterJsonVal {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        if self.depth > 32 {
            return Err(de::Error::custom("JSON nesting depth exceeded"));
        }
        deserializer.deserialize_any(self)
    }
}

/// Walks a JSON value strictly rejecting duplicate keys anywhere, nesting > 32,
/// positional arrays for `commitment`, and top-level keys that case-insensitively
/// collide with known outer fields.
fn validate_strict_outer_json_structure(raw_json: &str) -> Result<(), CommitmentError> {
    if raw_json.len() > MAX_ORDER_JSON_BYTES {
        return Err(CommitmentError::InputTooLarge {
            field: "order_response_json",
            max_bytes: MAX_ORDER_JSON_BYTES,
        });
    }
    if !first_non_ws_is_brace(raw_json) {
        return Err(CommitmentError::InvalidPayloadJson {
            kind: "order response",
            detail: "order response must be a JSON object".to_owned(),
        });
    }
    let mut de = serde_json::Deserializer::from_str(raw_json);
    de::DeserializeSeed::deserialize(
        StrictOuterJsonVal {
            depth: 0,
            require_object: true,
            allow_null: false,
        },
        &mut de,
    )
    .map_err(|e| CommitmentError::InvalidPayloadJson {
        kind: "order response",
        detail: e.to_string(),
    })?;
    de.end().map_err(|e| CommitmentError::InvalidPayloadJson {
        kind: "order response",
        detail: e.to_string(),
    })?;
    Ok(())
}

fn parse_strict_order_response_json(raw_json: &str) -> Result<OrderResponse, CommitmentError> {
    validate_strict_outer_json_structure(raw_json)?;
    serde_json::from_str(raw_json).map_err(|e| CommitmentError::InvalidPayloadJson {
        kind: "order response",
        detail: e.to_string(),
    })
}

fn check_expected_terms(
    expected: &ExpectedOrderTerms,
    p: &OrderCommitmentPayload,
) -> Result<(), CommitmentError> {
    let check = |field: &'static str, exp: &str, signed: &str| {
        if exp != signed {
            return Err(CommitmentError::ExpectedTermsMismatch {
                field,
                expected: exp.to_owned(),
                signed: signed.to_owned(),
            });
        }
        Ok(())
    };

    if let Some(ref exp_quote) = expected.quote_id {
        check("quote_id", exp_quote, &p.quote_id)?;
    }
    if let Some(ref exp_order) = expected.order_id {
        check("order_id", exp_order, &p.order_id)?;
    }
    if expected.format != p.format {
        return Err(CommitmentError::ExpectedTermsMismatch {
            field: "format",
            expected: expected.format.to_string(),
            signed: p.format.to_string(),
        });
    }
    check("from", &expected.from, &p.from)?;
    check("to", &expected.to, &p.to)?;
    check("amount_in", &expected.amount_in, &p.amount_in)?;
    check("to_address", &expected.to_address, &p.to_address)?;

    if expected.refund_address.as_deref() != p.refund_address.as_deref() {
        return Err(CommitmentError::ExpectedTermsMismatch {
            field: "refund_address",
            expected: expected
                .refund_address
                .as_deref()
                .unwrap_or("<none>")
                .to_owned(),
            signed: p.refund_address.as_deref().unwrap_or("<none>").to_owned(),
        });
    }
    if expected.integrator_fee_bps != p.integrator_fee_bps {
        return Err(CommitmentError::ExpectedTermsMismatch {
            field: "integrator_fee_bps",
            expected: expected
                .integrator_fee_bps
                .map_or_else(|| "<none>".to_owned(), |v| v.to_string()),
            signed: p
                .integrator_fee_bps
                .map_or_else(|| "<none>".to_owned(), |v| v.to_string()),
        });
    }
    if expected.integrator_fee_recipient.as_deref() != p.integrator_fee_recipient.as_deref() {
        return Err(CommitmentError::ExpectedTermsMismatch {
            field: "integrator_fee_recipient",
            expected: expected
                .integrator_fee_recipient
                .as_deref()
                .unwrap_or("<none>")
                .to_owned(),
            signed: p
                .integrator_fee_recipient
                .as_deref()
                .unwrap_or("<none>")
                .to_owned(),
        });
    }
    Ok(())
}

fn check_outer_order_fields(
    order: &OrderResponse,
    p: &OrderCommitmentPayload,
    for_deposit: bool,
) -> Result<(), CommitmentError> {
    let check = |field: &'static str, outer: &str, signed: &str| {
        if outer != signed {
            return Err(CommitmentError::FieldMismatch {
                field,
                outer: outer.to_owned(),
                signed: signed.to_owned(),
            });
        }
        Ok(())
    };

    check("id", &order.id, &p.order_id)?;
    check("quote_id", &order.quote_id, &p.quote_id)?;
    if order.format != p.format {
        return Err(CommitmentError::FieldMismatch {
            field: "format",
            outer: order.format.to_string(),
            signed: p.format.to_string(),
        });
    }
    check(
        "deposit_address",
        &order.deposit_address,
        &p.deposit_address,
    )?;
    check("from", &order.from, &p.from)?;
    check("to", &order.to, &p.to)?;
    check("amount_in", &order.amount_in, &p.amount_in)?;
    check("to_address", &order.to_address, &p.to_address)?;

    if (for_deposit || p.refund_address.is_some())
        && order.refund_address.as_deref() != p.refund_address.as_deref()
    {
        return Err(CommitmentError::FieldMismatch {
            field: "refund_address",
            outer: order
                .refund_address
                .as_deref()
                .unwrap_or("<none>")
                .to_owned(),
            signed: p.refund_address.as_deref().unwrap_or("<none>").to_owned(),
        });
    }

    if order.integrator_fee_bps != p.integrator_fee_bps {
        return Err(CommitmentError::FieldMismatch {
            field: "integrator_fee_bps",
            outer: order
                .integrator_fee_bps
                .map_or_else(|| "<none>".to_owned(), |v| v.to_string()),
            signed: p
                .integrator_fee_bps
                .map_or_else(|| "<none>".to_owned(), |v| v.to_string()),
        });
    }
    if order.integrator_fee_recipient.as_deref() != p.integrator_fee_recipient.as_deref() {
        return Err(CommitmentError::FieldMismatch {
            field: "integrator_fee_recipient",
            outer: order
                .integrator_fee_recipient
                .as_deref()
                .unwrap_or("<none>")
                .to_owned(),
            signed: p
                .integrator_fee_recipient
                .as_deref()
                .unwrap_or("<none>")
                .to_owned(),
        });
    }

    let outer_deadline = parse_rfc3339_strict(&order.deposit_deadline, "deposit_deadline")?;
    if outer_deadline != p.deposit_deadline {
        return Err(CommitmentError::FieldMismatch {
            field: "deposit_deadline",
            outer: order.deposit_deadline.clone(),
            signed: p.deposit_deadline.to_rfc3339(),
        });
    }
    Ok(())
}

fn validate_and_parse_payload(
    raw: RawOrderCommitmentPayload,
    cert_not_before: DateTime<Utc>,
    cert_not_after: DateTime<Utc>,
) -> Result<OrderCommitmentPayload, CommitmentError> {
    if raw.version != ORDER_COMMITMENT_VERSION {
        return Err(CommitmentError::UnsupportedVersion {
            kind: "order commitment",
            version: raw.version,
            expected: ORDER_COMMITMENT_VERSION,
        });
    }
    if !is_canonical_lowercase_uuid(&raw.order_id) {
        return Err(CommitmentError::InvalidUuid {
            field: "order_id",
            value: raw.order_id,
        });
    }
    if !is_canonical_lowercase_uuid(&raw.quote_id) {
        return Err(CommitmentError::InvalidUuid {
            field: "quote_id",
            value: raw.quote_id,
        });
    }
    for (field, value) in [
        ("deposit_address", raw.deposit_address.as_str()),
        ("from", raw.from.as_str()),
        ("to", raw.to.as_str()),
        ("to_address", raw.to_address.as_str()),
    ] {
        if value.is_empty() {
            return Err(CommitmentError::EmptyField { field });
        }
    }
    if let Some(ref refund) = raw.refund_address
        && refund.is_empty()
    {
        return Err(CommitmentError::EmptyField {
            field: "refund_address",
        });
    }
    validate_amount_in(&raw.amount_in, raw.format)?;

    let deposit_deadline = parse_rfc3339_strict(&raw.deposit_deadline, "deposit_deadline")?;
    let signed_at = parse_rfc3339_strict(&raw.signed_at, "signed_at")?;

    if signed_at < cert_not_before || signed_at > cert_not_after {
        return Err(CommitmentError::SignedOutsideCertWindow {
            signed_at,
            not_before: cert_not_before,
            not_after: cert_not_after,
        });
    }
    let fee_consistent = match (raw.integrator_fee_bps, &raw.integrator_fee_recipient) {
        (None, None) => true,
        (Some(bps), Some(recipient)) => bps > 0 && !recipient.is_empty(),
        _ => false,
    };
    if !fee_consistent {
        return Err(CommitmentError::InconsistentIntegratorFee);
    }

    Ok(OrderCommitmentPayload {
        version: raw.version,
        order_id: raw.order_id,
        quote_id: raw.quote_id,
        format: raw.format,
        deposit_address: raw.deposit_address,
        from: raw.from,
        to: raw.to,
        amount_in: raw.amount_in,
        to_address: raw.to_address,
        refund_address: raw.refund_address,
        integrator_fee_bps: raw.integrator_fee_bps,
        integrator_fee_recipient: raw.integrator_fee_recipient,
        deposit_deadline,
        signed_at,
    })
}

fn is_canonical_lowercase_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if c != b'-' {
                return false;
            }
        } else if !matches!(c, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    true
}

fn validate_amount_in(amount_in: &str, format: AmountFormat) -> Result<(), CommitmentError> {
    let valid = match format {
        AmountFormat::Raw => {
            !amount_in.is_empty()
                && !amount_in.starts_with('0')
                && amount_in.bytes().all(|b| b.is_ascii_digit())
                && (amount_in.len() < U256_MAX_DECIMAL.len()
                    || (amount_in.len() == U256_MAX_DECIMAL.len() && amount_in <= U256_MAX_DECIMAL))
        }
        AmountFormat::Formatted => {
            let mut parts = amount_in.split('.');
            match (parts.next(), parts.next(), parts.next()) {
                (Some(whole), frac, None) => {
                    !whole.is_empty()
                        && (whole.len() == 1 || !whole.starts_with('0'))
                        && whole.bytes().all(|b| b.is_ascii_digit())
                        && frac
                            .is_none_or(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()))
                        && amount_in.bytes().any(|b| matches!(b, b'1'..=b'9'))
                }
                _ => false,
            }
        }
    };
    if !valid {
        return Err(CommitmentError::InvalidAmount {
            amount_in: amount_in.to_owned(),
            format,
        });
    }
    Ok(())
}

/// Strictly parses an RFC 3339 timestamp per SPEC §6.1:
/// `YYYY-MM-DDTHH:MM:SS(.frac)?(Z|[+-]HH:MM)` with ASCII digits, uppercase `T`/`Z`,
/// 1..=9 optional fractional digits, and year in `0001..=9999` both before and after UTC conversion.
pub fn parse_rfc3339_strict(
    s: &str,
    field: &'static str,
) -> Result<DateTime<Utc>, CommitmentError> {
    let invalid = || CommitmentError::InvalidTimestamp {
        field,
        value: s.to_owned(),
    };
    let b = s.as_bytes();
    if b.len() < 20 {
        return Err(invalid());
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return Err(invalid());
    }
    let parse_digits = |slice: &[u8]| -> Option<u32> {
        let mut acc: u32 = 0;
        for &c in slice {
            if !c.is_ascii_digit() {
                return None;
            }
            acc = acc.checked_mul(10)?.checked_add(u32::from(c - b'0'))?;
        }
        Some(acc)
    };

    let year = i32::try_from(parse_digits(&b[0..4]).ok_or_else(invalid)?).map_err(|_| invalid())?;
    let month = parse_digits(&b[5..7]).ok_or_else(invalid)?;
    let day = parse_digits(&b[8..10]).ok_or_else(invalid)?;
    let hour = parse_digits(&b[11..13]).ok_or_else(invalid)?;
    let minute = parse_digits(&b[14..16]).ok_or_else(invalid)?;
    let second = parse_digits(&b[17..19]).ok_or_else(invalid)?;
    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(invalid());
    }

    let mut pos = 19;
    let mut nanos: u32 = 0;
    if pos < b.len() && b[pos] == b'.' {
        pos += 1;
        let frac_start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        let frac_len = pos - frac_start;
        if frac_len == 0 || frac_len > 9 {
            return Err(invalid());
        }
        let mut scale: u32 = 100_000_000;
        for &c in &b[frac_start..pos] {
            nanos += u32::from(c - b'0') * scale;
            scale /= 10;
        }
    }

    let offset_secs: i64 = match b.get(pos) {
        Some(b'Z') if pos + 1 == b.len() => 0,
        Some(&sign @ (b'+' | b'-')) if pos + 6 == b.len() && b[pos + 3] == b':' => {
            let oh = parse_digits(&b[pos + 1..pos + 3]).ok_or_else(invalid)?;
            let om = parse_digits(&b[pos + 4..pos + 6]).ok_or_else(invalid)?;
            if oh > 23 || om > 59 {
                return Err(invalid());
            }
            let total = i64::from(oh) * 3600 + i64::from(om) * 60;
            if sign == b'+' { total } else { -total }
        }
        _ => return Err(invalid()),
    };

    let naive = chrono::NaiveDate::from_ymd_opt(year, month, day)
        .and_then(|d| d.and_hms_nano_opt(hour, minute, second, nanos))
        .ok_or_else(invalid)?;
    let utc_naive = naive
        .checked_sub_signed(Duration::seconds(offset_secs))
        .ok_or_else(invalid)?;
    if !(1..=9999).contains(&utc_naive.year()) {
        return Err(invalid());
    }
    Ok(Utc.from_utc_datetime(&utc_naive))
}

pub(crate) fn decode_canonical_base64(
    encoded: &str,
    field: &'static str,
) -> Result<Vec<u8>, CommitmentError> {
    if !encoded.len().is_multiple_of(4)
        || !encoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return Err(CommitmentError::InvalidBase64 { field });
    }
    let bytes = BASE64
        .decode(encoded)
        .map_err(|_| CommitmentError::InvalidBase64 { field })?;
    if BASE64.encode(&bytes) != encoded {
        return Err(CommitmentError::NonCanonicalBase64 { field });
    }
    Ok(bytes)
}

fn prefixed_message(domain_prefix: &[u8], payload: &str) -> Vec<u8> {
    let mut message = Vec::with_capacity(domain_prefix.len() + payload.len());
    message.extend_from_slice(domain_prefix);
    message.extend_from_slice(payload.as_bytes());
    message
}
