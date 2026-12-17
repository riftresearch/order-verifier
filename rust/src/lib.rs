//! Offline verifier for Rift ML-DSA-65 (FIPS 204) + RFC 9881 X.509 order commitments (`SPEC.md`).

use std::fmt;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::DateTime;
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use serde::{Deserialize, Deserializer, Serialize, de};
use webpki::aws_lc_rs::ML_DSA_65;
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

#[cfg(feature = "test-helpers")]
pub mod test_helpers;

pub const PROD_ROOT_CERT_PEM: &str = include_str!("../prod-commitment-root.pem");
pub const SIGNER_SAN_DNS: &str = "order-commitment-signer.rift.internal";
pub const ALGORITHM: &str = "ml-dsa-65";
pub const DOMAIN_PREFIX: &[u8] = b"rift/order-commitment/v1\n";

const MAX_CHAIN_LEN: usize = 4;
const MAX_CHAIN_PEM_BYTES: usize = 128 * 1024;
const MAX_CERT_DER_BYTES: usize = 16 * 1024;
const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
const MAX_SIG_B64_BYTES: usize = 8 * 1024;
const SIG_LEN: usize = 3309;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}

fn err(msg: impl Into<String>) -> Error {
    Error(msg.into())
}
fn ensure(cond: bool, msg: &str) -> Result<(), Error> {
    if cond { Ok(()) } else { Err(err(msg)) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AmountFormat {
    Raw,
    Formatted,
}

impl<'de> Deserialize<'de> for AmountFormat {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match String::deserialize(d)?.as_str() {
            "raw" => Ok(Self::Raw),
            "formatted" => Ok(Self::Formatted),
            _ => Err(de::Error::custom("format must be \"raw\" or \"formatted\"")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderCommitment {
    pub algorithm: String,
    pub certificate_chain: String,
    pub payload: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedOrderTerms {
    pub quote_id: Option<String>,
    pub order_id: Option<String>,
    pub format: AmountFormat,
    pub from: String,
    pub to: String,
    pub quoted_amount_in: String,
    pub to_address: String,
    pub refund_address: Option<String>,
    pub integrator_fee_bps: Option<u16>,
    pub integrator_fee_recipient: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderPayload {
    pub version: u32,
    pub order_id: String,
    pub quote_id: String,
    pub format: AmountFormat,
    pub deposit_address: String,
    pub from: String,
    pub to: String,
    pub quoted_amount_in: String,
    pub to_address: String,
    #[serde(default)]
    pub refund_address: Option<String>,
    #[serde(default)]
    pub integrator_fee_bps: Option<u16>,
    #[serde(default)]
    pub integrator_fee_recipient: Option<String>,
    #[serde(deserialize_with = "de_rfc3339")]
    pub deposit_deadline: SystemTime,
    #[serde(deserialize_with = "de_rfc3339")]
    pub signed_at: SystemTime,
}

#[derive(Debug, Clone)]
pub struct RootCert(TrustAnchor<'static>);

impl RootCert {
    pub fn from_pem(pem: &str) -> Result<Self, Error> {
        let certs = parse_pem(pem, 1)?;
        let anchor = anchor_from_trusted_cert(&certs[0]).map_err(|e| err(e.to_string()))?;
        Ok(Self(anchor.to_owned()))
    }
}

pub fn prod_root_cert() -> &'static RootCert {
    static ROOT: OnceLock<RootCert> = OnceLock::new();
    ROOT.get_or_init(|| RootCert::from_pem(PROD_ROOT_CERT_PEM).expect("pinned prod root is valid"))
}

pub fn verify(
    root: &RootCert,
    c: &OrderCommitment,
    exp: &ExpectedOrderTerms,
    now: SystemTime,
) -> Result<OrderPayload, Error> {
    ensure(c.payload.len() <= MAX_PAYLOAD_BYTES, "payload too large")?;
    ensure(
        c.signature.len() <= MAX_SIG_B64_BYTES,
        "signature too large",
    )?;
    ensure(c.algorithm == ALGORITHM, "unsupported algorithm")?;

    let chain = parse_pem(&c.certificate_chain, MAX_CHAIN_LEN)?;
    let leaf = EndEntityCert::try_from(&chain[0]).map_err(|e| err(e.to_string()))?;
    let secs = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| err("timestamp before Unix epoch"))?
        .as_secs();
    let t = UnixTime::since_unix_epoch(Duration::from_secs(secs));
    leaf.verify_for_usage(
        &[ML_DSA_65],
        std::slice::from_ref(&root.0),
        &chain[1..],
        t,
        KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|e| err(e.to_string()))?;
    let dns = ServerName::try_from(SIGNER_SAN_DNS).expect("valid static DNS name");
    leaf.verify_is_valid_for_subject_name(&dns)
        .map_err(|e| err(e.to_string()))?;

    let sig = B64
        .decode(&c.signature)
        .map_err(|_| err("invalid base64 signature"))?;
    ensure(sig.len() == SIG_LEN, "invalid signature length")?;
    let mut msg = Vec::with_capacity(DOMAIN_PREFIX.len() + c.payload.len());
    msg.extend_from_slice(DOMAIN_PREFIX);
    msg.extend_from_slice(c.payload.as_bytes());
    leaf.verify_signature(ML_DSA_65, &msg, &sig)
        .map_err(|e| err(e.to_string()))?;

    let p: OrderPayload = serde_json::from_str(&c.payload).map_err(|e| err(e.to_string()))?;
    ensure(p.version == 1, "unsupported payload version")?;
    let req = [
        &p.order_id,
        &p.quote_id,
        &p.deposit_address,
        &p.from,
        &p.to,
        &p.quoted_amount_in,
        &p.to_address,
    ];
    ensure(
        req.into_iter().all(|f| !f.is_empty()),
        "empty required payload field",
    )?;
    let checks = [
        (
            "quote_id",
            exp.quote_id.as_deref().is_none_or(|q| q == p.quote_id),
        ),
        (
            "order_id",
            exp.order_id.as_deref().is_none_or(|o| o == p.order_id),
        ),
        ("format", exp.format == p.format),
        ("from", same_asset(&exp.from, &p.from)),
        ("to", same_asset(&exp.to, &p.to)),
        (
            "quoted_amount_in",
            exp.quoted_amount_in == p.quoted_amount_in,
        ),
        ("to_address", same_addr(&exp.to_address, &p.to_address)),
        (
            "refund_address",
            same_opt_addr(exp.refund_address.as_deref(), p.refund_address.as_deref()),
        ),
        (
            "integrator_fee_bps",
            exp.integrator_fee_bps == p.integrator_fee_bps,
        ),
        (
            "integrator_fee_recipient",
            same_opt_addr(
                exp.integrator_fee_recipient.as_deref(),
                p.integrator_fee_recipient.as_deref(),
            ),
        ),
    ];
    if let Some((field, _)) = checks.into_iter().find(|&(_, ok)| !ok) {
        return Err(err(format!("expected order term mismatch: {field}")));
    }
    Ok(p)
}

fn is_sol_mint(s: &str) -> bool {
    (32..=44).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l'))
}

fn same_asset(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let (Some((ca, ta)), Some((cb, tb))) = (a.split_once('.'), b.split_once('.')) else {
        return false;
    };
    if !ca.eq_ignore_ascii_case(cb) {
        return false;
    }
    if ca.eq_ignore_ascii_case("solana") && (is_sol_mint(ta) || is_sol_mint(tb)) {
        ta == tb
    } else {
        ta.eq_ignore_ascii_case(tb)
    }
}

fn is_evm_addr(s: &str) -> bool {
    s.len() == 42 && s.starts_with("0x") && s.as_bytes()[2..].iter().all(u8::is_ascii_hexdigit)
}

fn same_addr(a: &str, b: &str) -> bool {
    a == b || (is_evm_addr(a) && is_evm_addr(b) && a.eq_ignore_ascii_case(b))
}

fn same_opt_addr(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => same_addr(a, b),
        _ => false,
    }
}

fn de_rfc3339<'de, D: Deserializer<'de>>(d: D) -> Result<SystemTime, D::Error> {
    let dt = DateTime::parse_from_rfc3339(&String::deserialize(d)?).map_err(de::Error::custom)?;
    let nanos = dt.timestamp_subsec_nanos();
    if nanos >= 1_000_000_000 {
        return Err(de::Error::custom("leap seconds are not allowed"));
    }
    let t = match u64::try_from(dt.timestamp()) {
        Ok(s) => UNIX_EPOCH.checked_add(Duration::new(s, nanos)),
        Err(_) => UNIX_EPOCH
            .checked_sub(Duration::from_secs(dt.timestamp().unsigned_abs()))
            .and_then(|t| t.checked_add(Duration::from_nanos(u64::from(nanos)))),
    };
    t.ok_or_else(|| de::Error::custom("timestamp out of range"))
}

fn parse_pem(pem: &str, max_blocks: usize) -> Result<Vec<CertificateDer<'static>>, Error> {
    ensure(pem.len() <= MAX_CHAIN_PEM_BYTES, "PEM too large")?;
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| err(e.to_string()))?;
    ensure(
        !certs.is_empty() && certs.len() <= max_blocks,
        "invalid certificate count",
    )?;
    ensure(
        certs.iter().all(|c| c.len() <= MAX_CERT_DER_BYTES),
        "cert DER too large",
    )?;
    Ok(certs)
}
