use std::collections::HashSet;

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest as aws_digest};
use chrono::{DateTime, Duration, Utc};

use crate::der::{
    DerElement, TAG_BIT_STRING, TAG_BOOLEAN, TAG_INTEGER, TAG_OCTET_STRING, TAG_SEQUENCE,
    parse_der_bit_string, parse_der_boolean, parse_der_ia5_string,
    parse_der_non_negative_small_int, parse_der_oid, parse_der_time_strict,
    parse_exact_der_element, read_children, validate_canonical_der_tree,
    validate_der_integer_bytes, validate_positive_serial, validate_x500_name,
};
use crate::{
    CommitmentError, CommitmentPublicKey, MAX_CERT_CHAIN_LEN, MAX_CERT_DER_BYTES, MAX_CERT_TTL,
    MAX_CHAIN_PEM_BYTES, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN, VerifiedDelegationCert,
    decode_canonical_base64,
};

/// RFC 9881 `id-ml-dsa-65` OID (`2.16.840.1.101.3.4.3.18`).
pub const ML_DSA_65_OID: &str = "2.16.840.1.101.3.4.3.18";

pub const ROOT_CA_COMMON_NAME: &str = "Rift Order Commitment Root";
pub const SIGNER_SAN_DNS: &str = "order-commitment-signer.rift.internal";

const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_KEY_USAGE: &str = "2.5.29.15";
const OID_SUBJECT_ALT_NAME: &str = "2.5.29.17";
const OID_SUBJECT_KEY_IDENTIFIER: &str = "2.5.29.14";
const OID_AUTHORITY_KEY_IDENTIFIER: &str = "2.5.29.35";

const PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END: &str = "-----END CERTIFICATE-----";

const ASCII_WS: [char; 4] = [' ', '\t', '\r', '\n'];

const KU_DIGITAL_SIGNATURE: usize = 0;
const KU_CONTENT_COMMITMENT: usize = 1;
const KU_KEY_ENCIPHERMENT: usize = 2;
const KU_DATA_ENCIPHERMENT: usize = 3;
const KU_KEY_AGREEMENT: usize = 4;
const KU_KEY_CERT_SIGN: usize = 5;
const KU_ENCIPHER_ONLY: usize = 7;
const KU_DECIPHER_ONLY: usize = 8;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ParsedRootCert {
    pub(crate) pem: String,
    pub(crate) der: Vec<u8>,
    pub(crate) subject_der: Vec<u8>,
    pub(crate) public_key: CommitmentPublicKey,
    pub(crate) ski: [u8; 20],
    pub(crate) not_before: DateTime<Utc>,
    pub(crate) not_after: DateTime<Utc>,
    pub(crate) path_len_constraint: Option<u8>,
}

pub(crate) fn subject_key_identifier(public_key: &CommitmentPublicKey) -> [u8; 20] {
    aws_digest(&SHA1_FOR_LEGACY_USE_ONLY, public_key.as_bytes())
        .as_ref()
        .try_into()
        .expect("SHA-1 digest is 20 bytes")
}

fn trim_ascii_ws(s: &str) -> &str {
    s.trim_matches(ASCII_WS)
}

fn trim_start_ascii_ws(s: &str) -> &str {
    s.trim_start_matches(ASCII_WS)
}

/// Strictly decodes a single PEM `CERTIFICATE` block (SPEC §2.2).
pub(crate) fn decode_strict_pem_der(pem: &str) -> Result<Vec<u8>, CommitmentError> {
    if pem.len() > MAX_CERT_DER_BYTES * 2 {
        return Err(CommitmentError::InvalidCertificate {
            detail: "PEM certificate exceeds maximum allowed size".to_owned(),
        });
    }
    let trimmed = trim_ascii_ws(pem);
    let after_begin =
        trimmed
            .strip_prefix(PEM_BEGIN)
            .ok_or_else(|| CommitmentError::InvalidCertificate {
                detail: "expected a single PEM CERTIFICATE block".to_owned(),
            })?;
    let body_and_end = after_begin
        .strip_prefix("\r\n")
        .or_else(|| after_begin.strip_prefix('\n'))
        .ok_or_else(|| CommitmentError::InvalidCertificate {
            detail: "PEM BEGIN header must be followed by a newline".to_owned(),
        })?;
    let body_with_nl =
        body_and_end
            .strip_suffix(PEM_END)
            .ok_or_else(|| CommitmentError::InvalidCertificate {
                detail: "expected a single PEM CERTIFICATE block".to_owned(),
            })?;
    let body =
        body_with_nl
            .strip_suffix('\n')
            .ok_or_else(|| CommitmentError::InvalidCertificate {
                detail: "PEM END footer must be preceded by a newline".to_owned(),
            })?;

    if body.is_empty() {
        return Err(CommitmentError::InvalidCertificate {
            detail: "empty PEM CERTIFICATE body".to_owned(),
        });
    }

    let mut joined = String::with_capacity(body.len());
    for raw_line in body.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() || line.contains('\r') {
            return Err(CommitmentError::InvalidCertificate {
                detail: "invalid line ending or blank line inside PEM CERTIFICATE body".to_owned(),
            });
        }
        joined.push_str(line);
    }

    let der = decode_canonical_base64(&joined, "certificate").map_err(|_| {
        CommitmentError::InvalidCertificate {
            detail: "invalid or non-canonical base64 in PEM CERTIFICATE block".to_owned(),
        }
    })?;
    if der.len() > MAX_CERT_DER_BYTES {
        return Err(CommitmentError::InvalidCertificate {
            detail: format!("certificate DER exceeds maximum {MAX_CERT_DER_BYTES} bytes"),
        });
    }
    Ok(der)
}

/// Strictly decodes 1..=`MAX_CERT_CHAIN_LEN` PEM `CERTIFICATE` blocks (SPEC §2.2).
pub(crate) fn decode_strict_pem_chain(pem: &str) -> Result<Vec<Vec<u8>>, CommitmentError> {
    if pem.len() > MAX_CHAIN_PEM_BYTES {
        return Err(CommitmentError::InvalidCertificateChain {
            detail: format!("certificate_chain exceeds maximum {MAX_CHAIN_PEM_BYTES} bytes"),
        });
    }
    let mut rest = trim_ascii_ws(pem);
    if rest.is_empty() {
        return Err(CommitmentError::InvalidCertificateChain {
            detail: "certificate_chain must not be empty".to_owned(),
        });
    }
    let mut ders = Vec::new();
    while !rest.is_empty() {
        if !rest.starts_with(PEM_BEGIN) {
            return Err(CommitmentError::InvalidCertificateChain {
                detail: "certificate_chain must contain only PEM CERTIFICATE blocks".to_owned(),
            });
        }
        let end_pos =
            rest.find(PEM_END)
                .ok_or_else(|| CommitmentError::InvalidCertificateChain {
                    detail: "unterminated PEM CERTIFICATE block in certificate_chain".to_owned(),
                })?;
        let block_end = end_pos + PEM_END.len();
        if ders.len() >= MAX_CERT_CHAIN_LEN {
            return Err(CommitmentError::InvalidCertificateChain {
                detail: format!("certificate_chain exceeds maximum length {MAX_CERT_CHAIN_LEN}"),
            });
        }
        let after = &rest[block_end..];
        if !after.is_empty() && !matches!(after.as_bytes()[0], b' ' | b'\t' | b'\r' | b'\n') {
            return Err(CommitmentError::InvalidCertificateChain {
                detail: "trailing garbage after PEM END footer".to_owned(),
            });
        }
        ders.push(decode_strict_pem_der(&rest[..block_end])?);
        rest = trim_start_ascii_ws(after);
    }
    Ok(ders)
}

struct KeyUsageBits {
    total_bits: usize,
    bytes: Vec<u8>,
}

impl KeyUsageBits {
    fn has_bit(&self, bit: usize) -> bool {
        if bit >= self.total_bits {
            return false;
        }
        (self.bytes[bit >> 3] & (0x80 >> (bit & 7))) != 0
    }
}

struct ParsedExtensions {
    basic_constraints: Option<(bool, bool, Option<u8>)>, // (critical, ca, path_len)
    key_usage: Option<KeyUsageBits>,
    san_dns_names: Option<Vec<String>>,
    ski: Option<Vec<u8>>,
    aki: Option<Vec<u8>>,
}

struct ParsedCert<'a> {
    tbs_raw: &'a [u8],
    issuer_raw: &'a [u8],
    subject_raw: &'a [u8],
    public_key: CommitmentPublicKey,
    signature: &'a [u8],
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    exts: ParsedExtensions,
}

fn check_ml_dsa_65_alg(el: DerElement<'_>, field: &'static str) -> Result<(), CommitmentError> {
    if el.tag != TAG_SEQUENCE {
        return Err(CommitmentError::InvalidCertificate {
            detail: format!("{field}: expected AlgorithmIdentifier SEQUENCE"),
        });
    }
    let children = read_children(el)?;
    if children.len() != 1 {
        return Err(CommitmentError::InvalidCertificate {
            detail: format!("{field} must be RFC 9881 ML-DSA-65 with absent parameters"),
        });
    }
    let oid = parse_der_oid(children[0])?;
    if oid != ML_DSA_65_OID {
        return Err(CommitmentError::InvalidCertificate {
            detail: format!("{field} must be RFC 9881 ML-DSA-65 ({ML_DSA_65_OID}), got {oid}"),
        });
    }
    Ok(())
}

fn parse_basic_constraints_ext(raw: &[u8]) -> Result<(bool, Option<u8>), CommitmentError> {
    let seq = parse_exact_der_element(raw, TAG_SEQUENCE)?;
    let children = read_children(seq)?;
    let mut idx = 0;
    let mut ca = false;
    let mut path_len: Option<u8> = None;

    if idx < children.len() && children[idx].tag == TAG_BOOLEAN {
        let v = parse_der_boolean(children[idx])?;
        if !v {
            return Err(CommitmentError::InvalidCertificate {
                detail: "BasicConstraints: non-canonical explicit cA=FALSE".to_owned(),
            });
        }
        ca = true;
        idx += 1;
    }
    if idx < children.len() && children[idx].tag == TAG_INTEGER {
        let pl = parse_der_non_negative_small_int(children[idx], 255)?;
        path_len = Some(u8::try_from(pl).expect("pl <= 255"));
        idx += 1;
    }
    if idx != children.len() {
        return Err(CommitmentError::InvalidCertificate {
            detail: "BasicConstraints: unexpected trailing element".to_owned(),
        });
    }
    if !ca && path_len.is_some() {
        return Err(CommitmentError::InvalidCertificate {
            detail: "BasicConstraints: pathLenConstraint forbidden when cA=false".to_owned(),
        });
    }
    Ok((ca, path_len))
}

fn parse_key_usage_ext(raw: &[u8]) -> Result<KeyUsageBits, CommitmentError> {
    let el = parse_exact_der_element(raw, TAG_BIT_STRING)?;
    let (unused, data) = parse_der_bit_string(el)?;
    if data.is_empty() {
        return Err(CommitmentError::InvalidCertificate {
            detail: "KeyUsage must not be empty".to_owned(),
        });
    }
    if (data[data.len() - 1] & (1_u8 << unused)) == 0 {
        return Err(CommitmentError::InvalidCertificate {
            detail: "KeyUsage: non-canonical DER bit string (trailing zero bit)".to_owned(),
        });
    }
    let total_bits = data.len() * 8 - usize::from(unused);
    if total_bits > 9 {
        return Err(CommitmentError::InvalidCertificate {
            detail: "KeyUsage contains undefined bits beyond bit 8".to_owned(),
        });
    }
    let ku = KeyUsageBits {
        total_bits,
        bytes: data.to_vec(),
    };
    // RFC 9881 §5: encryption and key-agreement usages are prohibited on ML-DSA keys.
    for forbidden in [
        KU_KEY_ENCIPHERMENT,
        KU_DATA_ENCIPHERMENT,
        KU_KEY_AGREEMENT,
        KU_ENCIPHER_ONLY,
        KU_DECIPHER_ONLY,
    ] {
        if ku.has_bit(forbidden) {
            return Err(CommitmentError::InvalidCertificate {
                detail: "KeyUsage sets a bit prohibited for ML-DSA by RFC 9881 §5".to_owned(),
            });
        }
    }
    Ok(ku)
}

fn parse_san_ext(raw: &[u8]) -> Result<Vec<String>, CommitmentError> {
    let seq = parse_exact_der_element(raw, TAG_SEQUENCE)?;
    let children = read_children(seq)?;
    if children.is_empty() {
        return Err(CommitmentError::InvalidCertificate {
            detail: "SubjectAltName must not be empty".to_owned(),
        });
    }
    let mut dns_names = Vec::new();
    for gn in children {
        match gn.tag {
            0x82 => dns_names.push(parse_der_ia5_string(gn)?.to_owned()),
            0xa0 | 0x81 | 0xa3 | 0xa4 | 0xa5 | 0x86 | 0x87 | 0x88 => {
                validate_canonical_der_tree(gn, 0)?;
            }
            other => {
                return Err(CommitmentError::InvalidCertificate {
                    detail: format!("SubjectAltName: unexpected GeneralName tag 0x{other:02x}"),
                });
            }
        }
    }
    Ok(dns_names)
}

fn parse_ski_ext(raw: &[u8]) -> Result<Vec<u8>, CommitmentError> {
    let el = parse_exact_der_element(raw, TAG_OCTET_STRING)?;
    if el.value.is_empty() {
        return Err(CommitmentError::InvalidCertificate {
            detail: "SubjectKeyIdentifier must not be empty".to_owned(),
        });
    }
    Ok(el.value.to_vec())
}

fn parse_aki_ext(raw: &[u8]) -> Result<Option<Vec<u8>>, CommitmentError> {
    let seq = parse_exact_der_element(raw, TAG_SEQUENCE)?;
    let children = read_children(seq)?;
    let mut key_id: Option<Vec<u8>> = None;
    let mut has_issuer = false;
    let mut has_serial = false;
    let mut last_order: i32 = -1;
    for child in children {
        match child.tag {
            0x80 => {
                if last_order >= 0 {
                    return Err(CommitmentError::InvalidCertificate {
                        detail: "AuthorityKeyIdentifier: duplicate/out-of-order keyIdentifier"
                            .to_owned(),
                    });
                }
                if child.value.is_empty() {
                    return Err(CommitmentError::InvalidCertificate {
                        detail: "AuthorityKeyIdentifier keyIdentifier must not be empty".to_owned(),
                    });
                }
                last_order = 0;
                key_id = Some(child.value.to_vec());
            }
            0xa1 => {
                if last_order >= 1 {
                    return Err(CommitmentError::InvalidCertificate {
                        detail: "AuthorityKeyIdentifier: duplicate/out-of-order issuer".to_owned(),
                    });
                }
                last_order = 1;
                has_issuer = true;
                validate_canonical_der_tree(child, 0)?;
            }
            0x82 => {
                if last_order >= 2 {
                    return Err(CommitmentError::InvalidCertificate {
                        detail: "AuthorityKeyIdentifier: duplicate/out-of-order serial".to_owned(),
                    });
                }
                validate_der_integer_bytes(child.value)?;
                last_order = 2;
                has_serial = true;
            }
            other => {
                return Err(CommitmentError::InvalidCertificate {
                    detail: format!("AuthorityKeyIdentifier: unexpected tag 0x{other:02x}"),
                });
            }
        }
    }
    if has_issuer != has_serial {
        return Err(CommitmentError::InvalidCertificate {
            detail:
                "AuthorityKeyIdentifier: issuer and serial must both be present or both be absent"
                    .to_owned(),
        });
    }
    Ok(key_id)
}

fn parse_extensions(ext_wrapper: DerElement<'_>) -> Result<ParsedExtensions, CommitmentError> {
    let wrapper_children = read_children(ext_wrapper)?;
    if wrapper_children.len() != 1 || wrapper_children[0].tag != TAG_SEQUENCE {
        return Err(CommitmentError::InvalidCertificate {
            detail: "X.509 extensions wrapper must contain a single SEQUENCE".to_owned(),
        });
    }
    let exts = read_children(wrapper_children[0])?;
    if exts.is_empty() {
        return Err(CommitmentError::InvalidCertificate {
            detail: "X.509 extensions SEQUENCE must not be empty".to_owned(),
        });
    }

    let mut seen = HashSet::new();
    let mut parsed = ParsedExtensions {
        basic_constraints: None,
        key_usage: None,
        san_dns_names: None,
        ski: None,
        aki: None,
    };

    for ext_el in exts {
        if ext_el.tag != TAG_SEQUENCE {
            return Err(CommitmentError::InvalidCertificate {
                detail: "X.509 extension must be a SEQUENCE".to_owned(),
            });
        }
        let fields = read_children(ext_el)?;
        if fields.len() != 2 && fields.len() != 3 {
            return Err(CommitmentError::InvalidCertificate {
                detail: "X.509 extension must have 2 or 3 fields".to_owned(),
            });
        }
        let oid = parse_der_oid(fields[0])?;
        if !seen.insert(oid.clone()) {
            return Err(CommitmentError::InvalidCertificate {
                detail: format!("duplicate X.509 extension {oid}"),
            });
        }
        let (critical, val_idx) = if fields.len() == 3 {
            let c = parse_der_boolean(fields[1])?;
            if !c {
                return Err(CommitmentError::InvalidCertificate {
                    detail: format!("extension {oid}: non-canonical explicit critical=FALSE"),
                });
            }
            (true, 2)
        } else {
            (false, 1)
        };
        if fields[val_idx].tag != TAG_OCTET_STRING {
            return Err(CommitmentError::InvalidCertificate {
                detail: format!("extension {oid}: extnValue must be OCTET STRING"),
            });
        }
        let raw = fields[val_idx].value;
        match oid.as_str() {
            OID_BASIC_CONSTRAINTS => {
                let (ca, pl) = parse_basic_constraints_ext(raw)?;
                parsed.basic_constraints = Some((critical, ca, pl));
            }
            OID_KEY_USAGE => {
                parsed.key_usage = Some(parse_key_usage_ext(raw)?);
            }
            OID_SUBJECT_ALT_NAME => {
                parsed.san_dns_names = Some(parse_san_ext(raw)?);
            }
            OID_SUBJECT_KEY_IDENTIFIER => {
                if critical {
                    return Err(CommitmentError::InvalidCertificate {
                        detail: "SubjectKeyIdentifier must be non-critical (RFC 5280 §4.2.1.2)"
                            .to_owned(),
                    });
                }
                parsed.ski = Some(parse_ski_ext(raw)?);
            }
            OID_AUTHORITY_KEY_IDENTIFIER => {
                if critical {
                    return Err(CommitmentError::InvalidCertificate {
                        detail: "AuthorityKeyIdentifier must be non-critical (RFC 5280 §4.2.1.1)"
                            .to_owned(),
                    });
                }
                parsed.aki = parse_aki_ext(raw)?;
            }
            _ => {
                if critical {
                    return Err(CommitmentError::InvalidCertificate {
                        detail: format!("unrecognized critical X.509 extension {oid}"),
                    });
                }
            }
        }
    }

    Ok(parsed)
}

#[allow(clippy::too_many_lines)]
fn parse_strict_der_cert(der: &[u8]) -> Result<ParsedCert<'_>, CommitmentError> {
    if der.len() > MAX_CERT_DER_BYTES {
        return Err(CommitmentError::InvalidCertificate {
            detail: format!("certificate DER exceeds maximum {MAX_CERT_DER_BYTES} bytes"),
        });
    }
    let cert_seq = parse_exact_der_element(der, TAG_SEQUENCE)?;
    let top = read_children(cert_seq)?;
    if top.len() != 3 {
        return Err(CommitmentError::InvalidCertificate {
            detail: "X.509 Certificate must contain 3 fields".to_owned(),
        });
    }
    let (tbs_el, sig_alg_el, sig_val_el) = (top[0], top[1], top[2]);
    if tbs_el.tag != TAG_SEQUENCE {
        return Err(CommitmentError::InvalidCertificate {
            detail: "TBSCertificate must be a SEQUENCE".to_owned(),
        });
    }
    check_ml_dsa_65_alg(sig_alg_el, "signatureAlgorithm")?;
    let (sig_unused, sig_raw) = parse_der_bit_string(sig_val_el)?;
    if sig_unused != 0 || sig_raw.len() != ML_DSA_65_SIGNATURE_LEN {
        return Err(CommitmentError::InvalidCertificate {
            detail: "invalid ML-DSA-65 certificate signature bit string".to_owned(),
        });
    }

    let tbs_fields = read_children(tbs_el)?;
    let mut idx = 0;

    if idx >= tbs_fields.len() || tbs_fields[idx].tag != 0xa0 {
        return Err(CommitmentError::InvalidCertificate {
            detail: "X.509 certificate must be v3".to_owned(),
        });
    }
    let ver_children = read_children(tbs_fields[idx])?;
    if ver_children.len() != 1 || parse_der_non_negative_small_int(ver_children[0], 255)? != 2 {
        return Err(CommitmentError::InvalidCertificate {
            detail: "X.509 certificate must be v3".to_owned(),
        });
    }
    idx += 1;

    if idx >= tbs_fields.len() {
        return Err(CommitmentError::InvalidCertificate {
            detail: "missing serialNumber".to_owned(),
        });
    }
    validate_positive_serial(tbs_fields[idx])?;
    idx += 1;

    if idx >= tbs_fields.len() {
        return Err(CommitmentError::InvalidCertificate {
            detail: "missing tbsCertificate.signature".to_owned(),
        });
    }
    check_ml_dsa_65_alg(tbs_fields[idx], "tbsCertificate.signature")?;
    idx += 1;

    if idx >= tbs_fields.len() || tbs_fields[idx].tag != TAG_SEQUENCE {
        return Err(CommitmentError::InvalidCertificate {
            detail: "invalid issuer".to_owned(),
        });
    }
    let issuer_el = tbs_fields[idx];
    validate_x500_name(issuer_el)?;
    idx += 1;

    if idx >= tbs_fields.len() || tbs_fields[idx].tag != TAG_SEQUENCE {
        return Err(CommitmentError::InvalidCertificate {
            detail: "invalid validity".to_owned(),
        });
    }
    let val_children = read_children(tbs_fields[idx])?;
    if val_children.len() != 2 {
        return Err(CommitmentError::InvalidCertificate {
            detail: "validity must contain 2 timestamps".to_owned(),
        });
    }
    let not_before = parse_der_time_strict(val_children[0])?;
    let not_after = parse_der_time_strict(val_children[1])?;
    if not_before >= not_after {
        return Err(CommitmentError::InvalidCertWindow {
            not_before,
            not_after,
        });
    }
    idx += 1;

    if idx >= tbs_fields.len() || tbs_fields[idx].tag != TAG_SEQUENCE {
        return Err(CommitmentError::InvalidCertificate {
            detail: "invalid subject".to_owned(),
        });
    }
    let subject_el = tbs_fields[idx];
    validate_x500_name(subject_el)?;
    idx += 1;

    if idx >= tbs_fields.len() || tbs_fields[idx].tag != TAG_SEQUENCE {
        return Err(CommitmentError::InvalidCertificate {
            detail: "invalid subjectPublicKeyInfo".to_owned(),
        });
    }
    let spki_children = read_children(tbs_fields[idx])?;
    if spki_children.len() != 2 {
        return Err(CommitmentError::InvalidCertificate {
            detail: "subjectPublicKeyInfo must have 2 fields".to_owned(),
        });
    }
    check_ml_dsa_65_alg(spki_children[0], "subjectPublicKeyInfo.algorithm")?;
    let (pk_unused, pk_raw) = parse_der_bit_string(spki_children[1])?;
    if pk_unused != 0 || pk_raw.len() != ML_DSA_65_PUBLIC_KEY_LEN {
        return Err(CommitmentError::InvalidCertificate {
            detail: "invalid ML-DSA-65 subjectPublicKey bit string".to_owned(),
        });
    }
    let public_key = CommitmentPublicKey::from_bytes(pk_raw)?;
    idx += 1;

    // RFC 5280 §4.1.2.8: issuerUniqueID [1] and subjectUniqueID [2] are forbidden.
    let mut exts = ParsedExtensions {
        basic_constraints: None,
        key_usage: None,
        san_dns_names: None,
        ski: None,
        aki: None,
    };
    if idx < tbs_fields.len() && tbs_fields[idx].tag == 0xa3 {
        exts = parse_extensions(tbs_fields[idx])?;
        idx += 1;
    }
    if idx != tbs_fields.len() {
        return Err(CommitmentError::InvalidCertificate {
            detail: "unexpected or forbidden trailing field in TBSCertificate".to_owned(),
        });
    }

    Ok(ParsedCert {
        tbs_raw: tbs_el.raw,
        issuer_raw: issuer_el.raw,
        subject_raw: subject_el.raw,
        public_key,
        signature: sig_raw,
        not_before,
        not_after,
        exts,
    })
}

pub(crate) fn parse_and_validate_root_der(
    der: &[u8],
    pem_override: Option<&str>,
) -> Result<ParsedRootCert, CommitmentError> {
    let cert = parse_strict_der_cert(der)?;
    if cert.issuer_raw != cert.subject_raw {
        return Err(CommitmentError::InvalidCertificate {
            detail: "root CA certificate must be self-issued".to_owned(),
        });
    }
    let (bc_critical, bc_ca, bc_path_len) =
        cert.exts
            .basic_constraints
            .ok_or_else(|| CommitmentError::InvalidCertificate {
                detail: "root CA certificate is missing BasicConstraints".to_owned(),
            })?;
    if !bc_critical || !bc_ca {
        return Err(CommitmentError::InvalidCertificate {
            detail: "root CA certificate must set critical BasicConstraints CA=true".to_owned(),
        });
    }
    let ku = cert
        .exts
        .key_usage
        .as_ref()
        .ok_or_else(|| CommitmentError::InvalidCertificate {
            detail: "root CA certificate is missing KeyUsage".to_owned(),
        })?;
    if !ku.has_bit(KU_KEY_CERT_SIGN) {
        return Err(CommitmentError::InvalidCertificate {
            detail: "root CA certificate must include KeyUsage keyCertSign".to_owned(),
        });
    }

    let expected_ski = subject_key_identifier(&cert.public_key);
    if let Some(ski) = &cert.exts.ski
        && ski.as_slice() != expected_ski.as_slice()
    {
        return Err(CommitmentError::InvalidCertificate {
            detail: "root CA SubjectKeyIdentifier does not match public key".to_owned(),
        });
    }

    cert.public_key
        .verify_raw(cert.tbs_raw, cert.signature, "root CA certificate")?;

    let pem = pem_override.map_or_else(|| format_pem(der), str::to_owned);

    Ok(ParsedRootCert {
        pem,
        der: der.to_vec(),
        subject_der: cert.subject_raw.to_vec(),
        public_key: cert.public_key,
        ski: expected_ski,
        not_before: cert.not_before,
        not_after: cert.not_after,
        path_len_constraint: bc_path_len,
    })
}

fn format_pem(der: &[u8]) -> String {
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ascii"));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

pub(crate) fn parse_and_validate_root_pem(pem: &str) -> Result<ParsedRootCert, CommitmentError> {
    let der = decode_strict_pem_der(pem)?;
    parse_and_validate_root_der(&der, Some(pem))
}

struct ChainParent {
    subject_der: Vec<u8>,
    pk: CommitmentPublicKey,
    ski: [u8; 20],
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    remaining_path_len: Option<usize>,
    seen_pubkeys: Vec<CommitmentPublicKey>,
}

fn verify_intermediate_cert(
    parent: &ChainParent,
    cert: &ParsedCert<'_>,
) -> Result<ChainParent, CommitmentError> {
    if parent.remaining_path_len == Some(0) {
        return Err(CommitmentError::InvalidCertificateChain {
            detail: "intermediate certificate exceeds BasicConstraints pathLenConstraint"
                .to_owned(),
        });
    }
    if parent.seen_pubkeys.iter().any(|k| k == &cert.public_key) {
        return Err(CommitmentError::SelfDelegation);
    }
    if cert.issuer_raw != parent.subject_der.as_slice() {
        return Err(CommitmentError::InvalidCertificateChain {
            detail: "intermediate certificate issuer does not match parent subject".to_owned(),
        });
    }
    if cert.not_before < parent.not_before || cert.not_after > parent.not_after {
        return Err(CommitmentError::InvalidCertWindow {
            not_before: cert.not_before,
            not_after: cert.not_after,
        });
    }
    let (bc_critical, bc_ca, bc_path_len) =
        cert.exts
            .basic_constraints
            .ok_or_else(|| CommitmentError::InvalidCertificateChain {
                detail: "intermediate certificate is missing BasicConstraints".to_owned(),
            })?;
    if !bc_critical || !bc_ca {
        return Err(CommitmentError::InvalidCertificateChain {
            detail: "intermediate certificate must set critical BasicConstraints CA=true"
                .to_owned(),
        });
    }
    let ku =
        cert.exts
            .key_usage
            .as_ref()
            .ok_or_else(|| CommitmentError::InvalidCertificateChain {
                detail: "intermediate certificate is missing KeyUsage".to_owned(),
            })?;
    if !ku.has_bit(KU_KEY_CERT_SIGN) {
        return Err(CommitmentError::InvalidCertificateChain {
            detail: "intermediate certificate must include KeyUsage keyCertSign".to_owned(),
        });
    }
    if let Some(aki) = &cert.exts.aki
        && aki.as_slice() != parent.ski.as_slice()
    {
        return Err(CommitmentError::InvalidCertificateChain {
            detail: "intermediate AuthorityKeyIdentifier does not match parent SKI".to_owned(),
        });
    }
    parent
        .pk
        .verify_raw(cert.tbs_raw, cert.signature, "intermediate certificate")?;

    let ski = subject_key_identifier(&cert.public_key);
    if let Some(cert_ski) = &cert.exts.ski
        && cert_ski.as_slice() != ski.as_slice()
    {
        return Err(CommitmentError::InvalidCertificateChain {
            detail: "intermediate SubjectKeyIdentifier does not match public key".to_owned(),
        });
    }

    let decremented = parent.remaining_path_len.map(|limit| limit - 1);
    let remaining_path_len = match (decremented, bc_path_len.map(usize::from)) {
        (Some(parent_lim), Some(child_lim)) => Some(parent_lim.min(child_lim)),
        (Some(parent_lim), None) => Some(parent_lim),
        (None, Some(child_lim)) => Some(child_lim),
        (None, None) => None,
    };
    let mut seen_pubkeys = parent.seen_pubkeys.clone();
    seen_pubkeys.push(cert.public_key.clone());

    Ok(ChainParent {
        subject_der: cert.subject_raw.to_vec(),
        pk: cert.public_key.clone(),
        ski,
        not_before: cert.not_before,
        not_after: cert.not_after,
        remaining_path_len,
        seen_pubkeys,
    })
}

fn verify_leaf_cert(
    parent: &ChainParent,
    leaf: &ParsedCert<'_>,
) -> Result<VerifiedDelegationCert, CommitmentError> {
    if parent.seen_pubkeys.iter().any(|k| k == &leaf.public_key) {
        return Err(CommitmentError::SelfDelegation);
    }
    if leaf.issuer_raw != parent.subject_der.as_slice() {
        return Err(CommitmentError::InvalidCertificateChain {
            detail: "leaf certificate issuer does not match parent subject".to_owned(),
        });
    }
    if leaf.not_before < parent.not_before || leaf.not_after > parent.not_after {
        return Err(CommitmentError::InvalidCertWindow {
            not_before: leaf.not_before,
            not_after: leaf.not_after,
        });
    }
    let ttl: Duration = leaf.not_after - leaf.not_before;
    if ttl > MAX_CERT_TTL {
        return Err(CommitmentError::CertTtlTooLong {
            ttl_secs: ttl.num_seconds(),
        });
    }

    let (_, bc_ca, _) =
        leaf.exts
            .basic_constraints
            .ok_or_else(|| CommitmentError::InvalidCertificateChain {
                detail: "leaf certificate is missing BasicConstraints".to_owned(),
            })?;
    if bc_ca {
        return Err(CommitmentError::InvalidCertificateChain {
            detail: "leaf certificate must set BasicConstraints CA=false".to_owned(),
        });
    }
    let ku =
        leaf.exts
            .key_usage
            .as_ref()
            .ok_or_else(|| CommitmentError::InvalidCertificateChain {
                detail: "leaf certificate is missing KeyUsage".to_owned(),
            })?;
    if !ku.has_bit(KU_DIGITAL_SIGNATURE)
        || !ku.has_bit(KU_CONTENT_COMMITMENT)
        || ku.has_bit(KU_KEY_CERT_SIGN)
    {
        return Err(CommitmentError::InvalidCertificateChain {
            detail: "leaf certificate must allow digitalSignature + contentCommitment and forbid keyCertSign".to_owned(),
        });
    }

    let san = leaf.exts.san_dns_names.as_ref().ok_or_else(|| {
        CommitmentError::InvalidCertificateChain {
            detail: "leaf certificate is missing SubjectAltName".to_owned(),
        }
    })?;
    if !san.iter().any(|dns| dns == SIGNER_SAN_DNS) {
        return Err(CommitmentError::InvalidCertificateChain {
            detail: format!("leaf SubjectAltName must include DNS:{SIGNER_SAN_DNS}"),
        });
    }

    let aki = leaf
        .exts
        .aki
        .as_ref()
        .ok_or_else(|| CommitmentError::InvalidCertificateChain {
            detail: "leaf certificate is missing AuthorityKeyIdentifier".to_owned(),
        })?;
    if aki.as_slice() != parent.ski.as_slice() {
        return Err(CommitmentError::InvalidCertificateChain {
            detail: "leaf AuthorityKeyIdentifier does not match parent SKI".to_owned(),
        });
    }

    let leaf_ski = subject_key_identifier(&leaf.public_key);
    if let Some(cert_ski) = &leaf.exts.ski
        && cert_ski.as_slice() != leaf_ski.as_slice()
    {
        return Err(CommitmentError::InvalidCertificateChain {
            detail: "leaf SubjectKeyIdentifier does not match public key".to_owned(),
        });
    }

    parent
        .pk
        .verify_raw(leaf.tbs_raw, leaf.signature, "delegation cert")?;

    Ok(VerifiedDelegationCert {
        signer_public_key: leaf.public_key.clone(),
        san_dns: SIGNER_SAN_DNS.to_owned(),
        not_before: leaf.not_before,
        not_after: leaf.not_after,
    })
}

pub(crate) fn verify_certificate_chain(
    root: &ParsedRootCert,
    certificate_chain_pem: &str,
) -> Result<VerifiedDelegationCert, CommitmentError> {
    let ders = decode_strict_pem_chain(certificate_chain_pem)?;
    let mut certs = Vec::with_capacity(ders.len());
    for der in &ders {
        certs.push(parse_strict_der_cert(der)?);
    }

    let mut parent = ChainParent {
        subject_der: root.subject_der.clone(),
        pk: root.public_key.clone(),
        ski: root.ski,
        not_before: root.not_before,
        not_after: root.not_after,
        remaining_path_len: root.path_len_constraint.map(usize::from),
        seen_pubkeys: vec![root.public_key.clone()],
    };

    for cert in certs[1..].iter().rev() {
        parent = verify_intermediate_cert(&parent, cert)?;
    }

    verify_leaf_cert(&parent, &certs[0])
}

/// Deterministic X.509 issuance helpers for conformance vector generation and differential fuzzing.
#[cfg(feature = "test-helpers")]
pub mod test_helpers {
    use std::str::FromStr as _;
    use std::time::SystemTime;

    use aws_lc_rs::signature::{KeyPair as _, ML_DSA_65_SIGNING, PqdsaKeyPair};
    use chrono::{Datelike as _, TimeZone as _};
    use const_oid::ObjectIdentifier;
    use const_oid::db::rfc5280::{
        ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_BASIC_CONSTRAINTS, ID_CE_KEY_USAGE,
        ID_CE_SUBJECT_ALT_NAME, ID_CE_SUBJECT_KEY_IDENTIFIER,
    };
    use x509_cert::Certificate;
    use x509_cert::certificate::{TbsCertificate, Version};
    use x509_cert::der::asn1::{BitString, GeneralizedTime, Ia5String, OctetString, UtcTime};
    use x509_cert::der::pem::LineEnding;
    use x509_cert::der::{Encode, EncodePem as _};
    use x509_cert::ext::pkix::name::GeneralName;
    use x509_cert::ext::pkix::{
        AuthorityKeyIdentifier, BasicConstraints, KeyUsage, KeyUsages, SubjectAltName,
        SubjectKeyIdentifier,
    };
    use x509_cert::ext::{Extension, Extensions};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use x509_cert::time::{Time, Validity};

    use super::{CommitmentPublicKey, DateTime, SIGNER_SAN_DNS, Utc, subject_key_identifier};
    use crate::{ML_DSA_65_SIGNATURE_LEN, ORDER_COMMITMENT_DOMAIN_PREFIX};

    pub const ML_DSA_65_CONST_OID: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");

    pub struct TestSigningKey {
        key_pair: PqdsaKeyPair,
        public_key: CommitmentPublicKey,
    }

    impl std::fmt::Debug for TestSigningKey {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "TestSigningKey({})", self.public_key.key_id())
        }
    }

    impl TestSigningKey {
        pub fn from_seed(seed: &[u8; 32]) -> Self {
            let key_pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).unwrap();
            let public_key =
                CommitmentPublicKey::from_bytes(key_pair.public_key().as_ref()).unwrap();
            Self {
                key_pair,
                public_key,
            }
        }

        pub fn public_key(&self) -> &CommitmentPublicKey {
            &self.public_key
        }

        pub fn ski(&self) -> [u8; 20] {
            subject_key_identifier(&self.public_key)
        }

        pub fn sign_raw(&self, msg: &[u8]) -> [u8; ML_DSA_65_SIGNATURE_LEN] {
            let mut sig = [0_u8; ML_DSA_65_SIGNATURE_LEN];
            let n = self.key_pair.sign(msg, &mut sig).unwrap();
            assert_eq!(n, ML_DSA_65_SIGNATURE_LEN);
            sig
        }

        pub fn sign_payload(&self, payload_json: &str) -> String {
            let mut msg =
                Vec::with_capacity(ORDER_COMMITMENT_DOMAIN_PREFIX.len() + payload_json.len());
            msg.extend_from_slice(ORDER_COMMITMENT_DOMAIN_PREFIX);
            msg.extend_from_slice(payload_json.as_bytes());
            let sig = self.sign_raw(&msg);
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sig)
        }
    }

    pub fn ml_dsa_65_alg_id() -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: ML_DSA_65_CONST_OID,
            parameters: None,
        }
    }

    pub fn to_x509_time(dt: DateTime<Utc>) -> Time {
        let sys = SystemTime::from(dt);
        if dt.year() <= 2049 {
            Time::UtcTime(UtcTime::from_system_time(sys).unwrap())
        } else {
            Time::GeneralTime(GeneralizedTime::from_system_time(sys).unwrap())
        }
    }

    pub fn encode_ext<T: Encode>(oid: ObjectIdentifier, critical: bool, val: &T) -> Extension {
        Extension {
            extn_id: oid,
            critical,
            extn_value: OctetString::new(val.to_der().unwrap()).unwrap(),
        }
    }

    pub fn spki(
        pk: &CommitmentPublicKey,
        alg: AlgorithmIdentifierOwned,
    ) -> SubjectPublicKeyInfoOwned {
        SubjectPublicKeyInfoOwned {
            algorithm: alg,
            subject_public_key: BitString::from_bytes(pk.as_bytes()).unwrap(),
        }
    }

    pub fn positive_serial(mut bytes: [u8; 16]) -> SerialNumber {
        bytes[0] = (bytes[0] & 0x7f) | 0x01;
        SerialNumber::new(&bytes).unwrap()
    }

    pub fn sign_tbs(signer: &TestSigningKey, tbs: TbsCertificate) -> Certificate {
        sign_tbs_with_alg(signer, tbs, ml_dsa_65_alg_id())
    }

    pub fn sign_tbs_with_alg(
        signer: &TestSigningKey,
        tbs: TbsCertificate,
        outer_alg: AlgorithmIdentifierOwned,
    ) -> Certificate {
        let tbs_der = tbs.to_der().unwrap();
        let sig = signer.sign_raw(&tbs_der);
        Certificate {
            tbs_certificate: tbs,
            signature_algorithm: outer_alg,
            signature: BitString::from_bytes(&sig).unwrap(),
        }
    }

    pub fn cert_to_pem(cert: &Certificate) -> String {
        cert.to_pem(LineEnding::LF).unwrap()
    }

    pub fn issue_root(
        root: &TestSigningKey,
        cn: &str,
        path_len: Option<u8>,
    ) -> (Certificate, String) {
        let name = Name::from_str(&format!("CN={cn}")).unwrap();
        let nb = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let na = Utc.with_ymd_and_hms(2099, 12, 31, 23, 59, 59).unwrap();
        let exts: Extensions = vec![
            encode_ext(
                ID_CE_BASIC_CONSTRAINTS,
                true,
                &BasicConstraints {
                    ca: true,
                    path_len_constraint: path_len,
                },
            ),
            encode_ext(
                ID_CE_KEY_USAGE,
                true,
                &KeyUsage(KeyUsages::KeyCertSign.into()),
            ),
            encode_ext(
                ID_CE_SUBJECT_KEY_IDENTIFIER,
                false,
                &SubjectKeyIdentifier(OctetString::new(root.ski().to_vec()).unwrap()),
            ),
        ];
        let tbs = TbsCertificate {
            version: Version::V3,
            serial_number: positive_serial([0x01; 16]),
            signature: ml_dsa_65_alg_id(),
            issuer: name.clone(),
            validity: Validity {
                not_before: to_x509_time(nb),
                not_after: to_x509_time(na),
            },
            subject: name,
            subject_public_key_info: spki(root.public_key(), ml_dsa_65_alg_id()),
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: Some(exts),
        };
        let cert = sign_tbs(root, tbs);
        let pem = cert_to_pem(&cert);
        (cert, pem)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_intermediate(
        parent: &TestSigningKey,
        parent_subject: &Name,
        parent_ski: [u8; 20],
        inter_pk: &CommitmentPublicKey,
        cn: &str,
        path_len: Option<u8>,
        bc_critical: bool,
        ca: bool,
        key_cert_sign: bool,
        nb: DateTime<Utc>,
        na: DateTime<Utc>,
    ) -> (Certificate, String) {
        let subject = Name::from_str(&format!("CN={cn}")).unwrap();
        let ski = subject_key_identifier(inter_pk);
        let mut exts: Extensions = vec![encode_ext(
            ID_CE_BASIC_CONSTRAINTS,
            bc_critical,
            &BasicConstraints {
                ca,
                path_len_constraint: path_len,
            },
        )];
        if key_cert_sign {
            exts.push(encode_ext(
                ID_CE_KEY_USAGE,
                true,
                &KeyUsage(KeyUsages::KeyCertSign.into()),
            ));
        } else {
            exts.push(encode_ext(
                ID_CE_KEY_USAGE,
                true,
                &KeyUsage(KeyUsages::DigitalSignature.into()),
            ));
        }
        exts.push(encode_ext(
            ID_CE_AUTHORITY_KEY_IDENTIFIER,
            false,
            &AuthorityKeyIdentifier {
                key_identifier: Some(OctetString::new(parent_ski.to_vec()).unwrap()),
                authority_cert_issuer: None,
                authority_cert_serial_number: None,
            },
        ));
        exts.push(encode_ext(
            ID_CE_SUBJECT_KEY_IDENTIFIER,
            false,
            &SubjectKeyIdentifier(OctetString::new(ski.to_vec()).unwrap()),
        ));
        let tbs = TbsCertificate {
            version: Version::V3,
            serial_number: positive_serial([0x22; 16]),
            signature: ml_dsa_65_alg_id(),
            issuer: parent_subject.clone(),
            validity: Validity {
                not_before: to_x509_time(nb),
                not_after: to_x509_time(na),
            },
            subject,
            subject_public_key_info: spki(inter_pk, ml_dsa_65_alg_id()),
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: Some(exts),
        };
        let cert = sign_tbs(parent, tbs);
        let pem = cert_to_pem(&cert);
        (cert, pem)
    }

    #[derive(Debug)]
    pub struct LeafOptions {
        pub cn: String,
        pub serial: [u8; 16],
        pub san_dns: Option<String>,
        pub basic_constraints: Option<(bool, BasicConstraints)>,
        pub key_usage: Option<KeyUsage>,
        pub aki: Option<[u8; 20]>,
        pub ski: Option<[u8; 20]>,
        pub validity: Validity,
        pub extra_exts: Vec<Extension>,
        pub version: Version,
        pub sig_alg: AlgorithmIdentifierOwned,
        pub spki_alg: AlgorithmIdentifierOwned,
        pub outer_alg: AlgorithmIdentifierOwned,
    }

    impl LeafOptions {
        pub fn standard(
            parent_ski: [u8; 20],
            leaf_pk: &CommitmentPublicKey,
            nb: DateTime<Utc>,
            na: DateTime<Utc>,
        ) -> Self {
            Self {
                cn: SIGNER_SAN_DNS.to_owned(),
                serial: [0x33; 16],
                san_dns: Some(SIGNER_SAN_DNS.to_owned()),
                basic_constraints: Some((
                    true,
                    BasicConstraints {
                        ca: false,
                        path_len_constraint: None,
                    },
                )),
                key_usage: Some(KeyUsage(
                    KeyUsages::DigitalSignature | KeyUsages::NonRepudiation,
                )),
                aki: Some(parent_ski),
                ski: Some(subject_key_identifier(leaf_pk)),
                validity: Validity {
                    not_before: to_x509_time(nb),
                    not_after: to_x509_time(na),
                },
                extra_exts: Vec::new(),
                version: Version::V3,
                sig_alg: ml_dsa_65_alg_id(),
                spki_alg: ml_dsa_65_alg_id(),
                outer_alg: ml_dsa_65_alg_id(),
            }
        }
    }

    pub fn issue_leaf(
        parent: &TestSigningKey,
        parent_subject: &Name,
        leaf_pk: &CommitmentPublicKey,
        opts: LeafOptions,
    ) -> (Certificate, String) {
        let subject = Name::from_str(&format!("CN={}", opts.cn)).unwrap();
        let mut exts: Extensions = Vec::new();
        if let Some((crit, bc)) = opts.basic_constraints {
            exts.push(encode_ext(ID_CE_BASIC_CONSTRAINTS, crit, &bc));
        }
        if let Some(ku) = opts.key_usage {
            exts.push(encode_ext(ID_CE_KEY_USAGE, true, &ku));
        }
        if let Some(dns) = opts.san_dns {
            exts.push(encode_ext(
                ID_CE_SUBJECT_ALT_NAME,
                false,
                &SubjectAltName(vec![GeneralName::DnsName(Ia5String::new(&dns).unwrap())]),
            ));
        }
        if let Some(aki) = opts.aki {
            exts.push(encode_ext(
                ID_CE_AUTHORITY_KEY_IDENTIFIER,
                false,
                &AuthorityKeyIdentifier {
                    key_identifier: Some(OctetString::new(aki.to_vec()).unwrap()),
                    authority_cert_issuer: None,
                    authority_cert_serial_number: None,
                },
            ));
        }
        if let Some(ski) = opts.ski {
            exts.push(encode_ext(
                ID_CE_SUBJECT_KEY_IDENTIFIER,
                false,
                &SubjectKeyIdentifier(OctetString::new(ski.to_vec()).unwrap()),
            ));
        }
        exts.extend(opts.extra_exts);
        let tbs = TbsCertificate {
            version: opts.version,
            serial_number: positive_serial(opts.serial),
            signature: opts.sig_alg,
            issuer: parent_subject.clone(),
            validity: opts.validity,
            subject,
            subject_public_key_info: spki(leaf_pk, opts.spki_alg),
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: if exts.is_empty() { None } else { Some(exts) },
        };
        let cert = sign_tbs_with_alg(parent, tbs, opts.outer_alg);
        let pem = cert_to_pem(&cert);
        (cert, pem)
    }

    /// Re-signs a raw DER `TBSCertificate` slice with `signer` into a complete canonical DER `Certificate`.
    pub fn wrap_and_sign_raw_tbs(signer: &TestSigningKey, tbs_der: &[u8]) -> Vec<u8> {
        // ML-DSA-65 AlgorithmIdentifier DER: SEQUENCE { OID 2.16.840.1.101.3.4.3.18 }
        const ALG_DER: &[u8] = &[
            0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
        ];
        let sig = signer.sign_raw(tbs_der);
        // BIT STRING header: 0x03, length = 3310 (0x0cee) -> 0x82 0x0c 0xee, unused = 0x00
        let mut inner = Vec::with_capacity(tbs_der.len() + ALG_DER.len() + 5 + sig.len());
        inner.extend_from_slice(tbs_der);
        inner.extend_from_slice(ALG_DER);
        inner.push(0x03);
        let bs_len = sig.len() + 1;
        inner.push(0x82);
        inner.push(u8::try_from(bs_len >> 8).unwrap());
        inner.push(u8::try_from(bs_len & 0xff).unwrap());
        inner.push(0x00);
        inner.extend_from_slice(&sig);

        let mut cert = Vec::with_capacity(4 + inner.len());
        cert.push(0x30);
        if inner.len() < 128 {
            cert.push(u8::try_from(inner.len()).unwrap());
        } else if inner.len() <= 0xff {
            cert.push(0x81);
            cert.push(u8::try_from(inner.len()).unwrap());
        } else {
            cert.push(0x82);
            cert.push(u8::try_from(inner.len() >> 8).unwrap());
            cert.push(u8::try_from(inner.len() & 0xff).unwrap());
        }
        cert.extend_from_slice(&inner);
        cert
    }
}
