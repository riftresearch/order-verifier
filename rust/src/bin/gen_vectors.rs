use std::fs;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::{DateTime, Duration, TimeZone as _, Utc};
use const_oid::db::rfc5280::{
    ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_BASIC_CONSTRAINTS, ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE,
    ID_CE_SUBJECT_ALT_NAME, ID_CE_SUBJECT_KEY_IDENTIFIER, ID_KP_CLIENT_AUTH,
};
use rift_order_verifier::x509::test_helpers::{
    LeafOptions, ML_DSA_65_CONST_OID, TestSigningKey, cert_to_pem, encode_ext, issue_intermediate,
    issue_leaf, issue_root, positive_serial, sign_tbs, spki, to_x509_time, wrap_and_sign_raw_tbs,
};
use rift_order_verifier::{
    AmountFormat, CommitmentRootCert, ExpectedOrderTerms, ORDER_COMMITMENT_DOMAIN_PREFIX,
    OrderCommitment, OrderResponse, SIGNER_SAN_DNS, parse_rfc3339_strict,
    verify_order_commitment_for_deposit, verify_order_commitment_historical,
    verify_order_response_for_deposit, verify_order_response_historical,
    verify_order_response_json_for_deposit, verify_order_response_json_historical,
};
use serde::Serialize;
use serde_json::{Value, json};
use x509_cert::certificate::{TbsCertificate, Version};
use x509_cert::der::asn1::{BitString, GeneralizedTime, Ia5String, OctetString, UtcTime};
use x509_cert::der::{Any, Encode as _};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName,
};
use x509_cert::name::Name;
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_cert::time::{Time, Validity};

#[derive(Serialize)]
struct ConformanceSuite {
    spec_version: u32,
    vectors: Vec<TestVector>,
}

#[derive(Serialize)]
struct TestVector {
    id: String,
    description: String,
    /// Verification mode (`root_cert`, `commitment_historical`, `commitment_for_deposit`,
    /// `order_response_historical`, `order_response_for_deposit`,
    /// `order_response_json_historical`, `order_response_json_for_deposit`).
    mode: String,
    root_cert_pem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    commitment: Option<OrderCommitment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    order_response: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    order_response_json: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_terms: Option<ExpectedOrderTerms>,
    #[serde(skip_serializing_if = "Option::is_none")]
    now: Option<String>,
    expect_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected: Option<ExpectedVerified>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_root: Option<ExpectedRoot>,
}

#[derive(Serialize)]
struct ExpectedRoot {
    root_key_id: String,
    der_sha256: String,
    ski: String,
    not_before: String,
    not_after: String,
}

#[derive(Serialize)]
struct ExpectedVerified {
    version: u32,
    root_key_id: String,
    signer_key_id: String,
    signer_public_key_sha256: String,
    san_dns: String,
    not_before: String,
    not_after: String,
    order_id: String,
    quote_id: String,
    format: String,
    deposit_address: String,
    from: String,
    to: String,
    amount_in: String,
    to_address: String,
    refund_address: Option<String>,
    integrator_fee_bps: Option<u16>,
    integrator_fee_recipient: Option<String>,
    deposit_deadline: String,
    deposit_deadline_ns: String,
    signed_at: String,
    signed_at_ns: String,
}

fn format_utc_sec(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn format_utc_auto(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
}

fn epoch_ns_string(dt: DateTime<Utc>) -> String {
    let ns = i128::from(dt.timestamp()) * 1_000_000_000 + i128::from(dt.timestamp_subsec_nanos());
    ns.to_string()
}

fn make_payload_json(overrides: &[(&str, Value)]) -> String {
    let mut map = serde_json::Map::new();
    map.insert("version".into(), json!(1));
    map.insert(
        "order_id".into(),
        json!("01980000-0000-7000-8000-0000c0ffee43"),
    );
    map.insert(
        "quote_id".into(),
        json!("01980000-0000-7000-8000-0000c0ffee42"),
    );
    map.insert("format".into(), json!("formatted"));
    map.insert(
        "deposit_address".into(),
        json!("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"),
    );
    map.insert("from".into(), json!("bitcoin.btc"));
    map.insert("to".into(), json!("ethereum.usdc"));
    map.insert("amount_in".into(), json!("0.5"));
    map.insert(
        "to_address".into(),
        json!("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"),
    );
    map.insert(
        "refund_address".into(),
        json!("bc1q45qqgkrdq65wh2e0rc0ku3yg9ctgdu7kuagxr5"),
    );
    map.insert("integrator_fee_bps".into(), json!(10));
    map.insert(
        "integrator_fee_recipient".into(),
        json!("0x70997970C51812dc3A010C7d01b50e0d17dc79C8"),
    );
    map.insert(
        "deposit_deadline".into(),
        json!("2026-06-09T00:00:00.299938Z"),
    );
    map.insert("signed_at".into(), json!("2026-06-02T00:05:00Z"));
    for (k, v) in overrides {
        map.insert((*k).into(), v.clone());
    }
    serde_json::to_string(&Value::Object(map)).unwrap()
}

fn base_expected_terms() -> ExpectedOrderTerms {
    ExpectedOrderTerms {
        quote_id: Some("01980000-0000-7000-8000-0000c0ffee42".into()),
        order_id: Some("01980000-0000-7000-8000-0000c0ffee43".into()),
        format: AmountFormat::Formatted,
        from: "bitcoin.btc".into(),
        to: "ethereum.usdc".into(),
        amount_in: "0.5".into(),
        to_address: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266".into(),
        refund_address: Some("bc1q45qqgkrdq65wh2e0rc0ku3yg9ctgdu7kuagxr5".into()),
        integrator_fee_bps: Some(10),
        integrator_fee_recipient: Some("0x70997970C51812dc3A010C7d01b50e0d17dc79C8".into()),
    }
}

fn make_order_response_json(payload_val: &Value, commitment: Option<&OrderCommitment>) -> Value {
    json!({
        "id": payload_val["order_id"],
        "quote_id": payload_val["quote_id"],
        "vault_id": "01980000-0000-7000-8000-0000c0ffee44",
        "format": payload_val["format"],
        "deposit_address": payload_val["deposit_address"],
        "from": payload_val["from"],
        "to": payload_val["to"],
        "amount_in": payload_val["amount_in"],
        "to_address": payload_val["to_address"],
        "refund_address": payload_val.get("refund_address").cloned().unwrap_or(Value::Null),
        "integrator_fee_bps": payload_val.get("integrator_fee_bps").cloned().unwrap_or(Value::Null),
        "integrator_fee_recipient": payload_val.get("integrator_fee_recipient").cloned().unwrap_or(Value::Null),
        "deposit_deadline": payload_val["deposit_deadline"],
        "status": "awaiting_deposit",
        "created_at": "2026-06-02T00:00:00Z",
        "commitment": commitment,
    })
}

fn sign_commitment(
    signer: &TestSigningKey,
    chain_pem: &str,
    payload_json: &str,
) -> OrderCommitment {
    OrderCommitment {
        algorithm: "ml-dsa-65".to_owned(),
        certificate_chain: chain_pem.to_owned(),
        payload: payload_json.to_owned(),
        signature: signer.sign_payload(payload_json),
    }
}

fn flip_b64_pad_bits(b64: &str) -> String {
    let mut chars: Vec<char> = b64.chars().collect();
    let pad_count = chars.iter().rev().take_while(|&&c| c == '=').count();
    assert!(pad_count == 1 || pad_count == 2, "expected padded base64");
    let idx = chars.len() - pad_count - 1;
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let pos = alphabet
        .iter()
        .position(|&b| b == chars[idx] as u8)
        .unwrap();
    chars[idx] = alphabet[pos ^ 0x01] as char;
    chars.into_iter().collect()
}

fn wrap_pem(der: &[u8]) -> String {
    let b64 = BASE64.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

fn make_non_canonical_der_pem(cert_der: &[u8]) -> String {
    assert_eq!(cert_der[0], 0x30);
    assert_eq!(cert_der[1], 0x82);
    let mut non_canon = Vec::with_capacity(cert_der.len() + 1);
    non_canon.push(0x30);
    non_canon.push(0x83);
    non_canon.push(0x00);
    non_canon.extend_from_slice(&cert_der[2..]);
    wrap_pem(&non_canon)
}

fn encode_der_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![u8::try_from(len).unwrap()]
    } else if len <= 0xff {
        vec![0x81, u8::try_from(len).unwrap()]
    } else {
        vec![
            0x82,
            u8::try_from(len >> 8).unwrap(),
            u8::try_from(len & 0xff).unwrap(),
        ]
    }
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + value.len());
    out.push(tag);
    out.extend_from_slice(&encode_der_len(value.len()));
    out.extend_from_slice(value);
    out
}

/// Appends a raw DER extension to a `TbsCertificate`'s `[3] SEQUENCE` and re-signs with `signer`.
fn append_raw_ext_and_resign(
    signer: &TestSigningKey,
    base_tbs: &TbsCertificate,
    raw_ext_der: &[u8],
) -> String {
    let tbs_der = base_tbs.to_der().unwrap();
    // Parse TBSCertificate SEQUENCE children by stripping outer SEQUENCE header.
    assert_eq!(tbs_der[0], 0x30);
    assert_eq!(tbs_der[1], 0x82);
    let inner = &tbs_der[4..];
    // Find last element `[3]` (0xa3): walk TLV elements inside TBSCertificate.
    let mut pos = 0;
    while pos < inner.len() {
        let start = pos;
        let tag = inner[pos];
        pos += 1;
        let lb = inner[pos];
        pos += 1;
        let len = if lb < 0x80 {
            usize::from(lb)
        } else {
            let n = usize::from(lb & 0x7f);
            let mut acc = 0;
            for _ in 0..n {
                acc = (acc << 8) | usize::from(inner[pos]);
                pos += 1;
            }
            acc
        };
        if tag == 0xa3 {
            let ext_wrapper_start = start;
            let exts_seq_slice = &inner[pos..pos + len];
            assert_eq!(exts_seq_slice[0], 0x30);
            let seq_hdr_len = if exts_seq_slice[1] < 0x80 {
                2
            } else {
                2 + usize::from(exts_seq_slice[1] & 0x7f)
            };
            let mut new_exts_body = exts_seq_slice[seq_hdr_len..].to_vec();
            new_exts_body.extend_from_slice(raw_ext_der);
            let new_exts_seq = tlv(0x30, &new_exts_body);
            let new_ext_wrapper = tlv(0xa3, &new_exts_seq);

            let mut new_tbs_body = inner[..ext_wrapper_start].to_vec();
            new_tbs_body.extend_from_slice(&new_ext_wrapper);
            let new_tbs = tlv(0x30, &new_tbs_body);
            let cert_der = wrap_and_sign_raw_tbs(signer, &new_tbs);
            return wrap_pem(&cert_der);
        }
        pos += len;
    }
    panic!("no extensions wrapper found in TBSCertificate");
}

/// Inserts a raw `[1]` issuerUniqueID or `[2]` subjectUniqueID before `[3]` extensions and re-signs.
fn insert_unique_id_and_resign(
    signer: &TestSigningKey,
    base_tbs: &TbsCertificate,
    tag: u8,
) -> String {
    let tbs_der = base_tbs.to_der().unwrap();
    assert_eq!(tbs_der[0], 0x30);
    assert_eq!(tbs_der[1], 0x82);
    let inner = &tbs_der[4..];
    let mut pos = 0;
    while pos < inner.len() {
        let start = pos;
        let t = inner[pos];
        pos += 1;
        let lb = inner[pos];
        pos += 1;
        let len = if lb < 0x80 {
            usize::from(lb)
        } else {
            let n = usize::from(lb & 0x7f);
            let mut acc = 0;
            for _ in 0..n {
                acc = (acc << 8) | usize::from(inner[pos]);
                pos += 1;
            }
            acc
        };
        if t == 0xa3 {
            let mut new_tbs_body = inner[..start].to_vec();
            // IMPLICIT BIT STRING (unused_bits = 0, byte 0x01)
            new_tbs_body.extend_from_slice(&tlv(tag, &[0x00, 0x01]));
            new_tbs_body.extend_from_slice(&inner[start..]);
            let new_tbs = tlv(0x30, &new_tbs_body);
            let cert_der = wrap_and_sign_raw_tbs(signer, &new_tbs);
            return wrap_pem(&cert_der);
        }
        pos += len;
    }
    panic!("no extensions wrapper found");
}

fn expected_root_from_cert(root: &CommitmentRootCert) -> ExpectedRoot {
    ExpectedRoot {
        root_key_id: root.key_id(),
        der_sha256: root.der_sha256_hex(),
        ski: root.ski_hex(),
        not_before: format_utc_sec(root.not_before()),
        not_after: format_utc_sec(root.not_after()),
    }
}

fn expected_from_verified(
    root: &CommitmentRootCert,
    v: &rift_order_verifier::VerifiedOrderCommitment,
) -> ExpectedVerified {
    ExpectedVerified {
        version: v.payload.version,
        root_key_id: root.key_id(),
        signer_key_id: v.cert.signer_public_key.key_id(),
        signer_public_key_sha256: v.cert.signer_public_key.sha256_hex(),
        san_dns: v.cert.san_dns.clone(),
        not_before: format_utc_sec(v.cert.not_before),
        not_after: format_utc_sec(v.cert.not_after),
        order_id: v.payload.order_id.clone(),
        quote_id: v.payload.quote_id.clone(),
        format: v.payload.format.to_string(),
        deposit_address: v.payload.deposit_address.clone(),
        from: v.payload.from.clone(),
        to: v.payload.to.clone(),
        amount_in: v.payload.amount_in.clone(),
        to_address: v.payload.to_address.clone(),
        refund_address: v.payload.refund_address.clone(),
        integrator_fee_bps: v.payload.integrator_fee_bps,
        integrator_fee_recipient: v.payload.integrator_fee_recipient.clone(),
        deposit_deadline: format_utc_auto(v.payload.deposit_deadline),
        deposit_deadline_ns: epoch_ns_string(v.payload.deposit_deadline),
        signed_at: format_utc_auto(v.payload.signed_at),
        signed_at_ns: epoch_ns_string(v.payload.signed_at),
    }
}

#[allow(clippy::too_many_lines, clippy::similar_names)]
fn main() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf();
    let prod_root_pem =
        fs::read_to_string(repo_root.join("certs/prod-commitment-root.pem")).unwrap();
    let prod_live_order_raw =
        fs::read_to_string(repo_root.join("vectors/prod-live-order.json")).unwrap();
    let prod_live_order: Value = serde_json::from_str(&prod_live_order_raw).unwrap();

    // Deterministic test keys
    let root_sk = TestSigningKey::from_seed(&[0x11; 32]);
    let wrong_root_sk = TestSigningKey::from_seed(&[0x99; 32]);
    let inter1_sk = TestSigningKey::from_seed(&[0x22; 32]);
    let inter2_sk = TestSigningKey::from_seed(&[0x33; 32]);
    let inter3_sk = TestSigningKey::from_seed(&[0x35; 32]);
    let leaf_sk = TestSigningKey::from_seed(&[0x44; 32]);

    let (root_cert_obj, root_pem) = issue_root(&root_sk, "Rift Order Commitment Root", Some(1));
    let root_cert = CommitmentRootCert::from_pem(&root_pem).unwrap();
    let (deep_root_obj, deep_root_pem) =
        issue_root(&root_sk, "Rift Order Commitment Root", Some(3));
    let deep_root_cert = CommitmentRootCert::from_pem(&deep_root_pem).unwrap();
    let (_, wrong_root_pem) = issue_root(&wrong_root_sk, "Rift Order Commitment Root", Some(1));

    let nb = Utc.with_ymd_and_hms(2026, 6, 2, 0, 0, 0).unwrap();
    let na = nb + Duration::hours(24);
    let now_valid = Utc.with_ymd_and_hms(2026, 6, 2, 0, 10, 0).unwrap();

    let (leaf_cert_obj, leaf_pem) = issue_leaf(
        &root_sk,
        &root_cert_obj.tbs_certificate.subject,
        leaf_sk.public_key(),
        LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), nb, na),
    );
    let base_payload = make_payload_json(&[]);
    let base_payload_val: Value = serde_json::from_str(&base_payload).unwrap();
    let base_commitment = sign_commitment(&leaf_sk, &leaf_pem, &base_payload);
    let base_expected = base_expected_terms();

    let mut vectors: Vec<TestVector> = Vec::new();

    let mut push_vec = |v: TestVector| {
        let actual_ok = match v.mode.as_str() {
            "root_cert" => CommitmentRootCert::from_pem(&v.root_cert_pem).is_ok(),
            "commitment_historical" => CommitmentRootCert::from_pem(&v.root_cert_pem)
                .and_then(|r| {
                    verify_order_commitment_historical(&r, v.commitment.as_ref().unwrap())
                })
                .is_ok(),
            "commitment_for_deposit" => {
                let now = parse_rfc3339_strict(v.now.as_ref().unwrap(), "now").unwrap();
                CommitmentRootCert::from_pem(&v.root_cert_pem)
                    .and_then(|r| {
                        verify_order_commitment_for_deposit(
                            &r,
                            v.commitment.as_ref().unwrap(),
                            v.expected_terms.as_ref().unwrap(),
                            now,
                        )
                    })
                    .is_ok()
            }
            "order_response_historical" => CommitmentRootCert::from_pem(&v.root_cert_pem)
                .and_then(|r| {
                    let ord: OrderResponse =
                        serde_json::from_value(v.order_response.clone().unwrap()).map_err(|e| {
                            rift_order_verifier::CommitmentError::InvalidPayloadJson {
                                kind: "order response",
                                detail: e.to_string(),
                            }
                        })?;
                    verify_order_response_historical(&r, &ord)
                })
                .is_ok(),
            "order_response_for_deposit" => {
                let now = parse_rfc3339_strict(v.now.as_ref().unwrap(), "now").unwrap();
                CommitmentRootCert::from_pem(&v.root_cert_pem)
                    .and_then(|r| {
                        let ord: OrderResponse =
                            serde_json::from_value(v.order_response.clone().unwrap()).map_err(
                                |e| rift_order_verifier::CommitmentError::InvalidPayloadJson {
                                    kind: "order response",
                                    detail: e.to_string(),
                                },
                            )?;
                        verify_order_response_for_deposit(
                            &r,
                            &ord,
                            v.expected_terms.as_ref().unwrap(),
                            now,
                        )
                    })
                    .is_ok()
            }
            "order_response_json_historical" => CommitmentRootCert::from_pem(&v.root_cert_pem)
                .and_then(|r| {
                    verify_order_response_json_historical(
                        &r,
                        v.order_response_json.as_ref().unwrap(),
                    )
                })
                .is_ok(),
            "order_response_json_for_deposit" => {
                let now = parse_rfc3339_strict(v.now.as_ref().unwrap(), "now").unwrap();
                CommitmentRootCert::from_pem(&v.root_cert_pem)
                    .and_then(|r| {
                        verify_order_response_json_for_deposit(
                            &r,
                            v.order_response_json.as_ref().unwrap(),
                            v.expected_terms.as_ref().unwrap(),
                            now,
                        )
                    })
                    .is_ok()
            }
            other => panic!("unknown mode {other}"),
        };
        assert_eq!(
            actual_ok, v.expect_valid,
            "vector `{}` self-check failed: expected valid={}, got valid={}",
            v.id, v.expect_valid, actual_ok
        );
        vectors.push(v);
    };

    // ======================== VALID VECTORS ========================

    // 1. Valid pinned prod root cert
    {
        let prod_root = CommitmentRootCert::from_pem(&prod_root_pem).unwrap();
        push_vec(TestVector {
            id: "valid_prod_root_cert".into(),
            description: "Pinned production Root CA certificate parses and self-verifies".into(),
            mode: "root_cert".into(),
            root_cert_pem: prod_root_pem.clone(),
            commitment: None,
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: true,
            expected: None,
            expected_root: Some(expected_root_from_cert(&prod_root)),
        });

        // 2. Live production order verified offline (raw JSON historical)
        let verified =
            verify_order_response_json_historical(&prod_root, &prod_live_order_raw).unwrap();
        push_vec(TestVector {
            id: "valid_live_prod_order_offline".into(),
            description:
                "Real live api.rift.trade order verified offline against pinned prod Root CA".into(),
            mode: "order_response_json_historical".into(),
            root_cert_pem: prod_root_pem.clone(),
            commitment: None,
            order_response: None,
            order_response_json: Some(prod_live_order_raw.clone()),
            expected_terms: None,
            now: None,
            expect_valid: true,
            expected: Some(expected_from_verified(&prod_root, &verified)),
            expected_root: None,
        });
        let _ = &prod_live_order;
    }

    // 3. Direct root -> leaf raw JSON order response for deposit (with expected terms!)
    {
        let order_val = make_order_response_json(&base_payload_val, Some(&base_commitment));
        let order_raw = serde_json::to_string(&order_val).unwrap();
        let verified = verify_order_response_json_for_deposit(
            &root_cert,
            &order_raw,
            &base_expected,
            now_valid,
        )
        .unwrap();
        push_vec(TestVector {
            id: "valid_direct_root_leaf_for_deposit".into(),
            description: "Direct root -> leaf raw JSON order response verified for deposit with expected terms".into(),
            mode: "order_response_json_for_deposit".into(),
            root_cert_pem: root_pem.clone(),
            commitment: None,
            order_response: None,
            order_response_json: Some(order_raw),
            expected_terms: Some(base_expected.clone()),
            now: Some("2026-06-02T00:10:00Z".into()),
            expect_valid: true,
            expected: Some(expected_from_verified(&root_cert, &verified)),
            expected_root: None,
        });
    }

    // 4. Raw U256::MAX amount, null optional fields
    {
        let payload = make_payload_json(&[
            ("format", json!("raw")),
            (
                "amount_in",
                json!(
                    "115792089237316195423570985008687907853269984665640564039457584007913129639935"
                ),
            ),
            ("refund_address", Value::Null),
            ("integrator_fee_bps", Value::Null),
            ("integrator_fee_recipient", Value::Null),
        ]);
        let comm = sign_commitment(&leaf_sk, &leaf_pem, &payload);
        let verified = verify_order_commitment_historical(&root_cert, &comm).unwrap();
        push_vec(TestVector {
            id: "valid_raw_u256_max_amount".into(),
            description: "Raw format with U256::MAX amount and null optional fields".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(comm),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: true,
            expected: Some(expected_from_verified(&root_cert, &verified)),
            expected_root: None,
        });
    }

    // 5. Max fee bps=65535 + raw amount="1"
    {
        let payload = make_payload_json(&[
            ("format", json!("raw")),
            ("amount_in", json!("1")),
            ("integrator_fee_bps", json!(65535)),
        ]);
        let comm = sign_commitment(&leaf_sk, &leaf_pem, &payload);
        let verified = verify_order_commitment_historical(&root_cert, &comm).unwrap();
        push_vec(TestVector {
            id: "valid_raw_min_amount_and_max_fee".into(),
            description: "Raw amount=1 with max uint16 integrator_fee_bps=65535".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(comm),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: true,
            expected: Some(expected_from_verified(&root_cert, &verified)),
            expected_root: None,
        });
    }

    // 6. Multi-hop root -> intermediate(pathLen=0) -> leaf
    let inter_nb = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
    let inter_na = Utc.with_ymd_and_hms(2027, 6, 1, 0, 0, 0).unwrap();
    let (inter1_cert, inter1_pem) = issue_intermediate(
        &root_sk,
        &root_cert_obj.tbs_certificate.subject,
        root_sk.ski(),
        inter1_sk.public_key(),
        "Rift Intermediate CA 1",
        Some(0),
        true,
        true,
        true,
        inter_nb,
        inter_na,
    );
    let (_, inter_leaf_pem) = issue_leaf(
        &inter1_sk,
        &inter1_cert.tbs_certificate.subject,
        leaf_sk.public_key(),
        LeafOptions::standard(inter1_sk.ski(), leaf_sk.public_key(), nb, na),
    );
    let multihop_bundle = format!("{inter_leaf_pem}{inter1_pem}");
    {
        let comm = sign_commitment(&leaf_sk, &multihop_bundle, &base_payload);
        let verified =
            verify_order_commitment_for_deposit(&root_cert, &comm, &base_expected, now_valid)
                .unwrap();
        push_vec(TestVector {
            id: "valid_multihop_root_inter_leaf".into(),
            description: "2-hop chain root -> intermediate(pathLen=0) -> leaf".into(),
            mode: "commitment_for_deposit".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(comm),
            order_response: None,
            order_response_json: None,
            expected_terms: Some(base_expected.clone()),
            now: Some("2026-06-02T00:10:00Z".into()),
            expect_valid: true,
            expected: Some(expected_from_verified(&root_cert, &verified)),
            expected_root: None,
        });
    }

    // 7. Maximum depth 4-certificate chain (root(pathLen=3) -> i1(2) -> i2(1) -> i3(0) -> leaf)
    {
        let (i1, i1_pem) = issue_intermediate(
            &root_sk,
            &deep_root_obj.tbs_certificate.subject,
            root_sk.ski(),
            inter1_sk.public_key(),
            "Rift Inter 1",
            Some(2),
            true,
            true,
            true,
            inter_nb,
            inter_na,
        );
        let (i2, i2_pem) = issue_intermediate(
            &inter1_sk,
            &i1.tbs_certificate.subject,
            inter1_sk.ski(),
            inter2_sk.public_key(),
            "Rift Inter 2",
            Some(1),
            true,
            true,
            true,
            inter_nb,
            inter_na,
        );
        let (i3, i3_pem) = issue_intermediate(
            &inter2_sk,
            &i2.tbs_certificate.subject,
            inter2_sk.ski(),
            inter3_sk.public_key(),
            "Rift Inter 3",
            Some(0),
            true,
            true,
            true,
            inter_nb,
            inter_na,
        );
        let (_, l4_pem) = issue_leaf(
            &inter3_sk,
            &i3.tbs_certificate.subject,
            leaf_sk.public_key(),
            LeafOptions::standard(inter3_sk.ski(), leaf_sk.public_key(), nb, na),
        );
        let chain4 = format!("{l4_pem}{i3_pem}{i2_pem}{i1_pem}");
        let comm = sign_commitment(&leaf_sk, &chain4, &base_payload);
        let verified = verify_order_commitment_historical(&deep_root_cert, &comm).unwrap();
        push_vec(TestVector {
            id: "valid_max_depth_4_cert_chain".into(),
            description: "Maximum length 4-cert chain (leaf + 3 intermediates)".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: deep_root_pem.clone(),
            commitment: Some(comm),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: true,
            expected: Some(expected_from_verified(&deep_root_cert, &verified)),
            expected_root: None,
        });
    }

    // 8. Exact 48h TTL + inclusive cert boundary (now == notBefore and now == notAfter)
    {
        let ttl48_na = nb + Duration::hours(48);
        let (_, pem48) = issue_leaf(
            &root_sk,
            &root_cert_obj.tbs_certificate.subject,
            leaf_sk.public_key(),
            LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), nb, ttl48_na),
        );
        let comm = sign_commitment(&leaf_sk, &pem48, &base_payload);
        let verified_nb =
            verify_order_commitment_for_deposit(&root_cert, &comm, &base_expected, nb).unwrap();
        push_vec(TestVector {
            id: "valid_leaf_ttl_exact_48h_at_not_before".into(),
            description: "Leaf TTL exactly 48h verified at inclusive now == notBefore".into(),
            mode: "commitment_for_deposit".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(comm.clone()),
            order_response: None,
            order_response_json: None,
            expected_terms: Some(base_expected.clone()),
            now: Some("2026-06-02T00:00:00Z".into()),
            expect_valid: true,
            expected: Some(expected_from_verified(&root_cert, &verified_nb)),
            expected_root: None,
        });
        let verified_na =
            verify_order_commitment_for_deposit(&root_cert, &comm, &base_expected, ttl48_na)
                .unwrap();
        push_vec(TestVector {
            id: "valid_leaf_ttl_exact_48h_at_not_after".into(),
            description: "Leaf TTL exactly 48h verified at inclusive now == notAfter".into(),
            mode: "commitment_for_deposit".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(comm),
            order_response: None,
            order_response_json: None,
            expected_terms: Some(base_expected.clone()),
            now: Some("2026-06-04T00:00:00Z".into()),
            expect_valid: true,
            expected: Some(expected_from_verified(&root_cert, &verified_na)),
            expected_root: None,
        });
    }

    // 9. Non-critical EKU & arbitrary non-critical OID (including multi-octet first subid 2.999.3 and opaque bytes 05 00) ignored
    {
        let mut opts = LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), nb, na);
        opts.extra_exts.push(encode_ext(
            ID_CE_EXT_KEY_USAGE,
            false,
            &ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH]),
        ));
        let (base_l, _) = issue_leaf(
            &root_sk,
            &root_cert_obj.tbs_certificate.subject,
            leaf_sk.public_key(),
            opts,
        );
        // Also append non-critical OID 2.999.3 (06 03 88 37 03) with opaque OCTET STRING (05 00)
        let ext_2_999_3 = tlv(
            0x30,
            &[
                tlv(0x06, &[0x88, 0x37, 0x03]), // OID 2.999.3 (first subid = 80 + 999 = 1079 = 0x88 0x37)
                tlv(0x04, &[0x05, 0x00]),       // opaque non-critical value
            ]
            .concat(),
        );
        let pem = append_raw_ext_and_resign(&root_sk, &base_l.tbs_certificate, &ext_2_999_3);
        let comm = sign_commitment(&leaf_sk, &pem, &base_payload);
        let verified = verify_order_commitment_historical(&root_cert, &comm).unwrap();
        push_vec(TestVector {
            id: "valid_non_critical_eku_and_multi_octet_oid_2_999_3".into(),
            description: "Non-critical EKU and multi-octet initial subid OID 2.999.3 are ignored"
                .into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(comm),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: true,
            expected: Some(expected_from_verified(&root_cert, &verified)),
            expected_root: None,
        });
    }

    // 10. Unicode scalar equivalence: escaped `\u00e9` and surrogate pair `\uD83D\uDE00` in signed JSON
    {
        let raw_payload = base_payload.replacen(
            "\"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266\"",
            "\"caf\\u00e9-\\uD83D\\uDE00\"",
            1,
        );
        let comm = sign_commitment(&leaf_sk, &leaf_pem, &raw_payload);
        let verified = verify_order_commitment_historical(&root_cert, &comm).unwrap();
        assert_eq!(verified.payload.to_address, "café-😀");
        push_vec(TestVector {
            id: "valid_unicode_scalar_escapes_and_surrogate_pair".into(),
            description: "Valid Unicode escape (\\u00e9) and UTF-16 surrogate pair (\\uD83D\\uDE00) decode identically".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(comm),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: true,
            expected: Some(expected_from_verified(&root_cert, &verified)),
            expected_root: None,
        });
    }

    // 11. Historical post-deposit refund_address populated (valid historical, invalid for_deposit)
    {
        let payload = make_payload_json(&[("refund_address", Value::Null)]);
        let pval: Value = serde_json::from_str(&payload).unwrap();
        let comm = sign_commitment(&leaf_sk, &leaf_pem, &payload);
        let mut order_val = make_order_response_json(&pval, Some(&comm));
        order_val["refund_address"] = json!("bc1qobserveddepositsenderaddress0000000000");
        order_val["status"] = json!("delivered");
        let order_raw = serde_json::to_string(&order_val).unwrap();
        let verified = verify_order_response_json_historical(&root_cert, &order_raw).unwrap();
        push_vec(TestVector {
            id: "valid_historical_post_deposit_refund_populated".into(),
            description: "Historical mode allows outer refund_address populated when committed refund_address is null".into(),
            mode: "order_response_json_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: None,
            order_response: None,
            order_response_json: Some(order_raw.clone()),
            expected_terms: None,
            now: None,
            expect_valid: true,
            expected: Some(expected_from_verified(&root_cert, &verified)),
            expected_root: None,
        });

        let mut exp_null_refund = base_expected.clone();
        exp_null_refund.refund_address = None;
        push_vec(TestVector {
            id: "err_order_outer_refund_injected_for_deposit".into(),
            description: "Pre-deposit mode rejects injected outer refund_address when committed refund_address is null".into(),
            mode: "order_response_json_for_deposit".into(),
            root_cert_pem: root_pem.clone(),
            commitment: None,
            order_response: None,
            order_response_json: Some(order_raw),
            expected_terms: Some(exp_null_refund),
            now: Some("2026-06-02T00:10:00Z".into()),
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }

    // 12. Nanosecond boundary for deposit_deadline (1ns before=valid, exact=invalid, 1ns after=invalid)
    {
        let payload =
            make_payload_json(&[("deposit_deadline", json!("2026-06-02T01:00:00.123456789Z"))]);
        let comm = sign_commitment(&leaf_sk, &leaf_pem, &payload);
        let now_before = parse_rfc3339_strict("2026-06-02T01:00:00.123456788Z", "now").unwrap();
        let verified =
            verify_order_commitment_for_deposit(&root_cert, &comm, &base_expected, now_before)
                .unwrap();
        push_vec(TestVector {
            id: "valid_deposit_deadline_1ns_before".into(),
            description: "now is 1 nanosecond before deposit_deadline (tests full ns precision)"
                .into(),
            mode: "commitment_for_deposit".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(comm.clone()),
            order_response: None,
            order_response_json: None,
            expected_terms: Some(base_expected.clone()),
            now: Some("2026-06-02T01:00:00.123456788Z".into()),
            expect_valid: true,
            expected: Some(expected_from_verified(&root_cert, &verified)),
            expected_root: None,
        });
        push_vec(TestVector {
            id: "err_for_deposit_deadline_exact_equal_ns".into(),
            description: "now == deposit_deadline at nanosecond precision is rejected".into(),
            mode: "commitment_for_deposit".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(comm.clone()),
            order_response: None,
            order_response_json: None,
            expected_terms: Some(base_expected.clone()),
            now: Some("2026-06-02T01:00:00.123456789Z".into()),
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
        push_vec(TestVector {
            id: "err_for_deposit_deadline_1ns_after".into(),
            description: "now is 1 nanosecond after deposit_deadline".into(),
            mode: "commitment_for_deposit".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(comm),
            order_response: None,
            order_response_json: None,
            expected_terms: Some(base_expected.clone()),
            now: Some("2026-06-02T01:00:00.123456790Z".into()),
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }

    // 13. Offset equivalence (+02:00 == Z) & CRLF PEM & omitted optional fields
    {
        let mut order_val = make_order_response_json(&base_payload_val, Some(&base_commitment));
        order_val["deposit_deadline"] = json!("2026-06-09T02:00:00.299938+02:00");
        let order_raw = serde_json::to_string(&order_val).unwrap();
        let verified = verify_order_response_json_for_deposit(
            &root_cert,
            &order_raw,
            &base_expected,
            now_valid,
        )
        .unwrap();
        push_vec(TestVector {
            id: "valid_deposit_deadline_offset_equivalence".into(),
            description: "Outer deposit_deadline with +02:00 matches Z instant".into(),
            mode: "order_response_json_for_deposit".into(),
            root_cert_pem: root_pem.clone(),
            commitment: None,
            order_response: None,
            order_response_json: Some(order_raw),
            expected_terms: Some(base_expected.clone()),
            now: Some("2026-06-02T00:10:00Z".into()),
            expect_valid: true,
            expected: Some(expected_from_verified(&root_cert, &verified)),
            expected_root: None,
        });

        let crlf_chain = format!("  \r\n{}\r\n  ", leaf_pem.replace('\n', "\r\n"));
        let comm = sign_commitment(&leaf_sk, &crlf_chain, &base_payload);
        let verified_crlf = verify_order_commitment_historical(&root_cert, &comm).unwrap();
        push_vec(TestVector {
            id: "valid_crlf_pem_and_whitespace".into(),
            description: "PEM bundle with CRLF line endings and ASCII whitespace".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(comm),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: true,
            expected: Some(expected_from_verified(&root_cert, &verified_crlf)),
            expected_root: None,
        });

        let omitted_payload = serde_json::to_string(&json!({
            "version": 1,
            "order_id": "01980000-0000-7000-8000-0000c0ffee43",
            "quote_id": "01980000-0000-7000-8000-0000c0ffee42",
            "format": "formatted",
            "deposit_address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
            "from": "bitcoin.btc",
            "to": "ethereum.usdc",
            "amount_in": "0.5",
            "to_address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            "deposit_deadline": "2026-06-09T00:00:00.299938Z",
            "signed_at": "2026-06-02T00:05:00Z"
        }))
        .unwrap();
        let comm_om = sign_commitment(&leaf_sk, &leaf_pem, &omitted_payload);
        let verified_om = verify_order_commitment_historical(&root_cert, &comm_om).unwrap();
        push_vec(TestVector {
            id: "valid_optional_fields_omitted".into(),
            description: "Optional payload fields omitted instead of null".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(comm_om),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: true,
            expected: Some(expected_from_verified(&root_cert, &verified_om)),
            expected_root: None,
        });
    }

    // ======================== P0-1: CALLER INTENT (EXPECTED TERMS) MISMATCHES ========================
    {
        let order_val = make_order_response_json(&base_payload_val, Some(&base_commitment));
        let order_raw = serde_json::to_string(&order_val).unwrap();
        let mut wrong_to = base_expected.clone();
        wrong_to.to_address = "0x000000000000000000000000000000000000dead".into();
        let mut wrong_quote = base_expected.clone();
        wrong_quote.quote_id = Some("01980000-0000-7000-8000-0000c0ffee99".into());
        let mut wrong_order = base_expected.clone();
        wrong_order.order_id = Some("01980000-0000-7000-8000-0000c0ffee98".into());
        let mut wrong_format = base_expected.clone();
        wrong_format.format = AmountFormat::Raw;
        let mut wrong_from = base_expected.clone();
        wrong_from.from = "ethereum.eth".into();
        let mut wrong_to_asset = base_expected.clone();
        wrong_to_asset.to = "arbitrum.usdc".into();
        let mut wrong_refund = base_expected.clone();
        wrong_refund.refund_address = None;
        let mut wrong_amount = base_expected.clone();
        wrong_amount.amount_in = "0.25".into();
        let mut wrong_fee = base_expected.clone();
        wrong_fee.integrator_fee_bps = Some(25);
        let mut wrong_fee_recip = base_expected.clone();
        wrong_fee_recip.integrator_fee_recipient =
            Some("0x000000000000000000000000000000000000beef".into());

        for (id, desc, exp) in [
            (
                "err_expected_to_address_mismatch",
                "P0-1 MITM defense: genuinely signed order has different to_address than caller requested",
                wrong_to,
            ),
            (
                "err_expected_quote_id_mismatch",
                "P0-1: genuinely signed order has different quote_id than caller requested",
                wrong_quote,
            ),
            (
                "err_expected_order_id_mismatch",
                "P0-1: genuinely signed order has different order_id than caller requested",
                wrong_order,
            ),
            (
                "err_expected_format_mismatch",
                "P0-1: genuinely signed order has different format than caller requested",
                wrong_format,
            ),
            (
                "err_expected_from_mismatch",
                "P0-1: genuinely signed order has different from asset than caller requested",
                wrong_from,
            ),
            (
                "err_expected_to_asset_mismatch",
                "P0-1: genuinely signed order has different to asset than caller requested",
                wrong_to_asset,
            ),
            (
                "err_expected_refund_address_mismatch",
                "P0-1: genuinely signed order has different refund_address than caller requested",
                wrong_refund,
            ),
            (
                "err_expected_amount_in_mismatch",
                "P0-1: genuinely signed order has different amount_in than caller requested",
                wrong_amount,
            ),
            (
                "err_expected_fee_bps_mismatch",
                "P0-1: genuinely signed order has different integrator_fee_bps than caller requested",
                wrong_fee,
            ),
            (
                "err_expected_fee_recipient_mismatch",
                "P0-1: genuinely signed order has different integrator_fee_recipient than caller requested",
                wrong_fee_recip,
            ),
        ] {
            push_vec(TestVector {
                id: id.into(),
                description: desc.into(),
                mode: "order_response_json_for_deposit".into(),
                root_cert_pem: root_pem.clone(),
                commitment: None,
                order_response: None,
                order_response_json: Some(order_raw.clone()),
                expected_terms: Some(exp),
                now: Some("2026-06-02T00:10:00Z".into()),
                expect_valid: false,
                expected: None,
                expected_root: None,
            });
        }
    }

    // ======================== P1-1: RAW OUTER JSON KEY SMUGGLING ========================
    {
        let order_val = make_order_response_json(&base_payload_val, Some(&base_commitment));
        let order_raw = serde_json::to_string(&order_val).unwrap();
        // Isolated case-colliding outer key: canonical lowercase deposit_address MATCHES signed
        // payload, while extra DEPOSIT_ADDRESS shadows it (isolates the case-collision rule).
        let case_smuggled = order_raw.replacen(
            "\"deposit_address\":\"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\"",
            "\"deposit_address\":\"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\",\"DEPOSIT_ADDRESS\":\"bc1qattacker000000000000000000000000000000\"",
            1,
        );
        push_vec(TestVector {
            id: "err_outer_json_case_colliding_key".into(),
            description:
                "P1-1: outer JSON has case-colliding DEPOSIT_ADDRESS alongside deposit_address"
                    .into(),
            mode: "order_response_json_for_deposit".into(),
            root_cert_pem: root_pem.clone(),
            commitment: None,
            order_response: None,
            order_response_json: Some(case_smuggled),
            expected_terms: Some(base_expected.clone()),
            now: Some("2026-06-02T00:10:00Z".into()),
            expect_valid: false,
            expected: None,
            expected_root: None,
        });

        // Duplicate outer key
        let dup_outer = order_raw.replacen(
            "\"deposit_address\":\"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\"",
            "\"deposit_address\":\"bc1qattacker000000000000000000000000000000\",\"deposit_address\":\"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\"",
            1,
        );
        push_vec(TestVector {
            id: "err_outer_json_duplicate_key".into(),
            description: "P1-1: outer JSON has duplicate deposit_address key".into(),
            mode: "order_response_json_for_deposit".into(),
            root_cert_pem: root_pem.clone(),
            commitment: None,
            order_response: None,
            order_response_json: Some(dup_outer),
            expected_terms: Some(base_expected.clone()),
            now: Some("2026-06-02T00:10:00Z".into()),
            expect_valid: false,
            expected: None,
            expected_root: None,
        });

        // Outer response as JSON array
        let arr_outer = serde_json::to_string(&json!([
            "01980000-0000-7000-8000-0000c0ffee43",
            "01980000-0000-7000-8000-0000c0ffee42",
            "formatted",
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
            "bitcoin.btc",
            "ethereum.usdc",
            "0.5",
            "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            "bc1q45qqgkrdq65wh2e0rc0ku3yg9ctgdu7kuagxr5",
            10,
            "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
            "2026-06-09T00:00:00.299938Z",
            base_commitment
        ]))
        .unwrap();
        push_vec(TestVector {
            id: "err_outer_json_array_rejected".into(),
            description: "P1-2a: outer OrderResponse encoded as positional JSON array".into(),
            mode: "order_response_json_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: None,
            order_response: None,
            order_response_json: Some(arr_outer),
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }

    // ======================== INVALID PEM / CHAIN STRUCTURE ========================

    for (id, desc, bad_chain) in [
        ("err_empty_chain", "Empty certificate_chain", String::new()),
        (
            "err_pem_preamble_junk",
            "Preamble text before BEGIN CERTIFICATE",
            format!("junk\n{leaf_pem}"),
        ),
        (
            "err_pem_trailing_junk",
            "Trailing text after END CERTIFICATE",
            format!("{leaf_pem}\njunk"),
        ),
        (
            "err_pem_inter_block_junk",
            "Comment text between PEM blocks",
            format!("{leaf_pem}\ncomment\n{inter1_pem}"),
        ),
        (
            "err_pem_blank_line_inside_body",
            "Blank line inside PEM base64 body",
            leaf_pem.replacen('\n', "\n\n", 2),
        ),
        (
            "err_pem_wrong_label",
            "Non-CERTIFICATE PEM label",
            leaf_pem.replace("CERTIFICATE", "PUBLIC KEY"),
        ),
        (
            "err_chain_too_long_5_certs",
            "Chain exceeds MAX_CERT_CHAIN_LEN=4",
            leaf_pem.repeat(5),
        ),
        (
            "err_reversed_chain_order",
            "Intermediate before leaf (not leaf-first)",
            format!("{inter1_pem}{inter_leaf_pem}"),
        ),
        (
            "err_root_included_in_chain",
            "Root CA erroneously appended to certificate_chain",
            format!("{leaf_pem}{root_pem}"),
        ),
    ] {
        push_vec(TestVector {
            id: id.into(),
            description: desc.into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(sign_commitment(&leaf_sk, &bad_chain, &base_payload)),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }

    // Deterministic PEM non-canonical pad bits for BOTH '=' (rem 2) and '==' (rem 1)!
    {
        let mut found_pad1 = false;
        let mut found_pad2 = false;
        for extra_len in 0..=4 {
            let mut opts = LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), nb, na);
            opts.cn = format!("{}{}", SIGNER_SAN_DNS, "a".repeat(extra_len));
            let (c, _) = issue_leaf(
                &root_sk,
                &root_cert_obj.tbs_certificate.subject,
                leaf_sk.public_key(),
                opts,
            );
            let der = c.to_der().unwrap();
            let b64 = BASE64.encode(&der);
            let pad = b64.chars().rev().take_while(|&ch| ch == '=').count();
            if pad == 1 && !found_pad1 {
                found_pad1 = true;
                let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
                let mutated = flip_b64_pad_bits(&b64);
                for chunk in mutated.as_bytes().chunks(64) {
                    pem.push_str(std::str::from_utf8(chunk).unwrap());
                    pem.push('\n');
                }
                pem.push_str("-----END CERTIFICATE-----\n");
                push_vec(TestVector {
                    id: "err_pem_non_canonical_pad_bits_1".into(),
                    description: "PEM base64 (single '=' pad) has non-zero trailing pad bits"
                        .into(),
                    mode: "commitment_historical".into(),
                    root_cert_pem: root_pem.clone(),
                    commitment: Some(sign_commitment(&leaf_sk, &pem, &base_payload)),
                    order_response: None,
                    order_response_json: None,
                    expected_terms: None,
                    now: None,
                    expect_valid: false,
                    expected: None,
                    expected_root: None,
                });
            } else if pad == 2 && !found_pad2 {
                found_pad2 = true;
                let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
                let mutated = flip_b64_pad_bits(&b64);
                for chunk in mutated.as_bytes().chunks(64) {
                    pem.push_str(std::str::from_utf8(chunk).unwrap());
                    pem.push('\n');
                }
                pem.push_str("-----END CERTIFICATE-----\n");
                push_vec(TestVector {
                    id: "err_pem_non_canonical_pad_bits_2".into(),
                    description: "PEM base64 (double '==' pad) has non-zero trailing pad bits"
                        .into(),
                    mode: "commitment_historical".into(),
                    root_cert_pem: root_pem.clone(),
                    commitment: Some(sign_commitment(&leaf_sk, &pem, &base_payload)),
                    order_response: None,
                    order_response_json: None,
                    expected_terms: None,
                    now: None,
                    expect_valid: false,
                    expected: None,
                    expected_root: None,
                });
            }
        }
        assert!(
            found_pad1 && found_pad2,
            "must emit both '=' and '==' pad-bit vectors"
        );
    }

    // ======================== INVALID X.509 / DER / RFC 9881 / RFC 5280 ========================

    {
        let non_canon_pem = make_non_canonical_der_pem(&leaf_cert_obj.to_der().unwrap());
        push_vec(TestVector {
            id: "err_non_canonical_der_long_length".into(),
            description: "Non-minimal DER length encoding (0x83 0x00 hi lo)".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(sign_commitment(&leaf_sk, &non_canon_pem, &base_payload)),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }

    push_vec(TestVector {
        id: "err_wrong_root_ca".into(),
        description: "Valid chain verified against a different Root CA".into(),
        mode: "commitment_historical".into(),
        root_cert_pem: wrong_root_pem,
        commitment: Some(base_commitment.clone()),
        order_response: None,
        order_response_json: None,
        expected_terms: None,
        now: None,
        expect_valid: false,
        expected: None,
        expected_root: None,
    });

    // Self-delegation: leaf reuses root key AND leaf reuses intermediate key (Opus P3-3!)
    {
        let (_, self_leaf_pem) = issue_leaf(
            &root_sk,
            &root_cert_obj.tbs_certificate.subject,
            root_sk.public_key(),
            LeafOptions::standard(root_sk.ski(), root_sk.public_key(), nb, na),
        );
        push_vec(TestVector {
            id: "err_self_delegation_leaf_equals_root".into(),
            description: "Leaf certificate reuses root public key".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(sign_commitment(&root_sk, &self_leaf_pem, &base_payload)),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });

        let (_, reuse_inter_leaf) = issue_leaf(
            &inter1_sk,
            &inter1_cert.tbs_certificate.subject,
            inter1_sk.public_key(),
            LeafOptions::standard(inter1_sk.ski(), inter1_sk.public_key(), nb, na),
        );
        push_vec(TestVector {
            id: "err_self_delegation_leaf_equals_intermediate".into(),
            description: "Leaf certificate reuses intermediate CA public key".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(sign_commitment(
                &inter1_sk,
                &format!("{reuse_inter_leaf}{inter1_pem}"),
                &base_payload,
            )),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });

        // Non-immediate ancestor key reuse: root -> inter1(pathLen=1) -> inter2 -> leaf reusing inter1's key!
        let (inter_pl1_cert, inter_pl1_pem) = issue_intermediate(
            &root_sk,
            &root_cert_obj.tbs_certificate.subject,
            root_sk.ski(),
            inter1_sk.public_key(),
            "Rift Intermediate CA PL1",
            Some(1),
            true,
            true,
            true,
            inter_nb,
            inter_na,
        );
        let (inter_child_cert, inter_child_pem) = issue_intermediate(
            &inter1_sk,
            &inter_pl1_cert.tbs_certificate.subject,
            inter1_sk.ski(),
            inter2_sk.public_key(),
            "Rift Intermediate CA Child",
            Some(0),
            true,
            true,
            true,
            inter_nb,
            inter_na,
        );
        let (_, leaf_reuses_grandparent_pem) = issue_leaf(
            &inter2_sk,
            &inter_child_cert.tbs_certificate.subject,
            inter1_sk.public_key(),
            LeafOptions::standard(inter2_sk.ski(), inter1_sk.public_key(), nb, na),
        );
        push_vec(TestVector {
            id: "err_ancestor_key_reuse_leaf_equals_grandparent".into(),
            description: "Leaf certificate reuses non-immediate ancestor (grandparent intermediate) public key".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(sign_commitment(
                &inter1_sk,
                &format!("{leaf_reuses_grandparent_pem}{inter_child_pem}{inter_pl1_pem}"),
                &base_payload,
            )),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }

    // pathLenConstraint exceeded
    {
        let (inter2_cert, inter2_pem) = issue_intermediate(
            &inter1_sk,
            &inter1_cert.tbs_certificate.subject,
            inter1_sk.ski(),
            inter2_sk.public_key(),
            "Rift Intermediate CA 2",
            None,
            true,
            true,
            true,
            inter_nb,
            inter_na,
        );
        let (_, leaf2_pem) = issue_leaf(
            &inter2_sk,
            &inter2_cert.tbs_certificate.subject,
            leaf_sk.public_key(),
            LeafOptions::standard(inter2_sk.ski(), leaf_sk.public_key(), nb, na),
        );
        push_vec(TestVector {
            id: "err_path_len_constraint_exceeded".into(),
            description: "Intermediate chain violates pathLenConstraint=0".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(sign_commitment(
                &leaf_sk,
                &format!("{leaf2_pem}{inter2_pem}{inter1_pem}"),
                &base_payload,
            )),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }

    // Leaf constraint & RFC 9881/5280 violations
    let mut push_bad_leaf = |id: &str, desc: &str, mutator: &dyn Fn(&mut LeafOptions)| {
        let mut opts = LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), nb, na);
        mutator(&mut opts);
        let (_, pem) = issue_leaf(
            &root_sk,
            &root_cert_obj.tbs_certificate.subject,
            leaf_sk.public_key(),
            opts,
        );
        push_vec(TestVector {
            id: id.into(),
            description: desc.into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(sign_commitment(&leaf_sk, &pem, &base_payload)),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    };

    push_bad_leaf(
        "err_leaf_ca_true",
        "Leaf sets BasicConstraints CA=true",
        &|o| {
            o.basic_constraints = Some((
                true,
                BasicConstraints {
                    ca: true,
                    path_len_constraint: None,
                },
            ));
        },
    );
    push_bad_leaf(
        "err_leaf_path_len_with_ca_false",
        "Leaf sets pathLenConstraint with CA=false",
        &|o| {
            o.basic_constraints = None;
            o.extra_exts.push(Extension {
                extn_id: ID_CE_BASIC_CONSTRAINTS,
                critical: true,
                extn_value: OctetString::new(vec![0x30, 0x03, 0x02, 0x01, 0x00]).unwrap(),
            });
        },
    );
    push_bad_leaf(
        "err_leaf_missing_basic_constraints",
        "Leaf omits BasicConstraints",
        &|o| {
            o.basic_constraints = None;
        },
    );
    push_bad_leaf("err_leaf_missing_key_usage", "Leaf omits KeyUsage", &|o| {
        o.key_usage = None;
    });
    push_bad_leaf(
        "err_leaf_missing_content_commitment_ku",
        "Leaf KeyUsage lacks contentCommitment",
        &|o| {
            o.key_usage = Some(KeyUsage(KeyUsages::DigitalSignature.into()));
        },
    );
    push_bad_leaf(
        "err_leaf_key_cert_sign_ku",
        "Leaf KeyUsage includes forbidden keyCertSign",
        &|o| {
            o.key_usage = Some(KeyUsage(
                KeyUsages::DigitalSignature | KeyUsages::NonRepudiation | KeyUsages::KeyCertSign,
            ));
        },
    );
    push_bad_leaf(
        "err_leaf_rfc9881_key_encipherment_ku",
        "RFC 9881 §5: ML-DSA leaf forbids keyEncipherment KeyUsage",
        &|o| {
            o.key_usage = Some(KeyUsage(
                KeyUsages::DigitalSignature
                    | KeyUsages::NonRepudiation
                    | KeyUsages::KeyEncipherment,
            ));
        },
    );
    push_bad_leaf(
        "err_leaf_undefined_ku_bit_9",
        "KeyUsage sets undefined bit 9 (> 9 bits)",
        &|o| {
            o.key_usage = None;
            // BIT STRING unused=6, bytes=[0xc0, 0x40] -> bits 0, 1, 9 set!
            o.extra_exts.push(Extension {
                extn_id: ID_CE_KEY_USAGE,
                critical: true,
                extn_value: OctetString::new(vec![0x03, 0x03, 0x06, 0xc0, 0x40]).unwrap(),
            });
        },
    );
    push_bad_leaf(
        "err_leaf_wrong_san_dns",
        "Leaf SAN has wrong DNS name",
        &|o| {
            o.san_dns = Some("evil-signer.rift.internal".into());
        },
    );
    push_bad_leaf("err_leaf_missing_san", "Leaf omits SubjectAltName", &|o| {
        o.san_dns = None;
    });
    push_bad_leaf(
        "err_leaf_wrong_aki",
        "Leaf AKI does not match parent SKI",
        &|o| {
            let mut bad = root_sk.ski();
            bad[0] ^= 0xff;
            o.aki = Some(bad);
        },
    );
    push_bad_leaf(
        "err_leaf_missing_aki",
        "Leaf omits AuthorityKeyIdentifier",
        &|o| {
            o.aki = None;
        },
    );
    push_bad_leaf(
        "err_leaf_critical_aki",
        "Leaf sets AuthorityKeyIdentifier critical=true (RFC 5280 §4.2.1.1)",
        &|o| {
            o.aki = None;
            o.extra_exts.push(Extension {
                extn_id: ID_CE_AUTHORITY_KEY_IDENTIFIER,
                critical: true,
                extn_value: OctetString::new(tlv(0x30, &tlv(0x80, &root_sk.ski()))).unwrap(),
            });
        },
    );
    push_bad_leaf(
        "err_leaf_critical_ski",
        "Leaf sets SubjectKeyIdentifier critical=true (RFC 5280 §4.2.1.2)",
        &|o| {
            o.ski = None;
            o.extra_exts.push(Extension {
                extn_id: ID_CE_SUBJECT_KEY_IDENTIFIER,
                critical: true,
                extn_value: OctetString::new(tlv(0x04, &leaf_sk.ski())).unwrap(),
            });
        },
    );
    push_bad_leaf(
        "err_leaf_empty_ski",
        "P1-2c: Leaf SKI is empty OCTET STRING (04 00)",
        &|o| {
            o.ski = None;
            o.extra_exts.push(Extension {
                extn_id: ID_CE_SUBJECT_KEY_IDENTIFIER,
                critical: false,
                extn_value: OctetString::new(vec![0x04, 0x00]).unwrap(),
            });
        },
    );
    push_bad_leaf(
        "err_leaf_wrong_ski",
        "Leaf SKI does not match leaf public key",
        &|o| {
            let mut bad = leaf_sk.ski();
            bad[0] ^= 0xff;
            o.ski = Some(bad);
        },
    );
    push_bad_leaf("err_leaf_ttl_exceeds_48h", "Leaf TTL is 48h + 1s", &|o| {
        o.validity = Validity {
            not_before: to_x509_time(nb),
            not_after: to_x509_time(nb + Duration::hours(48) + Duration::seconds(1)),
        };
    });
    push_bad_leaf(
        "err_leaf_window_exceeds_parent",
        "Leaf notBefore precedes root notBefore",
        &|o| {
            let early = Utc.with_ymd_and_hms(2025, 12, 31, 23, 0, 0).unwrap();
            o.validity = Validity {
                not_before: to_x509_time(early),
                not_after: to_x509_time(early + Duration::hours(24)),
            };
        },
    );
    push_bad_leaf(
        "err_leaf_critical_eku_rejected",
        "Leaf carries critical unrecognized extension (EKU)",
        &|o| {
            o.extra_exts.push(encode_ext(
                ID_CE_EXT_KEY_USAGE,
                true,
                &ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH]),
            ));
        },
    );
    push_bad_leaf(
        "err_leaf_generalized_time_pre_2050",
        "Leaf uses GeneralizedTime for year 2026",
        &|o| {
            o.validity = Validity {
                not_before: Time::GeneralTime(
                    GeneralizedTime::from_system_time(std::time::SystemTime::from(nb)).unwrap(),
                ),
                not_after: to_x509_time(na),
            };
        },
    );
    push_bad_leaf(
        "err_leaf_alg_params_null",
        "ML-DSA-65 AlgorithmIdentifier has explicit NULL parameters",
        &|o| {
            let with_null = AlgorithmIdentifierOwned {
                oid: ML_DSA_65_CONST_OID,
                parameters: Some(Any::null()),
            };
            o.sig_alg = with_null.clone();
            o.outer_alg = with_null;
        },
    );
    push_bad_leaf(
        "err_leaf_duplicate_extension",
        "Leaf has duplicate SubjectAltName extension",
        &|o| {
            o.extra_exts.push(encode_ext(
                ID_CE_SUBJECT_ALT_NAME,
                false,
                &SubjectAltName(vec![GeneralName::DnsName(
                    Ia5String::new(SIGNER_SAN_DNS).unwrap(),
                )]),
            ));
        },
    );
    push_bad_leaf(
        "err_leaf_v1_cert",
        "Leaf uses X.509 v1 instead of v3",
        &|o| {
            o.version = Version::V1;
        },
    );

    // P1-2d: Non-minimal OID first subidentifier `06 02 80 01` on leaf
    {
        let bad_oid_ext = tlv(
            0x30,
            &[tlv(0x06, &[0x80, 0x01]), tlv(0x04, &[0x05, 0x00])].concat(),
        );
        let pem = append_raw_ext_and_resign(&root_sk, &leaf_cert_obj.tbs_certificate, &bad_oid_ext);
        push_vec(TestVector {
            id: "err_leaf_oid_non_canonical_first_subid".into(),
            description: "P1-2d: extension OID 06 02 80 01 has leading 0x80 in first subidentifier"
                .into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(sign_commitment(&leaf_sk, &pem, &base_payload)),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }

    // P1-2f: Forbidden issuerUniqueID [1] and subjectUniqueID [2]
    for (id, tag) in [
        ("err_leaf_issuer_unique_id", 0x81_u8),
        ("err_leaf_subject_unique_id", 0x82_u8),
    ] {
        let pem = insert_unique_id_and_resign(&root_sk, &leaf_cert_obj.tbs_certificate, tag);
        push_vec(TestVector {
            id: id.into(),
            description: "P1-2f: RFC 5280 forbids issuerUniqueID/subjectUniqueID".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(sign_commitment(&leaf_sk, &pem, &base_payload)),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }

    // Flipped byte in leaf X.509 signature
    {
        let mut bad_cert = leaf_cert_obj.clone();
        let mut sig_bytes = bad_cert.signature.raw_bytes().to_vec();
        sig_bytes[10] ^= 0x01;
        bad_cert.signature = BitString::from_bytes(&sig_bytes).unwrap();
        let pem = cert_to_pem(&bad_cert);
        push_vec(TestVector {
            id: "err_leaf_bad_signature".into(),
            description: "Corrupted byte in leaf X.509 ML-DSA-65 signature".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(sign_commitment(&leaf_sk, &pem, &base_payload)),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }

    // Intermediate constraint violations (incl. empty AKI 80 00, wrong AKI, wrong SKI, wrong issuer, window)
    for (id, desc, bc_crit, ca, kcs) in [
        (
            "err_inter_ca_false",
            "Intermediate sets BasicConstraints CA=false",
            true,
            false,
            true,
        ),
        (
            "err_inter_bc_non_critical",
            "Intermediate sets non-critical BasicConstraints",
            false,
            true,
            true,
        ),
        (
            "err_inter_missing_key_cert_sign",
            "Intermediate KeyUsage lacks keyCertSign",
            true,
            true,
            false,
        ),
    ] {
        let (bad_inter_cert, bad_inter_pem) = issue_intermediate(
            &root_sk,
            &root_cert_obj.tbs_certificate.subject,
            root_sk.ski(),
            inter1_sk.public_key(),
            "Rift Bad Intermediate",
            None,
            bc_crit,
            ca,
            kcs,
            inter_nb,
            inter_na,
        );
        let (_, lpem) = issue_leaf(
            &inter1_sk,
            &bad_inter_cert.tbs_certificate.subject,
            leaf_sk.public_key(),
            LeafOptions::standard(inter1_sk.ski(), leaf_sk.public_key(), nb, na),
        );
        push_vec(TestVector {
            id: id.into(),
            description: desc.into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(sign_commitment(
                &leaf_sk,
                &format!("{lpem}{bad_inter_pem}"),
                &base_payload,
            )),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }
    // P1-2c: Intermediate with empty AKI keyIdentifier (80 00)
    {
        let mut bad_inter_tbs = inter1_cert.tbs_certificate.clone();
        bad_inter_tbs.extensions.as_mut().unwrap()[2] = Extension {
            extn_id: ID_CE_AUTHORITY_KEY_IDENTIFIER,
            critical: false,
            extn_value: OctetString::new(vec![0x30, 0x02, 0x80, 0x00]).unwrap(),
        };
        let bad_inter_cert = sign_tbs(&root_sk, bad_inter_tbs);
        let bad_inter_pem = cert_to_pem(&bad_inter_cert);
        push_vec(TestVector {
            id: "err_inter_empty_aki".into(),
            description: "P1-2c: Intermediate AKI keyIdentifier is empty (80 00)".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(sign_commitment(
                &leaf_sk,
                &format!("{inter_leaf_pem}{bad_inter_pem}"),
                &base_payload,
            )),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }

    // Invalid Root CA certs (non-CA, bad self-sig, empty SAN 30 00, pre-1970 UTCTime, non-self-issued, missing KU, wrong SKI)
    {
        // Root CA with cA=false
        let mut bad_root_tbs = root_cert_obj.tbs_certificate.clone();
        bad_root_tbs.extensions.as_mut().unwrap()[0] = encode_ext(
            ID_CE_BASIC_CONSTRAINTS,
            true,
            &BasicConstraints {
                ca: false,
                path_len_constraint: None,
            },
        );
        push_vec(TestVector {
            id: "err_root_non_ca".into(),
            description: "Root CA certificate with BasicConstraints CA=false".into(),
            mode: "root_cert".into(),
            root_cert_pem: cert_to_pem(&sign_tbs(&root_sk, bad_root_tbs)),
            commitment: None,
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });

        // Root CA with corrupted self-signature
        let mut bad_sig_root = root_cert_obj.clone();
        let mut sig = bad_sig_root.signature.raw_bytes().to_vec();
        sig[0] ^= 0x80;
        bad_sig_root.signature = BitString::from_bytes(&sig).unwrap();
        push_vec(TestVector {
            id: "err_root_bad_self_signature".into(),
            description: "Root CA certificate with corrupted self-signature".into(),
            mode: "root_cert".into(),
            root_cert_pem: cert_to_pem(&bad_sig_root),
            commitment: None,
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });

        // P1-2h: Root CA with empty SAN (30 00)
        let mut empty_san_root_tbs = root_cert_obj.tbs_certificate.clone();
        empty_san_root_tbs
            .extensions
            .as_mut()
            .unwrap()
            .push(Extension {
                extn_id: ID_CE_SUBJECT_ALT_NAME,
                critical: false,
                extn_value: OctetString::new(vec![0x30, 0x00]).unwrap(),
            });
        push_vec(TestVector {
            id: "err_root_empty_san".into(),
            description: "P1-2h: Root CA with empty SubjectAltName SEQUENCE (30 00)".into(),
            mode: "root_cert".into(),
            root_cert_pem: cert_to_pem(&sign_tbs(&root_sk, empty_san_root_tbs)),
            commitment: None,
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });

        // Root CA missing KeyUsage
        let mut no_ku_root_tbs = root_cert_obj.tbs_certificate.clone();
        no_ku_root_tbs.extensions.as_mut().unwrap().remove(1);
        push_vec(TestVector {
            id: "err_root_missing_key_usage".into(),
            description: "Root CA missing KeyUsage extension".into(),
            mode: "root_cert".into(),
            root_cert_pem: cert_to_pem(&sign_tbs(&root_sk, no_ku_root_tbs)),
            commitment: None,
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });

        // Root CA not self-issued (issuer != subject)
        let mut not_self_tbs = root_cert_obj.tbs_certificate.clone();
        not_self_tbs.issuer = std::str::FromStr::from_str("CN=Different Issuer").unwrap();
        push_vec(TestVector {
            id: "err_root_not_self_issued".into(),
            description: "Root CA issuer does not equal subject".into(),
            mode: "root_cert".into(),
            root_cert_pem: cert_to_pem(&sign_tbs(&root_sk, not_self_tbs)),
            commitment: None,
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });

        // P1-2g / P2-02: Root CA with pre-1970 UTCTime `650101000000Z` (1965)
        let root_der = root_cert_obj.tbs_certificate.to_der().unwrap();
        let needle = b"260101000000Z";
        let pos = root_der
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap();
        let mut pre1970_tbs = root_der.clone();
        pre1970_tbs[pos..pos + needle.len()].copy_from_slice(b"650101000000Z");
        push_vec(TestVector {
            id: "err_root_utctime_pre_1970".into(),
            description: "P1-2g: Root CA UTCTime 1965 precedes 1970 floor".into(),
            mode: "root_cert".into(),
            root_cert_pem: wrap_pem(&wrap_and_sign_raw_tbs(&root_sk, &pre1970_tbs)),
            commitment: None,
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });

        // Valid 1970 UTCTime boundary (700101000000Z) on root!
        let mut y1970_tbs = root_der;
        y1970_tbs[pos..pos + needle.len()].copy_from_slice(b"700101000000Z");
        let y1970_pem = wrap_pem(&wrap_and_sign_raw_tbs(&root_sk, &y1970_tbs));
        let y1970_root = CommitmentRootCert::from_pem(&y1970_pem).unwrap();
        push_vec(TestVector {
            id: "valid_root_utctime_1970".into(),
            description: "Root CA UTCTime 1970-01-01T00:00:00Z is accepted".into(),
            mode: "root_cert".into(),
            root_cert_pem: y1970_pem,
            commitment: None,
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: true,
            expected: None,
            expected_root: Some(expected_root_from_cert(&y1970_root)),
        });

        // Keep helper imports used cleanly (positive_serial, spki, Name, UtcTime)
        let _ = (
            positive_serial,
            spki,
            std::any::type_name::<Name>(),
            std::any::type_name::<UtcTime>(),
        );
    }

    // ======================== INVALID COMMITMENT SIGNATURE / BASE64 ========================

    {
        let mut c = base_commitment.clone();
        c.algorithm = "ed25519".into();
        push_vec(TestVector {
            id: "err_wrong_algorithm_field".into(),
            description: "Commitment algorithm is not ml-dsa-65".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(c),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }
    {
        let mut c = base_commitment.clone();
        c.signature = format!("{}\n", c.signature);
        push_vec(TestVector {
            id: "err_sig_base64_whitespace".into(),
            description: "Commitment signature base64 contains trailing newline".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(c),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }
    {
        let mut c = base_commitment.clone();
        let mut raw = BASE64.decode(&c.signature).unwrap();
        raw.pop();
        c.signature = BASE64.encode(&raw);
        push_vec(TestVector {
            id: "err_sig_wrong_length".into(),
            description: "Commitment signature is 3308 bytes instead of 3309".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(c),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }
    {
        let raw_sig = leaf_sk.sign_raw(base_payload.as_bytes());
        let mut c = base_commitment.clone();
        c.signature = BASE64.encode(raw_sig);
        push_vec(TestVector {
            id: "err_sig_missing_domain_prefix".into(),
            description: "Payload signed without domain prefix rift/order-commitment/v1\\n".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(c),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }
    {
        let mut c = base_commitment.clone();
        c.payload = c.payload.replace("\"0.5\"", "\"0.6\"");
        push_vec(TestVector {
            id: "err_sig_tampered_payload".into(),
            description: "amount_in mutated after signing".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(c),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }

    // ======================== INVALID PAYLOAD JSON & INVARIANTS (VALID SIG!) ========================

    let mut push_bad_payload = |id: &str, desc: &str, bad_payload_json: String| {
        let comm = sign_commitment(&leaf_sk, &leaf_pem, &bad_payload_json);
        // Real ML-DSA-65 cryptographic verification sanity check (Astra P3-04!)
        let mut msg = Vec::new();
        msg.extend_from_slice(ORDER_COMMITMENT_DOMAIN_PREFIX);
        msg.extend_from_slice(bad_payload_json.as_bytes());
        let raw_sig = BASE64.decode(&comm.signature).unwrap();
        aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::ML_DSA_65,
            leaf_sk.public_key().as_bytes(),
        )
        .verify(&msg, &raw_sig)
        .expect("sanity: generated payload signature must cryptographically verify");
        push_vec(TestVector {
            id: id.into(),
            description: desc.into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(comm),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    };

    // P1-2a: Payload as positional JSON array
    push_bad_payload(
        "err_payload_json_array_rejected",
        "P1-2a: signed payload is a positional JSON array instead of an object",
        serde_json::to_string(&json!([
            1,
            "01980000-0000-7000-8000-0000c0ffee43",
            "01980000-0000-7000-8000-0000c0ffee42",
            "formatted",
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
            "bitcoin.btc",
            "ethereum.usdc",
            "0.5",
            "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            null,
            null,
            null,
            "2026-06-09T00:00:00.299938Z",
            "2026-06-02T00:05:00Z"
        ]))
        .unwrap(),
    );
    // P1-2b: Unicode digits in deposit_deadline
    push_bad_payload(
        "err_payload_timestamp_unicode_digits",
        "P1-2b: deposit_deadline uses fullwidth/Arabic-Indic Unicode digits",
        make_payload_json(&[("deposit_deadline", json!("２０２６-06-09T00:00:00.٥Z"))]),
    );
    // P1-2i / P2-1: Unpaired UTF-16 surrogate escape in JSON string
    push_bad_payload(
        "err_payload_lone_surrogate_escape",
        "P1-2i: signed payload string contains unpaired UTF-16 surrogate \\uD800",
        base_payload.replacen(
            "\"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266\"",
            "\"0xUSER\\uD800\"",
            1,
        ),
    );
    // P1-2j: Year 0000 and UTC rollover to year 10000 / 0000
    push_bad_payload(
        "err_payload_timestamp_year_0000",
        "P1-2j: deposit_deadline year 0000 is outside 0001..=9999",
        make_payload_json(&[("deposit_deadline", json!("0000-01-01T00:00:00Z"))]),
    );
    push_bad_payload(
        "err_payload_timestamp_utc_year_10000",
        "P1-2j: 9999-12-31T23:59:59-01:00 rolls over to UTC year 10000",
        make_payload_json(&[("deposit_deadline", json!("9999-12-31T23:59:59-01:00"))]),
    );
    push_bad_payload(
        "err_payload_timestamp_utc_year_0000",
        "P1-2j: 0001-01-01T00:30:00+01:00 rolls under to UTC year 0000",
        make_payload_json(&[("deposit_deadline", json!("0001-01-01T00:30:00+01:00"))]),
    );

    push_bad_payload(
        "err_payload_duplicate_json_key",
        "Signed payload JSON has duplicate deposit_address key",
        base_payload.replacen(
            "\"deposit_address\":\"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\"",
            "\"deposit_address\":\"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\",\"deposit_address\":\"bc1qattacker000000000000000000000000000000\"",
            1,
        ),
    );
    push_bad_payload(
        "err_payload_unicode_escaped_duplicate_key",
        "Signed payload JSON has Unicode-escaped duplicate key \\u0064eposit_address",
        base_payload.replacen(
            "\"deposit_address\":\"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\"",
            "\"deposit_address\":\"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\",\"\\u0064eposit_address\":\"bc1qattacker\"",
            1,
        ),
    );
    push_bad_payload(
        "err_payload_unknown_field",
        "Signed payload contains unknown field",
        make_payload_json(&[("extra", json!(1))]),
    );
    push_bad_payload(
        "err_payload_version_2",
        "Unsupported payload version 2",
        make_payload_json(&[("version", json!(2))]),
    );
    push_bad_payload(
        "err_payload_version_float",
        "Payload version encoded as float 1.0",
        base_payload.replacen("\"version\":1", "\"version\":1.0", 1),
    );
    push_bad_payload(
        "err_payload_version_bool",
        "Payload version encoded as boolean true",
        base_payload.replacen("\"version\":1", "\"version\":true", 1),
    );
    push_bad_payload(
        "err_payload_uppercase_uuid",
        "order_id uses uppercase hex",
        make_payload_json(&[("order_id", json!("01980000-0000-7000-8000-0000C0FFEE43"))]),
    );
    push_bad_payload(
        "err_payload_uppercase_quote_id",
        "quote_id uses uppercase hex",
        make_payload_json(&[("quote_id", json!("01980000-0000-7000-8000-0000C0FFEE42"))]),
    );
    push_bad_payload(
        "err_payload_empty_deposit_address",
        "Empty deposit_address",
        make_payload_json(&[("deposit_address", json!(""))]),
    );
    push_bad_payload(
        "err_payload_empty_refund_address",
        "Empty string refund_address",
        make_payload_json(&[("refund_address", json!(""))]),
    );
    push_bad_payload(
        "err_payload_amount_raw_leading_zero",
        "Raw amount with leading zero",
        make_payload_json(&[("format", json!("raw")), ("amount_in", json!("0500"))]),
    );
    push_bad_payload(
        "err_payload_amount_raw_zero",
        "Raw amount zero",
        make_payload_json(&[("format", json!("raw")), ("amount_in", json!("0"))]),
    );
    push_bad_payload(
        "err_payload_amount_raw_overflow_u256",
        "Raw amount equals 2^256 (exceeds U256::MAX)",
        make_payload_json(&[
            ("format", json!("raw")),
            (
                "amount_in",
                json!(
                    "115792089237316195423570985008687907853269984665640564039457584007913129639936"
                ),
            ),
        ]),
    );
    push_bad_payload(
        "err_payload_amount_formatted_zero",
        "Formatted amount zero (0.000)",
        make_payload_json(&[("amount_in", json!("0.000"))]),
    );
    push_bad_payload(
        "err_payload_amount_formatted_leading_zero",
        "Formatted amount leading zero (00.5)",
        make_payload_json(&[("amount_in", json!("00.5"))]),
    );
    push_bad_payload(
        "err_payload_amount_formatted_trailing_dot",
        "Formatted amount trailing dot (1.)",
        make_payload_json(&[("amount_in", json!("1."))]),
    );
    push_bad_payload(
        "err_payload_fee_bps_zero",
        "integrator_fee_bps is 0",
        make_payload_json(&[("integrator_fee_bps", json!(0))]),
    );
    push_bad_payload(
        "err_payload_fee_bps_only",
        "integrator_fee_bps set without recipient",
        make_payload_json(&[("integrator_fee_recipient", Value::Null)]),
    );
    push_bad_payload(
        "err_payload_fee_bps_float",
        "integrator_fee_bps encoded as float 10.0",
        base_payload.replacen(
            "\"integrator_fee_bps\":10",
            "\"integrator_fee_bps\":10.0",
            1,
        ),
    );
    push_bad_payload(
        "err_payload_fee_bps_overflow_u16",
        "integrator_fee_bps exceeds u16::MAX",
        make_payload_json(&[("integrator_fee_bps", json!(65536))]),
    );
    push_bad_payload(
        "err_payload_signed_at_before_cert",
        "signed_at precedes leaf cert notBefore",
        make_payload_json(&[("signed_at", json!("2026-06-01T23:59:59Z"))]),
    );
    push_bad_payload(
        "err_payload_signed_at_after_cert",
        "signed_at exceeds leaf cert notAfter",
        make_payload_json(&[("signed_at", json!("2026-06-03T00:00:01Z"))]),
    );
    push_bad_payload(
        "err_payload_timestamp_lowercase_t",
        "RFC 3339 timestamp with lowercase t",
        make_payload_json(&[("signed_at", json!("2026-06-02t00:05:00Z"))]),
    );
    push_bad_payload(
        "err_payload_timestamp_invalid_calendar_date",
        "RFC 3339 nonexistent date Feb 30",
        make_payload_json(&[("deposit_deadline", json!("2026-02-30T00:00:00Z"))]),
    );

    // ======================== PRE-DEPOSIT & OUTER ORDER CROSS-CHECKS ========================

    push_vec(TestVector {
        id: "err_for_deposit_cert_expired".into(),
        description: "Pre-deposit check fails when now > leaf.notAfter".into(),
        mode: "commitment_for_deposit".into(),
        root_cert_pem: root_pem.clone(),
        commitment: Some(base_commitment.clone()),
        order_response: None,
        order_response_json: None,
        expected_terms: Some(base_expected.clone()),
        now: Some("2026-06-03T00:00:01Z".into()),
        expect_valid: false,
        expected: None,
        expected_root: None,
    });
    push_vec(TestVector {
        id: "err_for_deposit_cert_not_yet_valid".into(),
        description: "Pre-deposit check fails when now < leaf.notBefore".into(),
        mode: "commitment_for_deposit".into(),
        root_cert_pem: root_pem.clone(),
        commitment: Some(base_commitment.clone()),
        order_response: None,
        order_response_json: None,
        expected_terms: Some(base_expected.clone()),
        now: Some("2026-06-01T23:59:59Z".into()),
        expect_valid: false,
        expected: None,
        expected_root: None,
    });
    {
        let order_val = make_order_response_json(&base_payload_val, None);
        push_vec(TestVector {
            id: "err_order_missing_commitment".into(),
            description: "OrderResponse has null commitment".into(),
            mode: "order_response_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: None,
            order_response: Some(order_val),
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }
    {
        let mut order_val = make_order_response_json(&base_payload_val, Some(&base_commitment));
        order_val["deposit_address"] = json!("bc1qmitmattackeraddress0000000000000000000");
        let order_raw = serde_json::to_string(&order_val).unwrap();
        push_vec(TestVector {
            id: "err_order_outer_deposit_address_mismatch".into(),
            description: "MITM swapped outer deposit_address while leaving valid commitment intact"
                .into(),
            mode: "order_response_json_for_deposit".into(),
            root_cert_pem: root_pem.clone(),
            commitment: None,
            order_response: None,
            order_response_json: Some(order_raw),
            expected_terms: Some(base_expected.clone()),
            now: Some("2026-06-02T00:10:00Z".into()),
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }
    {
        let mut order_val = make_order_response_json(&base_payload_val, Some(&base_commitment));
        order_val["deposit_deadline"] = json!("2026-06-09T00:00:00.299939Z");
        push_vec(TestVector {
            id: "err_order_outer_deadline_mismatch".into(),
            description: "Outer deposit_deadline differs by 1 microsecond from committed deadline"
                .into(),
            mode: "order_response_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: None,
            order_response: Some(order_val),
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });
    }

    // ======================== ROUND 2 AUDIT PARITY & DER PROFILE VECTORS ========================
    {
        // Astra P1-3: externally-tagged enum map for AmountFormat rejected in payload & outer JSON
        let bad_fmt_payload = base_payload.replacen(
            "\"format\":\"formatted\"",
            "\"format\":{\"formatted\":null}",
            1,
        );
        push_vec(TestVector {
            id: "err_payload_format_externally_tagged_object".into(),
            description:
                "Payload format field encoded as externally-tagged JSON object {\"formatted\":null}"
                    .into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(sign_commitment(&leaf_sk, &leaf_pem, &bad_fmt_payload)),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });

        let order_val = make_order_response_json(&base_payload_val, Some(&base_commitment));
        let order_raw = serde_json::to_string(&order_val).unwrap();
        let bad_outer_fmt = order_raw.replacen(
            "\"format\":\"formatted\"",
            "\"format\":{\"formatted\":null}",
            1,
        );
        push_vec(TestVector {
            id: "err_outer_json_format_externally_tagged_object".into(),
            description:
                "Outer JSON format field encoded as externally-tagged object {\"formatted\":null}"
                    .into(),
            mode: "order_response_json_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: None,
            order_response: None,
            order_response_json: Some(bad_outer_fmt),
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });

        // Opus P2-1: non-finite IEEE-754 float64 JSON numbers in outer JSON rejected uniformly
        let huge_exp = format!("{{\"extra\":1e400,{}", &order_raw[1..]);
        push_vec(TestVector {
            id: "err_outer_json_non_finite_exponent".into(),
            description: "Outer JSON contains overflowing float literal 1e400".into(),
            mode: "order_response_json_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: None,
            order_response: None,
            order_response_json: Some(huge_exp),
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });

        let huge_int = format!("{{\"extra\":1{},{}", "0".repeat(400), &order_raw[1..]);
        push_vec(TestVector {
            id: "err_outer_json_401_digit_integer".into(),
            description: "Outer JSON contains 401-digit integer exceeding finite float64 range"
                .into(),
            mode: "order_response_json_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: None,
            order_response: None,
            order_response_json: Some(huge_int),
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });

        // IEEE-754 float64 exact rounding boundary (requires serde_json float_roundtrip in Rust)
        let f64_max_ok = format!("{{\"extra\":1.7976931348623158e308,{}", &order_raw[1..]);
        let expected_f64_ok = expected_from_verified(
            &root_cert,
            &verify_order_response_json_historical(&root_cert, &f64_max_ok)
                .expect("1.7976931348623158e308 rounds to finite f64::MAX"),
        );
        push_vec(TestVector {
            id: "ok_outer_json_float64_max_roundtrip_edge".into(),
            description:
                "Outer JSON float 1.7976931348623158e308 rounds to finite IEEE-754 f64::MAX".into(),
            mode: "order_response_json_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: None,
            order_response: None,
            order_response_json: Some(f64_max_ok),
            expected_terms: None,
            now: None,
            expect_valid: true,
            expected: Some(expected_f64_ok),
            expected_root: None,
        });

        let f64_overflow = format!("{{\"extra\":1.797693134862315808e308,{}", &order_raw[1..]);
        push_vec(TestVector {
            id: "err_outer_json_float64_overflow_edge".into(),
            description:
                "Outer JSON float 1.797693134862315808e308 overflows IEEE-754 f64::MAX to infinity"
                    .into(),
            mode: "order_response_json_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: None,
            order_response: None,
            order_response_json: Some(f64_overflow),
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });

        // Opus P2-2: ASCII-only case folding (U+0130 "İd" is NOT a collision with "id")
        let non_ascii_key = format!("{{\"\\u0130d\":\"ignored\",{}", &order_raw[1..]);
        let expected_non_ascii = expected_from_verified(
            &root_cert,
            &verify_order_response_json_historical(&root_cert, &non_ascii_key)
                .expect("U+0130 non-ASCII key must not collide with ASCII id"),
        );
        push_vec(TestVector {
            id: "ok_outer_json_non_ascii_key_not_case_collision".into(),
            description: "Outer JSON key \\u0130d (Turkish dotted I) does not collide under ASCII-only case folding".into(),
            mode: "order_response_json_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: None,
            order_response: None,
            order_response_json: Some(non_ascii_key),
            expected_terms: None,
            now: None,
            expect_valid: true,
            expected: Some(expected_non_ascii),
            expected_root: None,
        });

        // Opus P2-3: exact value nesting depth boundary (depth 32 valid, depth 33 rejected)
        let depth32 = format!(
            "{{\"nested\":{}1{},{}",
            "[".repeat(31),
            "]".repeat(31),
            &order_raw[1..]
        );
        let expected_d32 = expected_from_verified(
            &root_cert,
            &verify_order_response_json_historical(&root_cert, &depth32)
                .expect("scalar at depth 32 must be accepted"),
        );
        push_vec(TestVector {
            id: "ok_outer_json_depth_32_scalar_allowed".into(),
            description: "Outer JSON with scalar at exact MAX_JSON_NESTING_DEPTH=32 is accepted"
                .into(),
            mode: "order_response_json_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: None,
            order_response: None,
            order_response_json: Some(depth32),
            expected_terms: None,
            now: None,
            expect_valid: true,
            expected: Some(expected_d32),
            expected_root: None,
        });

        let depth33 = format!(
            "{{\"nested\":{}1{},{}",
            "[".repeat(32),
            "]".repeat(32),
            &order_raw[1..]
        );
        push_vec(TestVector {
            id: "err_outer_json_depth_33_scalar_rejected".into(),
            description: "Outer JSON with scalar at depth 33 exceeds MAX_JSON_NESTING_DEPTH=32"
                .into(),
            mode: "order_response_json_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: None,
            order_response: None,
            order_response_json: Some(depth33),
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });

        // Astra P2-2: PEM double CR before END footer rejected
        let bad_cr_pem = leaf_pem.replace(
            "\n-----END CERTIFICATE-----",
            "\r\r\n-----END CERTIFICATE-----",
        );
        push_vec(TestVector {
            id: "err_pem_double_cr_before_end".into(),
            description: "PEM body ends with \\r\\r\\n before END CERTIFICATE footer".into(),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(sign_commitment(&leaf_sk, &bad_cr_pem, &base_payload)),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
            expect_valid: false,
            expected: None,
            expected_root: None,
        });

        // Astra P1-2: AKI unpaired issuer without serial, and AKI non-canonical serial INTEGER
        {
            let mut aki_unpaired_body = Vec::new();
            aki_unpaired_body.extend_from_slice(&tlv(0x80, &root_sk.ski()));
            aki_unpaired_body.extend_from_slice(&tlv(0xa1, &tlv(0x82, b"ca.example")));
            let mut opts = LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), nb, na);
            opts.aki = None;
            opts.extra_exts.push(Extension {
                extn_id: ID_CE_AUTHORITY_KEY_IDENTIFIER,
                critical: false,
                extn_value: OctetString::new(tlv(0x30, &aki_unpaired_body)).unwrap(),
            });
            let (_, pem) = issue_leaf(
                &root_sk,
                &root_cert_obj.tbs_certificate.subject,
                leaf_sk.public_key(),
                opts,
            );
            push_vec(TestVector {
                id: "err_aki_unpaired_issuer_without_serial".into(),
                description: "AuthorityKeyIdentifier has authorityCertIssuer [1] without authorityCertSerialNumber [2]".into(),
                mode: "commitment_historical".into(),
                root_cert_pem: root_pem.clone(),
                commitment: Some(sign_commitment(&leaf_sk, &pem, &base_payload)),
                order_response: None,
                order_response_json: None,
                expected_terms: None,
                now: None,
                expect_valid: false,
                expected: None,
                expected_root: None,
            });

            let mut aki_bad_serial_body = Vec::new();
            aki_bad_serial_body.extend_from_slice(&tlv(0x80, &root_sk.ski()));
            aki_bad_serial_body.extend_from_slice(&tlv(0xa1, &tlv(0x82, b"ca.example")));
            aki_bad_serial_body.extend_from_slice(&tlv(0x82, &[0x00, 0x01]));
            let mut opts2 = LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), nb, na);
            opts2.aki = None;
            opts2.extra_exts.push(Extension {
                extn_id: ID_CE_AUTHORITY_KEY_IDENTIFIER,
                critical: false,
                extn_value: OctetString::new(tlv(0x30, &aki_bad_serial_body)).unwrap(),
            });
            let (_, pem2) = issue_leaf(
                &root_sk,
                &root_cert_obj.tbs_certificate.subject,
                leaf_sk.public_key(),
                opts2,
            );
            push_vec(TestVector {
                id: "err_aki_non_canonical_serial_integer".into(),
                description: "AuthorityKeyIdentifier authorityCertSerialNumber [2] has non-minimal DER INTEGER bytes".into(),
                mode: "commitment_historical".into(),
                root_cert_pem: root_pem.clone(),
                commitment: Some(sign_commitment(&leaf_sk, &pem2, &base_payload)),
                order_response: None,
                order_response_json: None,
                expected_terms: None,
                now: None,
                expect_valid: false,
                expected: None,
                expected_root: None,
            });
        }

        // Astra P1-1: SAN invalid GeneralName tag 0x89 rejected
        {
            let mut san_body = Vec::new();
            san_body.extend_from_slice(&tlv(0x82, SIGNER_SAN_DNS.as_bytes()));
            san_body.extend_from_slice(&tlv(0x89, b"bogus"));
            let mut opts = LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), nb, na);
            opts.san_dns = None;
            opts.extra_exts.push(Extension {
                extn_id: ID_CE_SUBJECT_ALT_NAME,
                critical: false,
                extn_value: OctetString::new(tlv(0x30, &san_body)).unwrap(),
            });
            let (_, pem) = issue_leaf(
                &root_sk,
                &root_cert_obj.tbs_certificate.subject,
                leaf_sk.public_key(),
                opts,
            );
            push_vec(TestVector {
                id: "err_san_invalid_general_name_tag".into(),
                description: "SubjectAltName contains undefined GeneralName tag 0x89".into(),
                mode: "commitment_historical".into(),
                root_cert_pem: root_pem.clone(),
                commitment: Some(sign_commitment(&leaf_sk, &pem, &base_payload)),
                order_response: None,
                order_response_json: None,
                expected_terms: None,
                now: None,
                expect_valid: false,
                expected: None,
                expected_root: None,
            });
        }

        // Opus P3-1 + Astra P1-1: Constructed UTF8String (0x2C), invalid UTF-8 in UTF8String,
        // and malformed non-SET RDN inside leaf subject (all re-signed with root_sk!)
        {
            let valid_tbs = leaf_cert_obj.tbs_certificate.to_der().unwrap();
            let cn_oid_tlv = tlv(0x06, &[0x55, 0x04, 0x03]); // 2.5.4.3 (CN)
            let valid_subject = leaf_cert_obj.tbs_certificate.subject.to_der().unwrap();
            let replace_subject = |new_subject: &[u8]| -> String {
                let pos = valid_tbs
                    .windows(valid_subject.len())
                    .position(|w| w == valid_subject.as_slice())
                    .expect("valid_subject must occur in valid_tbs");
                let mut tbs_body = Vec::new();
                let inner_start = if valid_tbs[1] < 0x80 {
                    2
                } else {
                    2 + usize::from(valid_tbs[1] & 0x7f)
                };
                tbs_body.extend_from_slice(&valid_tbs[inner_start..pos]);
                tbs_body.extend_from_slice(new_subject);
                tbs_body.extend_from_slice(&valid_tbs[pos + valid_subject.len()..]);
                let new_tbs = tlv(0x30, &tbs_body);
                let signed_der = wrap_and_sign_raw_tbs(&root_sk, &new_tbs);
                wrap_pem(&signed_der)
            };

            // Constructed UTF8String (tag 0x2C containing inner 0x0C)
            let constructed_utf8 = tlv(0x2c, &tlv(0x0c, b"rift"));
            let mut atv_body = cn_oid_tlv.clone();
            atv_body.extend_from_slice(&constructed_utf8);
            let bad_subj_constructed = tlv(0x30, &tlv(0x31, &tlv(0x30, &atv_body)));
            push_vec(TestVector {
                id: "err_dn_constructed_utf8_string".into(),
                description: "Subject DN contains BER constructed UTF8String (tag 0x2C)".into(),
                mode: "commitment_historical".into(),
                root_cert_pem: root_pem.clone(),
                commitment: Some(sign_commitment(
                    &leaf_sk,
                    &replace_subject(&bad_subj_constructed),
                    &base_payload,
                )),
                order_response: None,
                order_response_json: None,
                expected_terms: None,
                now: None,
                expect_valid: false,
                expected: None,
                expected_root: None,
            });

            // Invalid UTF-8 bytes in UTF8String (0x0C)
            let bad_utf8 = tlv(0x0c, &[0xff, 0xfe]);
            let mut atv_body2 = cn_oid_tlv.clone();
            atv_body2.extend_from_slice(&bad_utf8);
            let bad_subj_utf8 = tlv(0x30, &tlv(0x31, &tlv(0x30, &atv_body2)));
            push_vec(TestVector {
                id: "err_dn_invalid_utf8_bytes".into(),
                description: "Subject DN UTF8String contains invalid UTF-8 bytes".into(),
                mode: "commitment_historical".into(),
                root_cert_pem: root_pem.clone(),
                commitment: Some(sign_commitment(
                    &leaf_sk,
                    &replace_subject(&bad_subj_utf8),
                    &base_payload,
                )),
                order_response: None,
                order_response_json: None,
                expected_terms: None,
                now: None,
                expect_valid: false,
                expected: None,
                expected_root: None,
            });

            // Malformed DN: SEQUENCE containing SEQUENCE instead of RDN SET
            let bad_subj_non_set = tlv(0x30, &tlv(0x30, &cn_oid_tlv));
            push_vec(TestVector {
                id: "err_dn_malformed_non_set_rdn".into(),
                description:
                    "Subject DN contains SEQUENCE instead of RelativeDistinguishedName SET".into(),
                mode: "commitment_historical".into(),
                root_cert_pem: root_pem.clone(),
                commitment: Some(sign_commitment(
                    &leaf_sk,
                    &replace_subject(&bad_subj_non_set),
                    &base_payload,
                )),
                order_response: None,
                order_response_json: None,
                expected_terms: None,
                now: None,
                expect_valid: false,
                expected: None,
                expected_root: None,
            });
        }
    }

    let count = vectors.len();
    let suite = ConformanceSuite {
        spec_version: 1,
        vectors,
    };
    let out_path = repo_root.join("vectors/conformance.json");
    let json_bytes = serde_json::to_string_pretty(&suite).unwrap();
    fs::write(&out_path, format!("{json_bytes}\n")).unwrap();
    println!(
        "Wrote {count} conformance vectors to {}",
        out_path.display()
    );
}
