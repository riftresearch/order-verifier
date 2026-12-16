//! Deterministic structure-aware adversarial corpus generator for the 4-way
//! differential fuzzer (Rust vs TypeScript vs Go vs Python).
//!
//! Includes:
//! - Deterministic labeled cases WITH independent `expect_valid` verdicts
//! - TBS-mutated AND RE-SIGNED ML-DSA-65 certificates (exercises X.509/DER parsing
//!   past signature verification!)
//! - Raw outer JSON key-smuggling & duplicate-key cases (passed verbatim without re-serialization!)

use std::io::{self, Write as _};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::{Duration, TimeZone as _, Utc};
use const_oid::ObjectIdentifier;
use const_oid::db::rfc5280::{ID_CE_BASIC_CONSTRAINTS, ID_CE_KEY_USAGE, ID_CE_SUBJECT_ALT_NAME};
use rift_order_verifier::x509::test_helpers::{
    LeafOptions, TestSigningKey, encode_ext, issue_intermediate, issue_leaf, issue_root,
    to_x509_time, wrap_and_sign_raw_tbs,
};
use rift_order_verifier::{AmountFormat, ExpectedOrderTerms, OrderCommitment, SIGNER_SAN_DNS};
use serde::Serialize;
use serde_json::{Value, json};
use x509_cert::der::Encode as _;
use x509_cert::der::asn1::{Ia5String, OctetString};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{KeyUsage, KeyUsages, SubjectAltName};
use x509_cert::time::Validity;

#[derive(Serialize)]
struct FuzzCase {
    label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    expect_valid: Option<bool>,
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
}

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn usize(&mut self, bound: usize) -> usize {
        usize::try_from(self.next_u64() % u64::try_from(bound).unwrap()).unwrap()
    }
}

fn wrap_pem(der: &[u8]) -> String {
    let b64 = BASE64.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

fn base_payload() -> String {
    serde_json::to_string(&json!({
        "version": 1,
        "order_id": "01980000-0000-7000-8000-0000c0ffee43",
        "quote_id": "01980000-0000-7000-8000-0000c0ffee42",
        "format": "formatted",
        "deposit_address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        "from": "bitcoin.btc",
        "to": "ethereum.usdc",
        "amount_in": "0.5",
        "to_address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        "refund_address": null,
        "integrator_fee_bps": null,
        "integrator_fee_recipient": null,
        "deposit_deadline": "2026-06-09T00:00:00.299938Z",
        "signed_at": "2026-06-02T00:05:00Z"
    }))
    .unwrap()
}

fn base_expected(refund: Option<String>) -> ExpectedOrderTerms {
    ExpectedOrderTerms {
        quote_id: Some("01980000-0000-7000-8000-0000c0ffee42".into()),
        order_id: Some("01980000-0000-7000-8000-0000c0ffee43".into()),
        format: AmountFormat::Formatted,
        from: "bitcoin.btc".into(),
        to: "ethereum.usdc".into(),
        amount_in: "0.5".into(),
        to_address: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266".into(),
        refund_address: refund,
        integrator_fee_bps: None,
        integrator_fee_recipient: None,
    }
}

#[allow(clippy::too_many_lines, clippy::similar_names)]
fn main() {
    let count_arg: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(1500);
    let seed_arg: u64 = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x51f7_c0de_2026);
    let mut rng = XorShift64(seed_arg);

    let root_sk = TestSigningKey::from_seed(&[0xa1; 32]);
    let inter1_sk = TestSigningKey::from_seed(&[0xa2; 32]);
    let inter2_sk = TestSigningKey::from_seed(&[0xa3; 32]);
    let inter3_sk = TestSigningKey::from_seed(&[0xa4; 32]);
    let leaf_sk = TestSigningKey::from_seed(&[0xa5; 32]);

    let (root_cert, root_pem) = issue_root(&root_sk, "Rift Order Commitment Root", Some(3));
    let nb = Utc.with_ymd_and_hms(2026, 6, 2, 0, 0, 0).unwrap();
    let na = nb + Duration::hours(24);
    let (leaf_cert, leaf_pem) = issue_leaf(
        &root_sk,
        &root_cert.tbs_certificate.subject,
        leaf_sk.public_key(),
        LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), nb, na),
    );
    let leaf_tbs_der = leaf_cert.tbs_certificate.to_der().unwrap();
    let root_tbs_der = root_cert.tbs_certificate.to_der().unwrap();
    let leaf_der = leaf_cert.to_der().unwrap();
    let ok_payload = base_payload();
    let ok_sig = leaf_sk.sign_payload(&ok_payload);

    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut emit = |case: &FuzzCase| {
        serde_json::to_writer(&mut out, case).unwrap();
        out.write_all(b"\n").unwrap();
    };

    // 1. Deterministic targeted parser-differential cases with explicit independent `expect_valid`!
    let targeted_payloads: Vec<(&str, bool, String)> = vec![
        (
            "json_unicode_escape_dup_key",
            false,
            ok_payload.replacen(
                "\"deposit_address\":\"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\"",
                "\"deposit_address\":\"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\",\"\\u0064eposit_address\":\"bc1qevil\"",
                1,
            ),
        ),
        ("json_neg_zero_version", false, ok_payload.replacen("\"version\":1", "\"version\":-0", 1)),
        ("json_sci_version", false, ok_payload.replacen("\"version\":1", "\"version\":1e0", 1)),
        ("json_trailing_garbage", false, format!("{ok_payload} {{}}")),
        ("json_bom_prefix", false, format!("\u{feff}{ok_payload}")),
        (
            "json_lone_high_surrogate",
            false,
            ok_payload.replacen("\"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266\"", "\"0x\\uD800\"", 1),
        ),
        (
            "json_lone_low_surrogate",
            false,
            ok_payload.replacen("\"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266\"", "\"0x\\uDC00\"", 1),
        ),
        (
            "json_valid_surrogate_pair",
            true,
            ok_payload.replacen("\"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266\"", "\"A\\uD83D\\uDE00\"", 1),
        ),
        (
            "json_fee_neg_zero",
            false,
            ok_payload
                .replacen("\"integrator_fee_bps\":null", "\"integrator_fee_bps\":-0", 1)
                .replacen("\"integrator_fee_recipient\":null", "\"integrator_fee_recipient\":\"0xabc\"", 1),
        ),
        (
            "json_fee_bool_true",
            false,
            ok_payload
                .replacen("\"integrator_fee_bps\":null", "\"integrator_fee_bps\":true", 1)
                .replacen("\"integrator_fee_recipient\":null", "\"integrator_fee_recipient\":\"0xabc\"", 1),
        ),
        (
            "json_fee_max_u16_valid",
            true,
            ok_payload
                .replacen("\"integrator_fee_bps\":null", "\"integrator_fee_bps\":65535", 1)
                .replacen("\"integrator_fee_recipient\":null", "\"integrator_fee_recipient\":\"0xabc\"", 1),
        ),
        ("json_amount_arabic_digit", false, ok_payload.replacen("\"0.5\"", "\"0.٥\"", 1)),
        ("json_amount_fullwidth_digit", false, ok_payload.replacen("\"0.5\"", "\"０.5\"", 1)),
        ("json_amount_plus_sign", false, ok_payload.replacen("\"0.5\"", "\"+0.5\"", 1)),
        ("json_amount_neg_sign", false, ok_payload.replacen("\"0.5\"", "\"-0.5\"", 1)),
        ("json_amount_leading_dot", false, ok_payload.replacen("\"0.5\"", "\".5\"", 1)),
        ("json_amount_double_dot", false, ok_payload.replacen("\"0.5\"", "\"1.2.3\"", 1)),
        ("json_amount_tiny_valid", true, ok_payload.replacen("\"0.5\"", "\"0.000000000000000001\"", 1)),
        (
            "json_amount_raw_one_valid",
            true,
            ok_payload.replacen("\"formatted\"", "\"raw\"", 1).replacen("\"0.5\"", "\"1\"", 1),
        ),
        (
            "json_ts_nanos_9_digits_valid",
            true,
            ok_payload.replacen("2026-06-09T00:00:00.299938Z", "2026-06-09T00:00:00.123456789Z", 1),
        ),
        (
            "json_ts_10_frac_digits_invalid",
            false,
            ok_payload.replacen("2026-06-09T00:00:00.299938Z", "2026-06-09T00:00:00.1234567890Z", 1),
        ),
        (
            "json_ts_minus_zero_offset_valid",
            true,
            ok_payload.replacen("2026-06-02T00:05:00Z", "2026-06-02T00:05:00-00:00", 1),
        ),
        (
            "json_ts_plus_2359_offset_valid",
            true,
            ok_payload.replacen("2026-06-02T00:05:00Z", "2026-06-03T00:04:00+23:59", 1),
        ),
        (
            "json_ts_plus_2400_invalid",
            false,
            ok_payload.replacen("2026-06-02T00:05:00Z", "2026-06-02T00:05:00+24:00", 1),
        ),
        (
            "json_ts_leap_second_60_invalid",
            false,
            ok_payload.replacen("2026-06-02T00:05:00Z", "2026-06-02T00:05:60Z", 1),
        ),
        (
            "json_ts_non_leap_feb29_invalid",
            false,
            ok_payload.replacen("2026-06-09T00:00:00.299938Z", "2026-02-29T00:00:00Z", 1),
        ),
        (
            "json_ts_leap_feb29_2028_valid",
            true,
            ok_payload.replacen("2026-06-09T00:00:00.299938Z", "2028-02-29T23:59:59Z", 1),
        ),
        (
            "json_ts_year_0001_valid",
            true,
            ok_payload.replacen("2026-06-09T00:00:00.299938Z", "0001-01-01T00:00:00Z", 1),
        ),
        (
            "json_ts_year_9999_valid",
            true,
            ok_payload.replacen("2026-06-09T00:00:00.299938Z", "9999-12-31T23:59:59Z", 1),
        ),
        (
            "json_ts_year_10000_utc_invalid",
            false,
            ok_payload.replacen("2026-06-09T00:00:00.299938Z", "9999-12-31T23:59:59-01:00", 1),
        ),
        (
            "json_ts_year_0000_utc_invalid",
            false,
            ok_payload.replacen("2026-06-09T00:00:00.299938Z", "0001-01-01T00:30:00+01:00", 1),
        ),
        (
            "json_ts_space_sep_invalid",
            false,
            ok_payload.replacen("2026-06-02T00:05:00Z", "2026-06-02 00:05:00Z", 1),
        ),
        (
            "json_ts_lowercase_z_invalid",
            false,
            ok_payload.replacen("2026-06-02T00:05:00Z", "2026-06-02T00:05:00z", 1),
        ),
        (
            "json_uuid_32_no_hyphens_invalid",
            false,
            ok_payload.replacen("01980000-0000-7000-8000-0000c0ffee43", "019800000000700080000000c0ffee43", 1),
        ),
        ("json_nested_object_in_field_invalid", false, ok_payload.replacen("\"0.5\"", "{\"a\":1}", 1)),
        ("json_array_in_field_invalid", false, ok_payload.replacen("\"0.5\"", "[\"0.5\"]", 1)),
    ];

    for (label, expect_valid, p) in targeted_payloads {
        let sig = leaf_sk.sign_payload(&p);
        emit(&FuzzCase {
            label: label.into(),
            expect_valid: Some(expect_valid),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(OrderCommitment {
                algorithm: "ml-dsa-65".into(),
                certificate_chain: leaf_pem.clone(),
                payload: p,
                signature: sig,
            }),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
        });
    }

    // 2. Targeted PEM whitespace & framing edge cases
    for (lbl, expect_valid, chain) in [
        ("pem_vtab_prefix", false, format!("\x0b{leaf_pem}")),
        ("pem_ff_suffix", false, format!("{leaf_pem}\x0c")),
        ("pem_nbsp_prefix", false, format!("\u{00a0}{leaf_pem}")),
        ("pem_bom_prefix", false, format!("\u{feff}{leaf_pem}")),
        ("pem_tab_spaces_ok", true, format!(" \t\r\n{leaf_pem}\t \n")),
        (
            "pem_no_nl_after_begin",
            false,
            leaf_pem.replacen(
                "-----BEGIN CERTIFICATE-----\n",
                "-----BEGIN CERTIFICATE-----",
                1,
            ),
        ),
        (
            "pem_no_nl_before_end",
            false,
            leaf_pem.replacen(
                "\n-----END CERTIFICATE-----",
                "-----END CERTIFICATE-----",
                1,
            ),
        ),
        (
            "pem_space_inside_b64",
            false,
            leaf_pem.replacen("MII", "M II", 1),
        ),
        (
            "pem_url_safe_b64",
            false,
            leaf_pem.replace('+', "-").replace('/', "_"),
        ),
    ] {
        emit(&FuzzCase {
            label: lbl.into(),
            expect_valid: Some(expect_valid),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(OrderCommitment {
                algorithm: "ml-dsa-65".into(),
                certificate_chain: chain,
                payload: ok_payload.clone(),
                signature: ok_sig.clone(),
            }),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
        });
    }

    // 3. Targeted DER canonicality & extension edge cases
    {
        let mut opts = LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), nb, na);
        opts.basic_constraints = None;
        opts.extra_exts.push(Extension {
            extn_id: ID_CE_BASIC_CONSTRAINTS,
            critical: true,
            extn_value: OctetString::new(vec![0x30, 0x03, 0x01, 0x01, 0x00]).unwrap(),
        });
        let (_, pem) = issue_leaf(
            &root_sk,
            &root_cert.tbs_certificate.subject,
            leaf_sk.public_key(),
            opts,
        );
        emit(&FuzzCase {
            label: "der_explicit_bc_ca_false".into(),
            expect_valid: Some(false),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(OrderCommitment {
                algorithm: "ml-dsa-65".into(),
                certificate_chain: pem,
                payload: ok_payload.clone(),
                signature: ok_sig.clone(),
            }),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
        });
    }
    {
        let mut opts = LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), nb, na);
        opts.key_usage = None;
        opts.extra_exts.push(Extension {
            extn_id: ID_CE_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(vec![0x03, 0x02, 0x00, 0xc0]).unwrap(),
        });
        let (_, pem) = issue_leaf(
            &root_sk,
            &root_cert.tbs_certificate.subject,
            leaf_sk.public_key(),
            opts,
        );
        emit(&FuzzCase {
            label: "der_non_canonical_key_usage_unused_bits".into(),
            expect_valid: Some(false),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(OrderCommitment {
                algorithm: "ml-dsa-65".into(),
                certificate_chain: pem,
                payload: ok_payload.clone(),
                signature: ok_sig.clone(),
            }),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
        });
    }
    {
        let mut opts = LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), nb, na);
        opts.san_dns = None;
        opts.extra_exts.push(encode_ext(
            ID_CE_SUBJECT_ALT_NAME,
            false,
            &SubjectAltName(vec![
                GeneralName::DnsName(Ia5String::new("other.rift.internal").unwrap()),
                GeneralName::DnsName(Ia5String::new(SIGNER_SAN_DNS).unwrap()),
            ]),
        ));
        let (_, pem) = issue_leaf(
            &root_sk,
            &root_cert.tbs_certificate.subject,
            leaf_sk.public_key(),
            opts,
        );
        emit(&FuzzCase {
            label: "x509_multi_san_valid".into(),
            expect_valid: Some(true),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(OrderCommitment {
                algorithm: "ml-dsa-65".into(),
                certificate_chain: pem,
                payload: ok_payload.clone(),
                signature: ok_sig.clone(),
            }),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
        });
    }
    for (lbl, crit) in [
        ("x509_custom_ext_non_crit_valid", false),
        ("x509_custom_ext_crit_invalid", true),
    ] {
        let mut opts = LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), nb, na);
        opts.extra_exts.push(Extension {
            extn_id: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.55555.1"),
            critical: crit,
            extn_value: OctetString::new(vec![0x04, 0x02, 0xab, 0xcd]).unwrap(),
        });
        let (_, pem) = issue_leaf(
            &root_sk,
            &root_cert.tbs_certificate.subject,
            leaf_sk.public_key(),
            opts,
        );
        emit(&FuzzCase {
            label: lbl.into(),
            expect_valid: Some(!crit),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(OrderCommitment {
                algorithm: "ml-dsa-65".into(),
                certificate_chain: pem,
                payload: ok_payload.clone(),
                signature: ok_sig.clone(),
            }),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
        });
    }

    // 4. Multi-hop 4-cert chain
    {
        let i_nb = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
        let i_na = Utc.with_ymd_and_hms(2027, 6, 1, 0, 0, 0).unwrap();
        let (i1, i1_pem) = issue_intermediate(
            &root_sk,
            &root_cert.tbs_certificate.subject,
            root_sk.ski(),
            inter1_sk.public_key(),
            "Inter 1",
            Some(2),
            true,
            true,
            true,
            i_nb,
            i_na,
        );
        let (i2, i2_pem) = issue_intermediate(
            &inter1_sk,
            &i1.tbs_certificate.subject,
            inter1_sk.ski(),
            inter2_sk.public_key(),
            "Inter 2",
            Some(1),
            true,
            true,
            true,
            i_nb,
            i_na,
        );
        let (i3, i3_pem) = issue_intermediate(
            &inter2_sk,
            &i2.tbs_certificate.subject,
            inter2_sk.ski(),
            inter3_sk.public_key(),
            "Inter 3",
            Some(0),
            true,
            true,
            true,
            i_nb,
            i_na,
        );
        let (_, l4_pem) = issue_leaf(
            &inter3_sk,
            &i3.tbs_certificate.subject,
            leaf_sk.public_key(),
            LeafOptions::standard(inter3_sk.ski(), leaf_sk.public_key(), nb, na),
        );
        emit(&FuzzCase {
            label: "x509_max_depth_4_chain_valid".into(),
            expect_valid: Some(true),
            mode: "commitment_historical".into(),
            root_cert_pem: root_pem.clone(),
            commitment: Some(OrderCommitment {
                algorithm: "ml-dsa-65".into(),
                certificate_chain: format!("{l4_pem}{i3_pem}{i2_pem}{i1_pem}"),
                payload: ok_payload.clone(),
                signature: ok_sig.clone(),
            }),
            order_response: None,
            order_response_json: None,
            expected_terms: None,
            now: None,
        });
    }

    // 5. Randomized structure-aware mutations INCLUDING RE-SIGNED TBS MUTATIONS (Opus P2-4!)
    for i in 0..count_arg {
        let kind = rng.usize(7);
        match kind {
            // Mutate leaf TBSCertificate AND RE-SIGN with root_sk! (Exercises DER & X.509 parsers past sig check!)
            0 => {
                let mut tbs = leaf_tbs_der.clone();
                match rng.usize(4) {
                    0 => {
                        let idx = rng.usize(tbs.len());
                        tbs[idx] ^= 1_u8 << rng.usize(8);
                    }
                    1 => {
                        // Mutate inside extensions region (last 180 bytes of TBS)
                        let start = tbs.len().saturating_sub(180);
                        let idx = start + rng.usize(tbs.len() - start);
                        tbs[idx] ^= 1_u8 << rng.usize(8);
                    }
                    2 => {
                        // Mutate inside header/validity/names region (first 160 bytes of TBS)
                        let bound = tbs.len().min(160);
                        let idx = rng.usize(bound);
                        tbs[idx] ^= 1_u8 << rng.usize(8);
                    }
                    _ => {
                        let cut = rng.usize(tbs.len());
                        tbs.truncate(cut);
                    }
                }
                let resigned_cert = wrap_and_sign_raw_tbs(&root_sk, &tbs);
                emit(&FuzzCase {
                    label: format!("rand_resigned_leaf_tbs_{i}"),
                    expect_valid: None,
                    mode: "commitment_historical".into(),
                    root_cert_pem: root_pem.clone(),
                    commitment: Some(OrderCommitment {
                        algorithm: "ml-dsa-65".into(),
                        certificate_chain: wrap_pem(&resigned_cert),
                        payload: ok_payload.clone(),
                        signature: ok_sig.clone(),
                    }),
                    order_response: None,
                    order_response_json: None,
                    expected_terms: None,
                    now: None,
                });
            }
            // Mutate root TBSCertificate AND RE-SIGN with root_sk!
            1 => {
                let mut tbs = root_tbs_der.clone();
                let idx = if rng.usize(2) == 0 {
                    // Header / validity / extensions (skip huge 1952B SPKI middle to hit interesting fields!)
                    let choice = rng.usize(2);
                    if choice == 0 {
                        rng.usize(tbs.len().min(140))
                    } else {
                        let start = tbs.len().saturating_sub(90);
                        start + rng.usize(tbs.len() - start)
                    }
                } else {
                    rng.usize(tbs.len())
                };
                tbs[idx] ^= 1_u8 << rng.usize(8);
                let resigned_root = wrap_and_sign_raw_tbs(&root_sk, &tbs);
                emit(&FuzzCase {
                    label: format!("rand_resigned_root_tbs_{i}"),
                    expect_valid: None,
                    mode: "root_cert".into(),
                    root_cert_pem: wrap_pem(&resigned_root),
                    commitment: None,
                    order_response: None,
                    order_response_json: None,
                    expected_terms: None,
                    now: None,
                });
            }
            // Mutate signed payload JSON with valid ML-DSA-65 signature
            2 => {
                let mut p = ok_payload.clone();
                match rng.usize(5) {
                    0 => {
                        let samples = [
                            "0",
                            "00",
                            "01",
                            "0.0",
                            "0.00",
                            "0.10",
                            "100.000",
                            "99999999999999999999999999999999999999999999999999999999999999999999999999999999",
                            "1.0e5",
                            " 1.0",
                            "1.0 ",
                            "0.000001",
                            "123456789",
                            "",
                            ".",
                            ".1",
                            "1.",
                        ];
                        let s = samples[rng.usize(samples.len())];
                        p = p.replacen("\"0.5\"", &format!("\"{s}\""), 1);
                        if rng.usize(2) == 0 {
                            p = p.replacen("\"formatted\"", "\"raw\"", 1);
                        }
                    }
                    1 => {
                        let delta_secs: i64 = i64::try_from(rng.usize(4000)).unwrap() - 2000;
                        let dt =
                            if rng.usize(2) == 0 { nb } else { na } + Duration::seconds(delta_secs);
                        p = p.replacen(
                            "2026-06-02T00:05:00Z",
                            &dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                            1,
                        );
                    }
                    2 => {
                        let bps_choices = [
                            "null", "0", "1", "100", "65535", "65536", "-1", "1.0", "\"10\"",
                            "true",
                        ];
                        let rec_choices = ["null", "\"\"", "\"0xabc\""];
                        let b = bps_choices[rng.usize(bps_choices.len())];
                        let r = rec_choices[rng.usize(rec_choices.len())];
                        p = p
                            .replacen(
                                "\"integrator_fee_bps\":null",
                                &format!("\"integrator_fee_bps\":{b}"),
                                1,
                            )
                            .replacen(
                                "\"integrator_fee_recipient\":null",
                                &format!("\"integrator_fee_recipient\":{r}"),
                                1,
                            );
                    }
                    3 => {
                        let uuids = [
                            "01980000-0000-7000-8000-0000c0ffee43",
                            "01980000-0000-7000-8000-0000C0FFEE43",
                            "01980000-0000-7000-8000-0000c0ffee4g",
                            "01980000-0000-7000-8000-0000c0ffee4",
                            "01980000-0000-7000-8000-0000c0ffee430",
                            "",
                        ];
                        let u = uuids[rng.usize(uuids.len())];
                        p = p.replacen("01980000-0000-7000-8000-0000c0ffee43", u, 1);
                    }
                    _ => {
                        let bytes = p.as_bytes();
                        let pos = rng.usize(bytes.len());
                        let mut v = bytes.to_vec();
                        v[pos] = b' ';
                        p = String::from_utf8_lossy(&v).into_owned();
                    }
                }
                let sig = leaf_sk.sign_payload(&p);
                emit(&FuzzCase {
                    label: format!("rand_signed_payload_{i}"),
                    expect_valid: None,
                    mode: "commitment_historical".into(),
                    root_cert_pem: root_pem.clone(),
                    commitment: Some(OrderCommitment {
                        algorithm: "ml-dsa-65".into(),
                        certificate_chain: leaf_pem.clone(),
                        payload: p,
                        signature: sig,
                    }),
                    order_response: None,
                    order_response_json: None,
                    expected_terms: None,
                    now: None,
                });
            }
            // Randomized leaf policy (KeyUsage including RFC 9881 §5 bits, TTL, SKI, SAN)
            3 => {
                let ttl_secs: i64 = match rng.usize(4) {
                    0 => 3600,
                    1 => 48 * 3600,
                    2 => 48 * 3600 + 1,
                    _ => 0,
                };
                let c_nb = nb;
                let c_na = c_nb + Duration::seconds(ttl_secs);
                let mut opts =
                    LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), c_nb, c_na);
                opts.validity = Validity {
                    not_before: to_x509_time(c_nb),
                    not_after: to_x509_time(c_na),
                };
                match rng.usize(6) {
                    0 => {}
                    1 => {
                        opts.key_usage = Some(KeyUsage(
                            KeyUsages::DigitalSignature
                                | KeyUsages::NonRepudiation
                                | KeyUsages::KeyEncipherment,
                        ));
                    }
                    2 => {
                        opts.key_usage = Some(KeyUsage(
                            KeyUsages::DigitalSignature
                                | KeyUsages::NonRepudiation
                                | KeyUsages::KeyCertSign,
                        ));
                    }
                    3 => {
                        opts.key_usage = Some(KeyUsage(
                            KeyUsages::DigitalSignature
                                | KeyUsages::NonRepudiation
                                | KeyUsages::CRLSign,
                        ));
                    }
                    4 => opts.ski = None,
                    _ => opts.san_dns = Some("other.rift.internal".into()),
                }
                let (_, pem) = issue_leaf(
                    &root_sk,
                    &root_cert.tbs_certificate.subject,
                    leaf_sk.public_key(),
                    opts,
                );
                emit(&FuzzCase {
                    label: format!("rand_leaf_policy_{i}"),
                    expect_valid: None,
                    mode: "commitment_historical".into(),
                    root_cert_pem: root_pem.clone(),
                    commitment: Some(OrderCommitment {
                        algorithm: "ml-dsa-65".into(),
                        certificate_chain: pem,
                        payload: ok_payload.clone(),
                        signature: ok_sig.clone(),
                    }),
                    order_response: None,
                    order_response_json: None,
                    expected_terms: None,
                    now: None,
                });
            }
            // Raw outer JSON response mutations (duplicate keys, case-colliding keys, expected terms!)
            4 => {
                let for_dep = rng.usize(2) == 0;
                let explicit_refund = if rng.usize(2) == 0 {
                    Some("bc1qexplicitrefund".to_owned())
                } else {
                    None
                };
                let mut p_val: Value = serde_json::from_str(&ok_payload).unwrap();
                p_val["refund_address"] = match &explicit_refund {
                    Some(s) => json!(s),
                    None => Value::Null,
                };
                let p_str = serde_json::to_string(&p_val).unwrap();
                let sig = leaf_sk.sign_payload(&p_str);
                let comm = OrderCommitment {
                    algorithm: "ml-dsa-65".into(),
                    certificate_chain: leaf_pem.clone(),
                    payload: p_str,
                    signature: sig,
                };
                let mut ord = json!({
                    "id": p_val["order_id"],
                    "quote_id": p_val["quote_id"],
                    "format": p_val["format"],
                    "deposit_address": p_val["deposit_address"],
                    "from": p_val["from"],
                    "to": p_val["to"],
                    "amount_in": p_val["amount_in"],
                    "to_address": p_val["to_address"],
                    "refund_address": p_val["refund_address"],
                    "integrator_fee_bps": p_val["integrator_fee_bps"],
                    "integrator_fee_recipient": p_val["integrator_fee_recipient"],
                    "deposit_deadline": p_val["deposit_deadline"],
                    "commitment": comm,
                });
                let mut exp = base_expected(explicit_refund);
                let mut raw_ord = serde_json::to_string(&ord).unwrap();
                match rng.usize(12) {
                    0 => {}
                    1 => {
                        ord["refund_address"] = json!("bc1qpostdepositsender");
                        raw_ord = serde_json::to_string(&ord).unwrap();
                    }
                    2 => {
                        raw_ord = raw_ord.replacen(
                            "\"deposit_address\":\"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\"",
                            "\"deposit_address\":\"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\",\"DEPOSIT_ADDRESS\":\"bc1qevil\"",
                            1,
                        );
                    }
                    3 => {
                        raw_ord = raw_ord.replacen(
                            "\"deposit_address\":\"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\"",
                            "\"deposit_address\":\"bc1qevil\",\"deposit_address\":\"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\"",
                            1,
                        );
                    }
                    4 => {
                        exp.to_address = "0x000000000000000000000000000000000000dead".into();
                    }
                    5 => {
                        ord["deposit_deadline"] = json!("2026-06-09T02:00:00.299938+02:00");
                        raw_ord = serde_json::to_string(&ord).unwrap();
                    }
                    6 => {
                        ord["amount_in"] = json!("0.50");
                        raw_ord = serde_json::to_string(&ord).unwrap();
                    }
                    7 => {
                        raw_ord = format!("{{\"extra\":1e400,{}", &raw_ord[1..]);
                    }
                    8 => {
                        raw_ord = format!("{{\"extra\":1{},{}", "0".repeat(400), &raw_ord[1..]);
                    }
                    9 => {
                        raw_ord = format!("{{\"\\u0130d\":\"ignored\",{}", &raw_ord[1..]);
                    }
                    10 => {
                        let d = 31 + rng.usize(2); // 31 -> depth 32 (ok), 32 -> depth 33 (reject)
                        raw_ord = format!(
                            "{{\"nested\":{}1{},{}",
                            "[".repeat(d),
                            "]".repeat(d),
                            &raw_ord[1..]
                        );
                    }
                    _ => {
                        raw_ord = raw_ord.replacen(
                            "\"format\":\"formatted\"",
                            "\"format\":{\"formatted\":null}",
                            1,
                        );
                    }
                }
                let now_choices = [
                    "2026-06-02T00:10:00Z",
                    "2026-06-01T23:59:59Z",
                    "2026-06-03T00:00:00Z",
                    "2026-06-03T00:00:01Z",
                ];
                emit(&FuzzCase {
                    label: format!("rand_order_json_{i}"),
                    expect_valid: None,
                    mode: if for_dep {
                        "order_response_json_for_deposit"
                    } else {
                        "order_response_json_historical"
                    }
                    .into(),
                    root_cert_pem: root_pem.clone(),
                    commitment: None,
                    order_response: None,
                    order_response_json: Some(raw_ord),
                    expected_terms: if for_dep { Some(exp) } else { None },
                    now: if for_dep {
                        Some(now_choices[rng.usize(now_choices.len())].into())
                    } else {
                        None
                    },
                });
            }
            // Randomized outer DER mutations (without re-signing)
            5 => {
                let mut der = leaf_der.clone();
                if rng.usize(2) == 0 {
                    let cut = rng.usize(der.len());
                    der.truncate(cut);
                } else {
                    der.push(u8::try_from(rng.usize(256)).unwrap());
                }
                emit(&FuzzCase {
                    label: format!("rand_outer_leaf_der_{i}"),
                    expect_valid: None,
                    mode: "commitment_historical".into(),
                    root_cert_pem: root_pem.clone(),
                    commitment: Some(OrderCommitment {
                        algorithm: "ml-dsa-65".into(),
                        certificate_chain: wrap_pem(&der),
                        payload: ok_payload.clone(),
                        signature: ok_sig.clone(),
                    }),
                    order_response: None,
                    order_response_json: None,
                    expected_terms: None,
                    now: None,
                });
            }
            // Randomized signature base64 mutations
            _ => {
                let mut sig = ok_sig.clone();
                match rng.usize(4) {
                    0 => {
                        let idx = rng.usize(sig.len());
                        let mut b = sig.into_bytes();
                        b[idx] = if b[idx] == b'A' { b'B' } else { b'A' };
                        sig = String::from_utf8(b).unwrap();
                    }
                    1 => sig.push(' '),
                    2 => sig.truncate(sig.len() - 4),
                    _ => sig.insert(10, '\n'),
                }
                emit(&FuzzCase {
                    label: format!("rand_sig_b64_{i}"),
                    expect_valid: None,
                    mode: "commitment_historical".into(),
                    root_cert_pem: root_pem.clone(),
                    commitment: Some(OrderCommitment {
                        algorithm: "ml-dsa-65".into(),
                        certificate_chain: leaf_pem.clone(),
                        payload: ok_payload.clone(),
                        signature: sig,
                    }),
                    order_response: None,
                    order_response_json: None,
                    expected_terms: None,
                    now: None,
                });
            }
        }
    }
    out.flush().unwrap();
}
