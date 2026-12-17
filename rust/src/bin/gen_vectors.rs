//! Generates deterministic Wycheproof-style conformance vectors in `vectors/conformance.json`.
#![allow(clippy::semicolon_if_nothing_returned, clippy::similar_names)]

use std::fs;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Duration, SecondsFormat, TimeZone as _, Utc};
use const_oid::ObjectIdentifier;
use const_oid::db::rfc5280::{ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_EXT_KEY_USAGE};
use rift_order_verifier::test_helpers::{
    LeafOptions, ML_DSA_65_CONST_OID, TestSigningKey, encode_ext, issue_intermediate, issue_leaf,
    issue_root, to_x509_time,
};
use rift_order_verifier::{
    AmountFormat, ExpectedOrderTerms, OrderCommitment, OrderPayload, RootCert, verify,
};
use serde::Serialize;
use serde_json::{Value, json};
use x509_cert::certificate::Version;
use x509_cert::der::asn1::{Null, OctetString};
use x509_cert::der::{Any, Encode as _};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::BasicConstraints;
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_cert::time::Validity;

#[derive(Serialize)]
struct Suite {
    spec_version: u32,
    vectors: Vec<VecItem>,
}

#[derive(Serialize)]
struct VecItem {
    id: String,
    mode: String,
    root_cert_pem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    commitment: Option<OrderCommitment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_terms: Option<ExpectedOrderTerms>,
    #[serde(skip_serializing_if = "Option::is_none")]
    now: Option<String>,
    expect_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    expect_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected: Option<Value>,
}

fn parse_dt(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}
fn fmt_dt(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}
fn ns_str(dt: DateTime<Utc>) -> String {
    (i128::from(dt.timestamp()) * 1_000_000_000 + i128::from(dt.timestamp_subsec_nanos()))
        .to_string()
}

fn summary(p: &OrderPayload) -> Value {
    json!({
        "version": p.version,
        "order_id": p.order_id, "quote_id": p.quote_id, "format": p.format,
        "deposit_address": p.deposit_address, "from": p.from, "to": p.to,
        "quoted_amount_in": p.quoted_amount_in, "to_address": p.to_address, "refund_address": p.refund_address,
        "integrator_fee_bps": p.integrator_fee_bps, "integrator_fee_recipient": p.integrator_fee_recipient,
        "deposit_deadline": fmt_dt(p.deposit_deadline.into()), "deposit_deadline_ns": ns_str(p.deposit_deadline.into()),
        "signed_at": fmt_dt(p.signed_at.into()), "signed_at_ns": ns_str(p.signed_at.into()),
    })
}

fn base_map() -> serde_json::Map<String, Value> {
    let v = json!({
        "version": 1, "order_id": "01980000-0000-7000-8000-0000c0ffee43",
        "quote_id": "01980000-0000-7000-8000-0000c0ffee42", "format": "formatted",
        "deposit_address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        "from": "bitcoin.btc", "to": "ethereum.usdc", "quoted_amount_in": "0.5",
        "to_address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        "refund_address": "bc1q45qqgkrdq65wh2e0rc0ku3yg9ctgdu7kuagxr5",
        "integrator_fee_bps": 10,
        "integrator_fee_recipient": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        "deposit_deadline": "2026-06-09T00:00:00.299938Z",
        "signed_at": "2026-06-02T00:05:00Z",
    });
    v.as_object().unwrap().clone()
}

fn payload_with(overrides: &[(&str, Option<Value>)]) -> String {
    let mut m = base_map();
    for (k, v) in overrides {
        if let Some(val) = v {
            m.insert((*k).into(), val.clone());
        } else {
            m.remove(*k);
        }
    }
    serde_json::to_string(&Value::Object(m)).unwrap()
}

fn base_exp() -> ExpectedOrderTerms {
    ExpectedOrderTerms {
        quote_id: Some("01980000-0000-7000-8000-0000c0ffee42".into()),
        order_id: Some("01980000-0000-7000-8000-0000c0ffee43".into()),
        format: AmountFormat::Formatted,
        from: "bitcoin.btc".into(),
        to: "ethereum.usdc".into(),
        quoted_amount_in: "0.5".into(),
        to_address: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266".into(),
        refund_address: Some("bc1q45qqgkrdq65wh2e0rc0ku3yg9ctgdu7kuagxr5".into()),
        integrator_fee_bps: Some(10),
        integrator_fee_recipient: Some("0x70997970C51812dc3A010C7d01b50e0d17dc79C8".into()),
    }
}

fn sign(sk: &TestSigningKey, chain: &str, payload: &str) -> OrderCommitment {
    OrderCommitment {
        algorithm: "ml-dsa-65".into(),
        certificate_chain: chain.into(),
        payload: payload.into(),
        signature: sk.sign_payload(payload),
    }
}

fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if val.len() < 128 {
        out.push(u8::try_from(val.len()).unwrap());
    } else if val.len() <= 0xff {
        out.extend_from_slice(&[0x81, u8::try_from(val.len()).unwrap()]);
    } else {
        out.extend_from_slice(&[
            0x82,
            u8::try_from(val.len() >> 8).unwrap(),
            u8::try_from(val.len() & 0xff).unwrap(),
        ]);
    }
    out.extend_from_slice(val);
    out
}

fn wrap_pem(der: &[u8]) -> String {
    let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
    for c in B64.encode(der).as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(c).unwrap());
        s.push('\n');
    }
    s.push_str("-----END CERTIFICATE-----\n");
    s
}

#[allow(clippy::too_many_lines)]
fn main() {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf();
    let prod_root_pem = fs::read_to_string(repo.join("certs/prod-commitment-root.pem")).unwrap();
    let prod_order: Value = serde_json::from_str(
        &fs::read_to_string(repo.join("vectors/prod-live-order.json")).unwrap(),
    )
    .unwrap();
    let prod_comm: OrderCommitment =
        serde_json::from_value(prod_order["commitment"].clone()).unwrap();

    let root_sk = TestSigningKey::from_seed(&[0x11; 32]);
    let other_sk = TestSigningKey::from_seed(&[0x99; 32]);
    let i1_sk = TestSigningKey::from_seed(&[0x22; 32]);
    let i2_sk = TestSigningKey::from_seed(&[0x33; 32]);
    let i3_sk = TestSigningKey::from_seed(&[0x35; 32]);
    let leaf_sk = TestSigningKey::from_seed(&[0x44; 32]);

    let (root_cert, root_pem) = issue_root(&root_sk, "Rift Order Commitment Root", Some(1));
    let (deep_cert, deep_pem) = issue_root(&root_sk, "Rift Order Commitment Root", Some(3));
    let (_, other_root_pem) = issue_root(&other_sk, "Rift Order Commitment Root", Some(1));
    let nb = Utc.with_ymd_and_hms(2026, 6, 2, 0, 0, 0).unwrap();
    let na = nb + Duration::hours(24);
    let inb = Utc.with_ymd_and_hms(2026, 1, 2, 0, 0, 0).unwrap();
    let ina = Utc.with_ymd_and_hms(2030, 1, 1, 0, 0, 0).unwrap();

    let (leaf_cert, leaf_pem) = issue_leaf(
        &root_sk,
        &root_cert.tbs_certificate.subject,
        leaf_sk.public_key(),
        LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), nb, na),
    );
    let (i1_cert, i1_pem) = issue_intermediate(
        &root_sk,
        &root_cert.tbs_certificate.subject,
        root_sk.ski(),
        i1_sk.public_key(),
        "Rift Inter 1",
        Some(0),
        true,
        true,
        true,
        inb,
        ina,
    );
    let (_, i1_leaf_pem) = issue_leaf(
        &i1_sk,
        &i1_cert.tbs_certificate.subject,
        leaf_sk.public_key(),
        LeafOptions::standard(i1_sk.ski(), leaf_sk.public_key(), nb, na),
    );
    let base_p = payload_with(&[]);
    let base_c = sign(&leaf_sk, &leaf_pem, &base_p);

    let default_now = "2026-06-02T00:10:00Z";
    let mut vecs = Vec::new();
    let mut add = |id: &str,
                   mode: &str,
                   root: &str,
                   c: Option<OrderCommitment>,
                   exp: Option<ExpectedOrderTerms>,
                   now: Option<&str>,
                   ok: bool| {
        let (out_mode, exp, now_s) = if mode == "root_cert" {
            ("root_cert", None, None)
        } else {
            (
                "verify",
                Some(exp.unwrap_or_else(base_exp)),
                Some(now.unwrap_or(default_now).to_owned()),
            )
        };
        let got = match out_mode {
            "root_cert" => RootCert::from_pem(root).map(|_| None),
            "verify" => RootCert::from_pem(root)
                .and_then(|r| {
                    verify(
                        &r,
                        c.as_ref().unwrap(),
                        exp.as_ref().unwrap(),
                        parse_dt(now_s.as_deref().unwrap()).into(),
                    )
                })
                .map(|v| Some(summary(&v))),
            _ => unreachable!(),
        };
        assert_eq!(
            got.is_ok(),
            ok,
            "vector {id}: expected ok={ok}, got {got:?}"
        );
        vecs.push(VecItem {
            id: id.into(),
            mode: out_mode.into(),
            root_cert_pem: root.into(),
            commitment: c,
            expected_terms: exp,
            now: now_s,
            expect_valid: ok,
            expect_error: None,
            expected: got.ok().flatten(),
        });
    };

    // --- Valid ---
    add(
        "valid_prod_root_cert",
        "root_cert",
        &prod_root_pem,
        None,
        None,
        None,
        true,
    );
    // Live prod order captured from GET /order/{id}?include_commitment=true after its 2026-11-22
    // deposit deadline passed; verifies against the prod Root CA at its leaf cert window.
    let prod_exp = ExpectedOrderTerms {
        quote_id: Some(prod_order["quote_id"].as_str().unwrap().into()),
        order_id: Some(prod_order["id"].as_str().unwrap().into()),
        format: AmountFormat::Formatted,
        from: prod_order["from"].as_str().unwrap().into(),
        to: prod_order["to"].as_str().unwrap().into(),
        quoted_amount_in: prod_order["quoted_amount_in"].as_str().unwrap().into(),
        to_address: prod_order["to_address"].as_str().unwrap().into(),
        refund_address: prod_order["refund_address"].as_str().map(str::to_owned),
        integrator_fee_bps: None,
        integrator_fee_recipient: None,
    };
    let prod_root = RootCert::from_pem(&prod_root_pem).unwrap();
    verify(
        &prod_root,
        &prod_comm,
        &prod_exp,
        parse_dt("2026-12-17T16:53:16Z").into(),
    )
    .unwrap();
    add(
        "valid_live_prod_order",
        "verify",
        &prod_root_pem,
        Some(prod_comm.clone()),
        Some(prod_exp.clone()),
        Some("2026-12-17T16:53:16Z"),
        true,
    );
    let mut prod_exp_eip55 = prod_exp.clone();
    prod_exp_eip55.to_address = "0x4978a6b3d4675070132c36688a2837b2E8530913".into();
    add(
        "valid_evm_address_case_live",
        "verify",
        &prod_root_pem,
        Some(prod_comm.clone()),
        Some(prod_exp_eip55),
        Some("2026-12-17T16:53:16Z"),
        true,
    );
    let mut prod_exp_asset_case = prod_exp.clone();
    prod_exp_asset_case.from = "BITCOIN.BTC".into();
    prod_exp_asset_case.to = "Arbitrum.USDC".into();
    add(
        "valid_asset_case_live",
        "verify",
        &prod_root_pem,
        Some(prod_comm.clone()),
        Some(prod_exp_asset_case),
        Some("2026-12-17T16:53:16Z"),
        true,
    );
    let mut prod_exp_unicode_fold = prod_exp.clone();
    prod_exp_unicode_fold.to = "arbitrum.u\u{017f}dc".into();
    add(
        "err_exp_asset_unicode_fold",
        "verify",
        &prod_root_pem,
        Some(prod_comm.clone()),
        Some(prod_exp_unicode_fold),
        Some("2026-12-17T16:53:16Z"),
        false,
    );
    let mut prod_exp_upper_0x = prod_exp;
    prod_exp_upper_0x.to_address = "0X4978a6b3d4675070132c36688a2837b2e8530913".into();
    add(
        "err_exp_evm_uppercase_0x",
        "verify",
        &prod_root_pem,
        Some(prod_comm),
        Some(prod_exp_upper_0x),
        Some("2026-12-17T16:53:16Z"),
        false,
    );
    add(
        "valid_direct_for_deposit",
        "verify",
        &root_pem,
        Some(base_c.clone()),
        Some(base_exp()),
        Some("2026-06-02T00:10:00Z"),
        true,
    );
    let mut lower_exp = base_exp();
    lower_exp.to_address = lower_exp.to_address.to_ascii_lowercase();
    lower_exp.integrator_fee_recipient = lower_exp
        .integrator_fee_recipient
        .map(|s| s.to_ascii_lowercase());
    add(
        "valid_evm_address_case_lower",
        "verify",
        &root_pem,
        Some(base_c.clone()),
        Some(lower_exp),
        Some("2026-06-02T00:10:00Z"),
        true,
    );
    let mut upper_btc_exp = base_exp();
    upper_btc_exp.refund_address = upper_btc_exp.refund_address.map(|s| s.to_ascii_uppercase());
    add(
        "err_exp_non_evm_case",
        "verify",
        &root_pem,
        Some(base_c.clone()),
        Some(upper_btc_exp),
        Some("2026-06-02T00:10:00Z"),
        false,
    );
    let mut erc20_m = base_map();
    erc20_m.insert(
        "from".into(),
        "evm:8453.0x833589fcd6edb6e08f4c7c32d4f71b54bda02913".into(),
    );
    erc20_m.insert("to".into(), "solana.usdc".into());
    let erc20_c = sign(
        &leaf_sk,
        &leaf_pem,
        &serde_json::to_string(&erc20_m).unwrap(),
    );
    let mut erc20_exp = base_exp();
    erc20_exp.from = "EVM:8453.0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913".into();
    erc20_exp.to = "SOLANA.USDC".into();
    add(
        "valid_asset_case_erc20_and_sol_alias",
        "verify",
        &root_pem,
        Some(erc20_c),
        Some(erc20_exp),
        Some("2026-06-02T00:10:00Z"),
        true,
    );
    let mut sol_m = base_map();
    sol_m.insert(
        "from".into(),
        "solana.EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v".into(),
    );
    sol_m.insert("to".into(), "solana.sol".into());
    let sol_c = sign(&leaf_sk, &leaf_pem, &serde_json::to_string(&sol_m).unwrap());
    let mut sol_exp = base_exp();
    sol_exp.from = "SOLANA.EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v".into();
    sol_exp.to = "solana.SOL".into();
    add(
        "valid_asset_case_solana_mint_chain_upper",
        "verify",
        &root_pem,
        Some(sol_c.clone()),
        Some(sol_exp.clone()),
        Some("2026-06-02T00:10:00Z"),
        true,
    );
    sol_exp.from = "solana.epjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v".into();
    add(
        "err_exp_solana_mint_case",
        "verify",
        &root_pem,
        Some(sol_c),
        Some(sol_exp),
        Some("2026-06-02T00:10:00Z"),
        false,
    );
    add(
        "valid_multihop_for_deposit",
        "verify",
        &root_pem,
        Some(sign(&leaf_sk, &format!("{i1_leaf_pem}{i1_pem}"), &base_p)),
        Some(base_exp()),
        Some("2026-06-02T00:10:00Z"),
        true,
    );
    add(
        "valid_crlf_pem",
        "verify",
        &root_pem,
        Some(sign(
            &leaf_sk,
            &format!("  \r\n{}\t\r\n", leaf_pem.replace('\n', "\r\n")),
            &base_p,
        )),
        None,
        None,
        true,
    );

    // 4-cert chain (max)
    let (d1c, d1p) = issue_intermediate(
        &root_sk,
        &deep_cert.tbs_certificate.subject,
        root_sk.ski(),
        i1_sk.public_key(),
        "D1",
        Some(2),
        true,
        true,
        true,
        inb,
        ina,
    );
    let (d2c, d2p) = issue_intermediate(
        &i1_sk,
        &d1c.tbs_certificate.subject,
        i1_sk.ski(),
        i2_sk.public_key(),
        "D2",
        Some(1),
        true,
        true,
        true,
        inb,
        ina,
    );
    let (d3c, d3p) = issue_intermediate(
        &i2_sk,
        &d2c.tbs_certificate.subject,
        i2_sk.ski(),
        i3_sk.public_key(),
        "D3",
        Some(0),
        true,
        true,
        true,
        inb,
        ina,
    );
    let (_, d4p) = issue_leaf(
        &i3_sk,
        &d3c.tbs_certificate.subject,
        leaf_sk.public_key(),
        LeafOptions::standard(i3_sk.ski(), leaf_sk.public_key(), nb, na),
    );
    add(
        "valid_max_depth_4_chain",
        "verify",
        &deep_pem,
        Some(sign(&leaf_sk, &format!("{d4p}{d3p}{d2p}{d1p}"), &base_p)),
        None,
        None,
        true,
    );

    // Exact 48h TTL + boundary now & deadline
    let (_, ttl48) = issue_leaf(
        &root_sk,
        &root_cert.tbs_certificate.subject,
        leaf_sk.public_key(),
        LeafOptions::standard(
            root_sk.ski(),
            leaf_sk.public_key(),
            nb,
            nb + Duration::hours(48),
        ),
    );
    let c48 = sign(&leaf_sk, &ttl48, &base_p);
    add(
        "valid_leaf_ttl_48h_at_not_before",
        "verify",
        &root_pem,
        Some(c48.clone()),
        Some(base_exp()),
        Some("2026-06-02T00:00:00Z"),
        true,
    );
    add(
        "valid_leaf_ttl_48h_at_not_after",
        "verify",
        &root_pem,
        Some(c48),
        Some(base_exp()),
        Some("2026-06-04T00:00:00Z"),
        true,
    );
    let p_dl = payload_with(&[(
        "deposit_deadline",
        Some(json!("2026-06-02T12:00:00.000000100Z")),
    )]);
    let c_dl = sign(&leaf_sk, &leaf_pem, &p_dl);
    add(
        "valid_after_deposit_deadline",
        "verify",
        &root_pem,
        Some(c_dl),
        Some(base_exp()),
        Some("2026-06-02T12:00:00.000000101Z"),
        true,
    );

    // Amounts, optional fields, surrogate pair, non-critical EKU/unknown ext
    let u256 = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    add(
        "valid_raw_u256_max",
        "verify",
        &root_pem,
        Some(sign(
            &leaf_sk,
            &leaf_pem,
            &payload_with(&[
                ("format", Some(json!("raw"))),
                ("quoted_amount_in", Some(json!(u256))),
            ]),
        )),
        Some(ExpectedOrderTerms {
            format: AmountFormat::Raw,
            quoted_amount_in: u256.into(),
            ..base_exp()
        }),
        None,
        true,
    );
    add(
        "valid_raw_min_and_max_fee",
        "verify",
        &root_pem,
        Some(sign(
            &leaf_sk,
            &leaf_pem,
            &payload_with(&[
                ("format", Some(json!("raw"))),
                ("quoted_amount_in", Some(json!("1"))),
                ("integrator_fee_bps", Some(json!(65535))),
            ]),
        )),
        Some(ExpectedOrderTerms {
            format: AmountFormat::Raw,
            quoted_amount_in: "1".into(),
            integrator_fee_bps: Some(65535),
            ..base_exp()
        }),
        None,
        true,
    );
    add(
        "valid_optional_fields_omitted",
        "verify",
        &root_pem,
        Some(sign(
            &leaf_sk,
            &leaf_pem,
            &payload_with(&[
                ("refund_address", None),
                ("integrator_fee_bps", None),
                ("integrator_fee_recipient", None),
            ]),
        )),
        Some(ExpectedOrderTerms {
            refund_address: None,
            integrator_fee_bps: None,
            integrator_fee_recipient: None,
            ..base_exp()
        }),
        None,
        true,
    );
    let p_uni = base_p.replace(
        "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        r"0x\u0041\uD83D\uDE00",
    );
    add(
        "valid_unicode_surrogate_pair",
        "verify",
        &root_pem,
        Some(sign(&leaf_sk, &leaf_pem, &p_uni)),
        Some(ExpectedOrderTerms {
            to_address: "0xA\u{1F600}".into(),
            ..base_exp()
        }),
        None,
        true,
    );
    {
        let mut o = LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), nb, na);
        o.extra_exts.push(encode_ext(
            ID_CE_EXT_KEY_USAGE,
            false,
            &vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1")],
        ));
        o.extra_exts.push(Extension {
            extn_id: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.1"),
            critical: false,
            extn_value: OctetString::new(vec![0x05, 0x00]).unwrap(),
        });
        let (_, pem) = issue_leaf(
            &root_sk,
            &root_cert.tbs_certificate.subject,
            leaf_sk.public_key(),
            o,
        );
        add(
            "valid_non_critical_eku_and_unknown_ext",
            "verify",
            &root_pem,
            Some(sign(&leaf_sk, &pem, &base_p)),
            None,
            None,
            true,
        );
    }

    // --- All 10 ExpectedOrderTerms mismatches ---
    let mut mutate_exp = |id: &str, f: fn(&mut ExpectedOrderTerms)| {
        let mut e = base_exp();
        f(&mut e);
        add(
            id,
            "verify",
            &root_pem,
            Some(base_c.clone()),
            Some(e),
            Some("2026-06-02T00:10:00Z"),
            false,
        );
    };
    mutate_exp("err_exp_quote_id", |e| {
        e.quote_id = Some("01980000-0000-7000-8000-0000c0ffee99".into())
    });
    mutate_exp("err_exp_order_id", |e| {
        e.order_id = Some("01980000-0000-7000-8000-0000c0ffee98".into())
    });
    mutate_exp("err_exp_format", |e| e.format = AmountFormat::Raw);
    mutate_exp("err_exp_from", |e| e.from = "ethereum.eth".into());
    mutate_exp("err_exp_to", |e| e.to = "arbitrum.usdc".into());
    mutate_exp("err_exp_quoted_amount_in", |e| {
        e.quoted_amount_in = "0.50".into()
    });
    mutate_exp("err_exp_to_address", |e| {
        e.to_address = "0x000000000000000000000000000000000000dead".into()
    });
    mutate_exp("err_exp_refund_address", |e| e.refund_address = None);
    mutate_exp("err_exp_fee_bps", |e| e.integrator_fee_bps = Some(25));
    mutate_exp("err_exp_fee_recipient", |e| {
        e.integrator_fee_recipient = Some("0x000000000000000000000000000000000000beef".into())
    });
    add(
        "err_cert_not_yet_valid",
        "verify",
        &root_pem,
        Some(base_c.clone()),
        Some(base_exp()),
        Some("2026-06-01T23:59:59Z"),
        false,
    );
    add(
        "err_cert_expired",
        "verify",
        &root_pem,
        Some(base_c.clone()),
        Some(base_exp()),
        Some("2026-06-03T00:00:01Z"),
        false,
    );

    // --- PEM & Base64 & Chain ---
    for (id, ch) in [
        ("err_empty_chain", String::new()),
        (
            "err_pem_wrong_label",
            leaf_pem.replace("CERTIFICATE", "PUBLIC KEY"),
        ),
        ("err_chain_too_long_5", leaf_pem.repeat(5)),
        ("err_reversed_chain", format!("{i1_pem}{i1_leaf_pem}")),
    ] {
        add(
            id,
            "verify",
            &root_pem,
            Some(sign(&leaf_sk, &ch, &base_p)),
            None,
            None,
            false,
        );
    }
    // Non-minimal DER length
    {
        let der = leaf_cert.to_der().unwrap();
        let mut bad = vec![0x30, 0x83, 0x00];
        bad.extend_from_slice(&der[2..]);
        add(
            "err_non_canonical_der_len",
            "verify",
            &root_pem,
            Some(sign(&leaf_sk, &wrap_pem(&bad), &base_p)),
            None,
            None,
            false,
        );
    }
    add(
        "err_wrong_root_ca",
        "verify",
        &other_root_pem,
        Some(base_c.clone()),
        None,
        None,
        false,
    );

    // pathLen exceeded
    let (i2c, i2p) = issue_intermediate(
        &i1_sk,
        &i1_cert.tbs_certificate.subject,
        i1_sk.ski(),
        i2_sk.public_key(),
        "I2",
        None,
        true,
        true,
        true,
        inb,
        ina,
    );
    let (_, i2l) = issue_leaf(
        &i2_sk,
        &i2c.tbs_certificate.subject,
        leaf_sk.public_key(),
        LeafOptions::standard(i2_sk.ski(), leaf_sk.public_key(), nb, na),
    );
    add(
        "err_path_len_exceeded",
        "verify",
        &root_pem,
        Some(sign(&leaf_sk, &format!("{i2l}{i2p}{i1_pem}"), &base_p)),
        None,
        None,
        false,
    );

    // Leaf & intermediate & root violations
    let mut bad_leaf = |id: &str, f: &dyn Fn(&mut LeafOptions)| {
        let mut o = LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), nb, na);
        f(&mut o);
        let (_, pem) = issue_leaf(
            &root_sk,
            &root_cert.tbs_certificate.subject,
            leaf_sk.public_key(),
            o,
        );
        add(
            id,
            "verify",
            &root_pem,
            Some(sign(&leaf_sk, &pem, &base_p)),
            None,
            None,
            false,
        );
    };
    bad_leaf("err_leaf_ca_true", &|o| {
        o.basic_constraints = Some((
            true,
            BasicConstraints {
                ca: true,
                path_len_constraint: None,
            },
        ))
    });
    bad_leaf("err_leaf_missing_san", &|o| o.san_dns = None);
    bad_leaf("err_leaf_wrong_san", &|o| {
        o.san_dns = Some("evil.example".into())
    });
    bad_leaf("err_leaf_critical_aki", &|o| {
        o.aki = None;
        o.extra_exts.push(Extension {
            extn_id: ID_CE_AUTHORITY_KEY_IDENTIFIER,
            critical: true,
            extn_value: OctetString::new(tlv(0x30, &tlv(0x80, &root_sk.ski()))).unwrap(),
        });
    });
    bad_leaf("err_leaf_unknown_critical_ext", &|o| {
        o.extra_exts.push(Extension {
            extn_id: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.2"),
            critical: true,
            extn_value: OctetString::new(vec![0x05, 0x00]).unwrap(),
        })
    });
    bad_leaf("err_leaf_wrong_eku", &|o| {
        o.extra_exts.push(encode_ext(
            ID_CE_EXT_KEY_USAGE,
            false,
            &vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3")],
        ))
    });
    bad_leaf("err_leaf_validity_exceeds_parent", &|o| {
        o.validity = Validity {
            not_before: to_x509_time(Utc.with_ymd_and_hms(2025, 12, 31, 0, 0, 0).unwrap()),
            not_after: to_x509_time(Utc.with_ymd_and_hms(2026, 1, 1, 12, 0, 0).unwrap()),
        }
    });
    bad_leaf("err_leaf_v1", &|o| o.version = Version::V1);
    bad_leaf("err_leaf_alg_null_params", &|o| {
        o.spki_alg = AlgorithmIdentifierOwned {
            oid: ML_DSA_65_CONST_OID,
            parameters: Some(Any::from(Null)),
        }
    });
    bad_leaf("err_leaf_tbs_sig_null_params", &|o| {
        o.sig_alg = AlgorithmIdentifierOwned {
            oid: ML_DSA_65_CONST_OID,
            parameters: Some(Any::from(Null)),
        }
    });
    bad_leaf("err_leaf_outer_alg_null_params", &|o| {
        o.outer_alg = AlgorithmIdentifierOwned {
            oid: ML_DSA_65_CONST_OID,
            parameters: Some(Any::from(Null)),
        }
    });
    bad_leaf("err_leaf_wrong_sig_alg_oid", &|o| {
        o.sig_alg = AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19"),
            parameters: None,
        }
    });
    // Root parsing errors
    add(
        "err_root_garbage_pem",
        "root_cert",
        "not a pem certificate",
        None,
        None,
        None,
        false,
    );
    add(
        "err_root_two_certs",
        "root_cert",
        &format!("{root_pem}{other_root_pem}"),
        None,
        None,
        None,
        false,
    );

    // --- Signature & Payload ---
    add(
        "err_wrong_algorithm",
        "verify",
        &root_pem,
        Some(OrderCommitment {
            algorithm: "ed25519".into(),
            ..base_c.clone()
        }),
        None,
        None,
        false,
    );
    add(
        "err_sig_whitespace",
        "verify",
        &root_pem,
        Some(OrderCommitment {
            signature: format!("{} ", base_c.signature),
            ..base_c.clone()
        }),
        None,
        None,
        false,
    );
    add(
        "err_sig_wrong_len",
        "verify",
        &root_pem,
        Some(OrderCommitment {
            signature: B64.encode([0_u8; 32]),
            ..base_c.clone()
        }),
        None,
        None,
        false,
    );
    add(
        "err_sig_missing_domain_prefix",
        "verify",
        &root_pem,
        Some(OrderCommitment {
            signature: B64.encode(leaf_sk.sign_raw(base_p.as_bytes())),
            ..base_c.clone()
        }),
        None,
        None,
        false,
    );
    add(
        "err_sig_tampered_payload",
        "verify",
        &root_pem,
        Some(OrderCommitment {
            payload: base_p.replace("0.5", "0.6"),
            ..base_c
        }),
        None,
        None,
        false,
    );

    for (id, p) in [
        ("err_payload_array", "[]".to_owned()),
        (
            "err_payload_format_object",
            base_p.replace(
                "\"format\":\"formatted\"",
                "\"format\":{\"formatted\":null}",
            ),
        ),
        (
            "err_payload_unknown_field",
            payload_with(&[("extra", Some(json!(1)))]),
        ),
        (
            "err_payload_version_2",
            payload_with(&[("version", Some(json!(2)))]),
        ),
        (
            "err_payload_version_bool",
            payload_with(&[("version", Some(json!(true)))]),
        ),
        (
            "err_payload_empty_deposit",
            payload_with(&[("deposit_address", Some(json!("")))]),
        ),
        (
            "err_payload_fee_bps_overflow",
            payload_with(&[("integrator_fee_bps", Some(json!(65536)))]),
        ),
        (
            "err_payload_ts_unicode_digits",
            payload_with(&[("deposit_deadline", Some(json!("٢٠٢٦-06-09T00:00:00Z")))]),
        ),
        (
            "err_payload_ts_invalid_date",
            payload_with(&[("deposit_deadline", Some(json!("2026-02-30T00:00:00Z")))]),
        ),
        (
            "err_payload_ts_leap_second",
            payload_with(&[("deposit_deadline", Some(json!("2026-06-09T00:00:60Z")))]),
        ),
    ] {
        add(
            id,
            "verify",
            &root_pem,
            Some(sign(&leaf_sk, &leaf_pem, &p)),
            None,
            None,
            false,
        );
    }

    for v in &mut vecs {
        if let Some(field) = match v.id.as_str() {
            "err_exp_quote_id" => Some("quote_id"),
            "err_exp_order_id" => Some("order_id"),
            "err_exp_format" => Some("format"),
            "err_exp_from" | "err_exp_solana_mint_case" => Some("from"),
            "err_exp_to" | "err_exp_asset_unicode_fold" => Some("to"),
            "err_exp_quoted_amount_in" => Some("quoted_amount_in"),
            "err_exp_to_address" | "err_exp_evm_uppercase_0x" => Some("to_address"),
            "err_exp_refund_address" | "err_exp_non_evm_case" => Some("refund_address"),
            "err_exp_fee_bps" => Some("integrator_fee_bps"),
            "err_exp_fee_recipient" => Some("integrator_fee_recipient"),
            _ => None,
        } {
            v.expect_error = Some(format!("expected order term mismatch: {field}"));
        }
    }

    let out = repo.join("vectors/conformance.json");
    let count = vecs.len();
    fs::write(
        &out,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&Suite {
                spec_version: 1,
                vectors: vecs
            })
            .unwrap()
        ),
    )
    .unwrap();
    println!("Wrote {count} conformance vectors to {}", out.display());
}
