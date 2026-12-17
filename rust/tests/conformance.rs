use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, SecondsFormat, Utc};
use rift_order_verifier::{
    ExpectedOrderTerms, OrderCommitment, PROD_ROOT_CERT_PEM, RootCert, prod_root_cert, verify,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct Suite {
    spec_version: u32,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    id: String,
    mode: String,
    root_cert_pem: String,
    commitment: Option<OrderCommitment>,
    expected_terms: Option<ExpectedOrderTerms>,
    now: Option<String>,
    expect_valid: bool,
    expect_error: Option<String>,
    expected: Option<Expected>,
}

#[derive(Deserialize)]
struct Expected {
    version: u32,
    order_id: String,
    quote_id: String,
    format: String,
    deposit_address: String,
    from: String,
    to: String,
    quoted_amount_in: String,
    to_address: String,
    refund_address: Option<String>,
    integrator_fee_bps: Option<u16>,
    integrator_fee_recipient: Option<String>,
    deposit_deadline: String,
    deposit_deadline_ns: String,
    signed_at: String,
    signed_at_ns: String,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}
fn fmt_dt(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}
fn ns_str(dt: DateTime<Utc>) -> String {
    (i128::from(dt.timestamp()) * 1_000_000_000 + i128::from(dt.timestamp_subsec_nanos()))
        .to_string()
}

#[test]
fn prod_root_cert_matches_canonical() {
    let canonical = fs::read_to_string(repo_root().join("certs/prod-commitment-root.pem")).unwrap();
    assert_eq!(PROD_ROOT_CERT_PEM, canonical);
    let _ = prod_root_cert();
}

#[test]
fn conformance_suite() {
    let suite: Suite = serde_json::from_str(
        &fs::read_to_string(repo_root().join("vectors/conformance.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(suite.spec_version, 1);
    for v in &suite.vectors {
        if v.mode == "root_cert" {
            assert_eq!(
                RootCert::from_pem(&v.root_cert_pem).is_ok(),
                v.expect_valid,
                "{}",
                v.id
            );
            continue;
        }
        let root = RootCert::from_pem(&v.root_cert_pem).unwrap_or_else(|e| panic!("{}: {e}", v.id));
        let c = v.commitment.as_ref().unwrap();
        let res = match v.mode.as_str() {
            "verify" => verify(
                &root,
                c,
                v.expected_terms.as_ref().unwrap(),
                SystemTime::from(
                    DateTime::parse_from_rfc3339(v.now.as_ref().unwrap())
                        .unwrap()
                        .with_timezone(&Utc),
                ),
            ),
            other => panic!("unknown mode {other}"),
        };
        assert_eq!(res.is_ok(), v.expect_valid, "{}: {res:?}", v.id);
        if v.id == "valid_live_prod_order" {
            let pre_epoch = UNIX_EPOCH - Duration::from_secs(1);
            assert!(verify(&root, c, v.expected_terms.as_ref().unwrap(), pre_epoch).is_err());
        }
        if let (Err(e), Some(want)) = (&res, &v.expect_error) {
            assert_eq!(&e.0, want, "{}", v.id);
        }
        if let (Ok(p), Some(exp)) = (res, &v.expected) {
            assert_eq!(p.version, exp.version, "{}", v.id);
            assert_eq!(p.order_id, exp.order_id, "{}", v.id);
            assert_eq!(p.quote_id, exp.quote_id, "{}", v.id);
            assert_eq!(
                serde_json::to_string(&p.format).unwrap().trim_matches('"'),
                exp.format,
                "{}",
                v.id
            );
            assert_eq!(p.deposit_address, exp.deposit_address, "{}", v.id);
            assert_eq!(p.from, exp.from, "{}", v.id);
            assert_eq!(p.to, exp.to, "{}", v.id);
            assert_eq!(p.quoted_amount_in, exp.quoted_amount_in, "{}", v.id);
            assert_eq!(p.to_address, exp.to_address, "{}", v.id);
            assert_eq!(p.refund_address, exp.refund_address, "{}", v.id);
            assert_eq!(p.integrator_fee_bps, exp.integrator_fee_bps, "{}", v.id);
            assert_eq!(
                p.integrator_fee_recipient, exp.integrator_fee_recipient,
                "{}",
                v.id
            );
            assert_eq!(
                fmt_dt(p.deposit_deadline.into()),
                exp.deposit_deadline,
                "{}",
                v.id
            );
            assert_eq!(
                ns_str(p.deposit_deadline.into()),
                exp.deposit_deadline_ns,
                "{}",
                v.id
            );
            assert_eq!(fmt_dt(p.signed_at.into()), exp.signed_at, "{}", v.id);
            assert_eq!(ns_str(p.signed_at.into()), exp.signed_at_ns, "{}", v.id);
        }
    }
}
