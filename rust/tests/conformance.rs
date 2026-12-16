use std::fs;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use rift_order_verifier::{
    CommitmentRootCert, ExpectedOrderTerms, OrderCommitment, OrderResponse,
    PROD_COMMITMENT_ROOT_CERT_PEM, parse_rfc3339_strict, prod_root_cert,
    verify_order_commitment_for_deposit, verify_order_commitment_historical,
    verify_order_response_for_deposit, verify_order_response_historical,
    verify_order_response_json_for_deposit, verify_order_response_json_historical,
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

#[derive(Deserialize)]
struct ConformanceSuite {
    spec_version: u32,
    vectors: Vec<TestVector>,
}

#[derive(Deserialize)]
struct TestVector {
    id: String,
    mode: String,
    root_cert_pem: String,
    commitment: Option<OrderCommitment>,
    order_response: Option<Value>,
    order_response_json: Option<String>,
    expected_terms: Option<ExpectedOrderTerms>,
    now: Option<String>,
    expect_valid: bool,
    expected: Option<ExpectedVerified>,
    expected_root: Option<ExpectedRoot>,
}

#[derive(Deserialize)]
struct ExpectedRoot {
    root_key_id: String,
    der_sha256: String,
    ski: String,
    not_before: String,
    not_after: String,
}

#[derive(Deserialize)]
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

fn epoch_ns_string(dt: DateTime<Utc>) -> String {
    (i128::from(dt.timestamp()) * 1_000_000_000 + i128::from(dt.timestamp_subsec_nanos()))
        .to_string()
}

#[test]
fn prod_root_cert_matches_canonical_pem_and_all_published_fingerprints() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf();
    let canonical = fs::read_to_string(repo_root.join("certs/prod-commitment-root.pem")).unwrap();
    assert_eq!(PROD_COMMITMENT_ROOT_CERT_PEM, canonical);

    let root = prod_root_cert();
    assert_eq!(root.key_id(), "81f09783d35cbf87");
    assert_eq!(root.ski_hex(), "6d59f3cdb5e1f17e7bf4956f99a5d54756364ab8");
    assert_eq!(
        root.der_sha256_hex(),
        "cb6a66c19099035a7619fe4246190a6b778ab52bcdf08672458528782c5e47c0"
    );
    assert_eq!(
        hex::encode(Sha256::digest(PROD_COMMITMENT_ROOT_CERT_PEM.as_bytes())),
        "0006687e15e85a8e3151c2311bc926c3e386f79d478233093e018ae99f69f78c"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn conformance_vectors() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf();
    let raw = fs::read_to_string(repo_root.join("vectors/conformance.json")).unwrap();
    let suite: ConformanceSuite = serde_json::from_str(&raw).unwrap();
    assert_eq!(suite.spec_version, 1);
    assert!(suite.vectors.len() >= 100);

    for v in &suite.vectors {
        if v.mode == "root_cert" {
            let res = CommitmentRootCert::from_pem(&v.root_cert_pem);
            assert_eq!(
                res.is_ok(),
                v.expect_valid,
                "vector `{}` (root_cert): expected valid={}, got {:?}",
                v.id,
                v.expect_valid,
                res.err()
            );
            if let (Ok(root), Some(exp)) = (res, v.expected_root.as_ref()) {
                assert_eq!(root.key_id(), exp.root_key_id, "{}", v.id);
                assert_eq!(root.der_sha256_hex(), exp.der_sha256, "{}", v.id);
                assert_eq!(root.ski_hex(), exp.ski, "{}", v.id);
                assert_eq!(
                    root.not_before()
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    exp.not_before,
                    "{}",
                    v.id
                );
                assert_eq!(
                    root.not_after()
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    exp.not_after,
                    "{}",
                    v.id
                );
            }
            continue;
        }

        let root = CommitmentRootCert::from_pem(&v.root_cert_pem)
            .unwrap_or_else(|e| panic!("vector `{}` failed to parse root cert: {e}", v.id));

        let res = match v.mode.as_str() {
            "commitment_historical" => {
                verify_order_commitment_historical(&root, v.commitment.as_ref().unwrap())
            }
            "commitment_for_deposit" => {
                let now = parse_rfc3339_strict(v.now.as_ref().unwrap(), "now").unwrap();
                verify_order_commitment_for_deposit(
                    &root,
                    v.commitment.as_ref().unwrap(),
                    v.expected_terms.as_ref().unwrap(),
                    now,
                )
            }
            "order_response_historical" => {
                let ord: OrderResponse =
                    serde_json::from_value(v.order_response.clone().unwrap()).unwrap();
                verify_order_response_historical(&root, &ord)
            }
            "order_response_for_deposit" => {
                let now = parse_rfc3339_strict(v.now.as_ref().unwrap(), "now").unwrap();
                let ord: OrderResponse =
                    serde_json::from_value(v.order_response.clone().unwrap()).unwrap();
                verify_order_response_for_deposit(
                    &root,
                    &ord,
                    v.expected_terms.as_ref().unwrap(),
                    now,
                )
            }
            "order_response_json_historical" => verify_order_response_json_historical(
                &root,
                v.order_response_json.as_ref().unwrap(),
            ),
            "order_response_json_for_deposit" => {
                let now = parse_rfc3339_strict(v.now.as_ref().unwrap(), "now").unwrap();
                verify_order_response_json_for_deposit(
                    &root,
                    v.order_response_json.as_ref().unwrap(),
                    v.expected_terms.as_ref().unwrap(),
                    now,
                )
            }
            other => panic!("unknown mode {other}"),
        };

        assert_eq!(
            res.is_ok(),
            v.expect_valid,
            "vector `{}`: expected valid={}, got {:?}",
            v.id,
            v.expect_valid,
            res.err()
        );

        if let (Ok(verified), Some(exp)) = (res, v.expected.as_ref()) {
            assert_eq!(verified.payload.version, exp.version, "{}", v.id);
            assert_eq!(root.key_id(), exp.root_key_id, "{}", v.id);
            assert_eq!(
                verified.cert.signer_public_key.key_id(),
                exp.signer_key_id,
                "{}",
                v.id
            );
            assert_eq!(
                verified.cert.signer_public_key.sha256_hex(),
                exp.signer_public_key_sha256,
                "{}",
                v.id
            );
            assert_eq!(verified.cert.san_dns, exp.san_dns, "{}", v.id);
            assert_eq!(
                verified
                    .cert
                    .not_before
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                exp.not_before,
                "{}",
                v.id
            );
            assert_eq!(
                verified
                    .cert
                    .not_after
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                exp.not_after,
                "{}",
                v.id
            );
            assert_eq!(verified.payload.order_id, exp.order_id, "{}", v.id);
            assert_eq!(verified.payload.quote_id, exp.quote_id, "{}", v.id);
            assert_eq!(verified.payload.format.to_string(), exp.format, "{}", v.id);
            assert_eq!(
                verified.payload.deposit_address, exp.deposit_address,
                "{}",
                v.id
            );
            assert_eq!(verified.payload.from, exp.from, "{}", v.id);
            assert_eq!(verified.payload.to, exp.to, "{}", v.id);
            assert_eq!(verified.payload.amount_in, exp.amount_in, "{}", v.id);
            assert_eq!(verified.payload.to_address, exp.to_address, "{}", v.id);
            assert_eq!(
                verified.payload.refund_address, exp.refund_address,
                "{}",
                v.id
            );
            assert_eq!(
                verified.payload.integrator_fee_bps, exp.integrator_fee_bps,
                "{}",
                v.id
            );
            assert_eq!(
                verified.payload.integrator_fee_recipient, exp.integrator_fee_recipient,
                "{}",
                v.id
            );
            assert_eq!(
                verified
                    .payload
                    .deposit_deadline
                    .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
                exp.deposit_deadline,
                "{}",
                v.id
            );
            assert_eq!(
                epoch_ns_string(verified.payload.deposit_deadline),
                exp.deposit_deadline_ns,
                "{}",
                v.id
            );
            assert_eq!(
                verified
                    .payload
                    .signed_at
                    .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
                exp.signed_at,
                "{}",
                v.id
            );
            assert_eq!(
                epoch_ns_string(verified.payload.signed_at),
                exp.signed_at_ns,
                "{}",
                v.id
            );
        }
    }
}
