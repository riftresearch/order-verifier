use std::io::{self, BufRead as _, Write as _};

use chrono::{DateTime, Utc};
use rift_order_verifier::{
    CommitmentRootCert, ExpectedOrderTerms, OrderCommitment, OrderResponse, parse_rfc3339_strict,
    verify_order_commitment_for_deposit, verify_order_commitment_historical,
    verify_order_response_for_deposit, verify_order_response_historical,
    verify_order_response_json_for_deposit, verify_order_response_json_historical,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Deserialize)]
struct OracleRequest {
    mode: String,
    root_cert_pem: String,
    #[serde(default)]
    commitment: Option<OrderCommitment>,
    #[serde(default)]
    order_response: Option<Value>,
    #[serde(default)]
    order_response_json: Option<String>,
    #[serde(default)]
    expected_terms: Option<ExpectedOrderTerms>,
    #[serde(default)]
    now: Option<String>,
}

#[derive(Serialize)]
struct OracleResponse {
    valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified: Option<VerifiedSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_root: Option<RootSummary>,
}

#[derive(Serialize)]
struct RootSummary {
    root_key_id: String,
    der_sha256: String,
    ski: String,
    not_before: String,
    not_after: String,
}

#[derive(Serialize)]
struct VerifiedSummary {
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

fn err_resp(msg: impl Into<String>) -> OracleResponse {
    OracleResponse {
        valid: false,
        error: Some(msg.into()),
        verified: None,
        verified_root: None,
    }
}

#[allow(clippy::too_many_lines)]
fn eval_one(req: OracleRequest) -> OracleResponse {
    let root = match CommitmentRootCert::from_pem(&req.root_cert_pem) {
        Ok(r) => r,
        Err(e) => return err_resp(e.to_string()),
    };
    if req.mode == "root_cert" {
        return OracleResponse {
            valid: true,
            error: None,
            verified: None,
            verified_root: Some(RootSummary {
                root_key_id: root.key_id(),
                der_sha256: root.der_sha256_hex(),
                ski: root.ski_hex(),
                not_before: root
                    .not_before()
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                not_after: root
                    .not_after()
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            }),
        };
    }

    let res = match req.mode.as_str() {
        "commitment_historical" => match req.commitment {
            Some(c) => verify_order_commitment_historical(&root, &c),
            None => return err_resp("missing commitment"),
        },
        "commitment_for_deposit" => match (req.commitment, req.expected_terms, req.now) {
            (Some(c), Some(exp), Some(now_s)) => match parse_rfc3339_strict(&now_s, "now") {
                Ok(now) => verify_order_commitment_for_deposit(&root, &c, &exp, now),
                Err(e) => Err(e),
            },
            _ => return err_resp("missing commitment, expected_terms, or now"),
        },
        "order_response_historical" => match req.order_response {
            Some(v) => match serde_json::from_value::<OrderResponse>(v) {
                Ok(ord) => verify_order_response_historical(&root, &ord),
                Err(e) => return err_resp(e.to_string()),
            },
            None => return err_resp("missing order_response"),
        },
        "order_response_for_deposit" => match (req.order_response, req.expected_terms, req.now) {
            (Some(v), Some(exp), Some(now_s)) => match (
                serde_json::from_value::<OrderResponse>(v),
                parse_rfc3339_strict(&now_s, "now"),
            ) {
                (Ok(ord), Ok(now)) => verify_order_response_for_deposit(&root, &ord, &exp, now),
                (Err(e), _) => return err_resp(e.to_string()),
                (_, Err(e)) => Err(e),
            },
            _ => return err_resp("missing order_response, expected_terms, or now"),
        },
        "order_response_json_historical" => match req.order_response_json {
            Some(raw) => verify_order_response_json_historical(&root, &raw),
            None => return err_resp("missing order_response_json"),
        },
        "order_response_json_for_deposit" => {
            match (req.order_response_json, req.expected_terms, req.now) {
                (Some(raw), Some(exp), Some(now_s)) => match parse_rfc3339_strict(&now_s, "now") {
                    Ok(now) => verify_order_response_json_for_deposit(&root, &raw, &exp, now),
                    Err(e) => Err(e),
                },
                _ => return err_resp("missing order_response_json, expected_terms, or now"),
            }
        }
        other => return err_resp(format!("unknown mode {other}")),
    };

    match res {
        Ok(v) => OracleResponse {
            valid: true,
            error: None,
            verified_root: None,
            verified: Some(VerifiedSummary {
                version: v.payload.version,
                root_key_id: root.key_id(),
                signer_key_id: v.cert.signer_public_key.key_id(),
                signer_public_key_sha256: v.cert.signer_public_key.sha256_hex(),
                san_dns: v.cert.san_dns,
                not_before: v
                    .cert
                    .not_before
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                not_after: v
                    .cert
                    .not_after
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                order_id: v.payload.order_id,
                quote_id: v.payload.quote_id,
                format: v.payload.format.to_string(),
                deposit_address: v.payload.deposit_address,
                from: v.payload.from,
                to: v.payload.to,
                amount_in: v.payload.amount_in,
                to_address: v.payload.to_address,
                refund_address: v.payload.refund_address,
                integrator_fee_bps: v.payload.integrator_fee_bps,
                integrator_fee_recipient: v.payload.integrator_fee_recipient,
                deposit_deadline: v
                    .payload
                    .deposit_deadline
                    .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
                deposit_deadline_ns: epoch_ns_string(v.payload.deposit_deadline),
                signed_at: v
                    .payload
                    .signed_at
                    .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
                signed_at_ns: epoch_ns_string(v.payload.signed_at),
            }),
        },
        Err(e) => err_resp(e.to_string()),
    }
}

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for line in stdin.lock().lines() {
        let line = line.expect("stdin read");
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<OracleRequest>(&line) {
            Ok(req) => eval_one(req),
            Err(e) => err_resp(format!("invalid oracle request json: {e}")),
        };
        serde_json::to_writer(&mut out, &resp).expect("stdout write");
        out.write_all(b"\n").expect("newline write");
        out.flush().expect("flush");
    }
}
