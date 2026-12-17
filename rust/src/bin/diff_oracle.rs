use std::io::{self, BufRead as _, Write as _};
use std::time::SystemTime;

use chrono::{DateTime, SecondsFormat, Utc};
use rift_order_verifier::{ExpectedOrderTerms, OrderCommitment, RootCert, verify};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Deserialize)]
struct Req {
    mode: String,
    root_cert_pem: String,
    commitment: Option<OrderCommitment>,
    expected_terms: Option<ExpectedOrderTerms>,
    now: Option<String>,
}

#[derive(Serialize)]
struct Resp {
    valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified: Option<Value>,
}

fn fmt_dt(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}
fn ns_str(dt: DateTime<Utc>) -> String {
    (i128::from(dt.timestamp()) * 1_000_000_000 + i128::from(dt.timestamp_subsec_nanos()))
        .to_string()
}

fn eval(req: &Req) -> Resp {
    let root = match RootCert::from_pem(&req.root_cert_pem) {
        Ok(r) => r,
        Err(e) => {
            return Resp {
                valid: false,
                error: Some(e.0),
                verified: None,
            };
        }
    };
    if req.mode == "root_cert" {
        return Resp {
            valid: true,
            error: None,
            verified: None,
        };
    }
    let Some(c) = &req.commitment else {
        return Resp {
            valid: false,
            error: Some("missing commitment".into()),
            verified: None,
        };
    };
    let res = match req.mode.as_str() {
        "verify" => match (&req.expected_terms, &req.now) {
            (Some(exp), Some(now_s)) => DateTime::parse_from_rfc3339(now_s)
                .map_err(|e| rift_order_verifier::Error(e.to_string()))
                .and_then(|n| verify(&root, c, exp, SystemTime::from(n.with_timezone(&Utc)))),
            _ => Err(rift_order_verifier::Error(
                "missing expected_terms or now".into(),
            )),
        },
        _ => Err(rift_order_verifier::Error("unknown mode".into())),
    };
    match res {
        Err(e) => Resp {
            valid: false,
            error: Some(e.0),
            verified: None,
        },
        Ok(p) => Resp {
            valid: true,
            error: None,
            verified: Some(json!({
                "version": p.version,
                "order_id": p.order_id, "quote_id": p.quote_id, "format": p.format,
                "deposit_address": p.deposit_address, "from": p.from, "to": p.to,
                "quoted_amount_in": p.quoted_amount_in, "to_address": p.to_address, "refund_address": p.refund_address,
                "integrator_fee_bps": p.integrator_fee_bps, "integrator_fee_recipient": p.integrator_fee_recipient,
                "deposit_deadline": fmt_dt(p.deposit_deadline.into()), "deposit_deadline_ns": ns_str(p.deposit_deadline.into()),
                "signed_at": fmt_dt(p.signed_at.into()), "signed_at_ns": ns_str(p.signed_at.into()),
            })),
        },
    }
}

fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Req>(&line) {
            Ok(req) => eval(&req),
            Err(e) => Resp {
                valid: false,
                error: Some(e.to_string()),
                verified: None,
            },
        };
        serde_json::to_writer(&mut out, &resp).unwrap();
        out.write_all(b"\n").unwrap();
        out.flush().unwrap();
    }
}
