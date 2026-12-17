//! Deterministic structure-aware fuzz corpus generator for 4-way differential testing.

use std::io::{self, Write as _};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{Duration, TimeZone as _, Utc};
use const_oid::ObjectIdentifier;
use rift_order_verifier::test_helpers::{
    LeafOptions, TestSigningKey, issue_leaf, issue_root, to_x509_time,
};
use rift_order_verifier::{AmountFormat, ExpectedOrderTerms, OrderCommitment, SIGNER_SAN_DNS};
use serde::Serialize;
use serde_json::json;
use x509_cert::der::Encode as _;
use x509_cert::der::asn1::OctetString;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::BasicConstraints;
use x509_cert::time::Validity;

#[derive(Serialize)]
struct Case {
    label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    expect_valid: Option<bool>,
    mode: &'static str,
    root_cert_pem: String,
    commitment: OrderCommitment,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_terms: Option<ExpectedOrderTerms>,
    #[serde(skip_serializing_if = "Option::is_none")]
    now: Option<String>,
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn usize(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }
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
    let args: Vec<String> = std::env::args().collect();
    let count: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(2000);
    let seed: u64 = args
        .get(2)
        .and_then(|s| {
            s.strip_prefix("0x")
                .map_or_else(|| s.parse().ok(), |h| u64::from_str_radix(h, 16).ok())
        })
        .unwrap_or(0x51F7_C0DE_2026);
    let mut rng = Rng(seed);

    let root_sk = TestSigningKey::from_seed(&[0x11; 32]);
    let leaf_sk = TestSigningKey::from_seed(&[0x44; 32]);
    let (root_cert, root_pem) = issue_root(&root_sk, "Rift Order Commitment Root", Some(1));
    let nb = Utc.with_ymd_and_hms(2026, 6, 2, 0, 0, 0).unwrap();
    let na = nb + Duration::hours(24);
    let (leaf_cert, leaf_pem) = issue_leaf(
        &root_sk,
        &root_cert.tbs_certificate.subject,
        leaf_sk.public_key(),
        LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), nb, na),
    );
    let leaf_der = leaf_cert.to_der().unwrap();
    let base_exp = |refund: Option<&str>| ExpectedOrderTerms {
        quote_id: Some("01980000-0000-7000-8000-0000c0ffee42".into()),
        order_id: Some("01980000-0000-7000-8000-0000c0ffee43".into()),
        format: AmountFormat::Formatted,
        from: "bitcoin.btc".into(),
        to: "ethereum.usdc".into(),
        quoted_amount_in: "0.5".into(),
        to_address: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266".into(),
        refund_address: refund.map(str::to_owned),
        integrator_fee_bps: None,
        integrator_fee_recipient: None,
    };
    let ok_payload = serde_json::to_string(&json!({
        "version": 1, "order_id": "01980000-0000-7000-8000-0000c0ffee43",
        "quote_id": "01980000-0000-7000-8000-0000c0ffee42", "format": "formatted",
        "deposit_address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        "from": "bitcoin.btc", "to": "ethereum.usdc", "quoted_amount_in": "0.5",
        "to_address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        "refund_address": "bc1qref", "integrator_fee_bps": null, "integrator_fee_recipient": null,
        "deposit_deadline": "2026-06-09T00:00:00.299938Z", "signed_at": "2026-06-02T00:05:00Z",
    }))
    .unwrap();
    let ok_sig = leaf_sk.sign_payload(&ok_payload);

    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut emit = |c: &Case| {
        serde_json::to_writer(&mut out, c).unwrap();
        out.write_all(b"\n").unwrap();
    };

    // Deterministic anchors with explicit expect_valid
    emit(&Case {
        label: "det_ok".into(),
        expect_valid: Some(true),
        mode: "verify",
        root_cert_pem: root_pem.clone(),
        commitment: OrderCommitment {
            algorithm: "ml-dsa-65".into(),
            certificate_chain: leaf_pem.clone(),
            payload: ok_payload.clone(),
            signature: ok_sig.clone(),
        },
        expected_terms: Some(base_exp(Some("bc1qref"))),
        now: Some("2026-06-02T00:10:00Z".into()),
    });
    emit(&Case {
        label: "det_bad_refund".into(),
        expect_valid: Some(false),
        mode: "verify",
        root_cert_pem: root_pem.clone(),
        commitment: OrderCommitment {
            algorithm: "ml-dsa-65".into(),
            certificate_chain: leaf_pem.clone(),
            payload: ok_payload.clone(),
            signature: ok_sig.clone(),
        },
        expected_terms: Some(base_exp(None)),
        now: Some("2026-06-02T00:10:00Z".into()),
    });

    let amounts = [
        ("raw", "1"),
        ("raw", ""),
        ("other", "1"),
        ("raw", "999999999999999999999"),
        ("formatted", "0.5"),
        ("formatted", "100.000"),
    ];
    let times = [
        "2026-06-02T00:05:00Z",
        "2026-06-02T02:05:00+02:00",
        "2026-06-01T23:59:59Z",
        "2026-06-03T00:00:01Z",
        "2026-02-30T00:00:00Z",
        "2026-06-02T00:05:60Z",
    ];
    let nows = [
        "2026-06-02T00:10:00Z",
        "2026-06-01T23:59:59Z",
        "2026-06-03T00:00:00Z",
        "2026-06-03T00:00:01Z",
        "2026-06-09T00:00:00.299938Z",
    ];

    for i in 0..count {
        match rng.usize(5) {
            0 => {
                // Re-signed valid/invalid leaf cert extensions & validity
                let mut o = LeafOptions::standard(root_sk.ski(), leaf_sk.public_key(), nb, na);
                let ttl_h = [1, 24, 48][rng.usize(3)];
                o.validity = Validity {
                    not_before: to_x509_time(nb),
                    not_after: to_x509_time(nb + Duration::hours(ttl_h)),
                };
                match rng.usize(4) {
                    0 => {}
                    1 => {
                        o.basic_constraints = Some((
                            true,
                            BasicConstraints {
                                ca: true,
                                path_len_constraint: None,
                            },
                        ));
                    }
                    2 => {
                        o.san_dns = Some(
                            if rng.usize(2) == 0 {
                                SIGNER_SAN_DNS
                            } else {
                                "other.internal"
                            }
                            .into(),
                        );
                    }
                    _ => o.extra_exts.push(Extension {
                        extn_id: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.9"),
                        critical: rng.usize(2) == 0,
                        extn_value: OctetString::new(vec![0x05, 0x00]).unwrap(),
                    }),
                }
                let (_, pem) = issue_leaf(
                    &root_sk,
                    &root_cert.tbs_certificate.subject,
                    leaf_sk.public_key(),
                    o,
                );
                emit(&Case {
                    label: format!("rand_cert_{i}"),
                    expect_valid: None,
                    mode: "verify",
                    root_cert_pem: root_pem.clone(),
                    commitment: OrderCommitment {
                        algorithm: "ml-dsa-65".into(),
                        certificate_chain: pem,
                        payload: ok_payload.clone(),
                        signature: ok_sig.clone(),
                    },
                    expected_terms: Some(base_exp(Some("bc1qref"))),
                    now: Some("2026-06-02T00:10:00Z".into()),
                });
            }
            1 => {
                // Re-signed payload field mutations
                let (fmt, amt) = amounts[rng.usize(amounts.len())];
                let sa = times[rng.usize(times.len())];
                let dl = times[rng.usize(times.len())];
                let ver = [1, 2, 0][rng.usize(3)];
                let bps_opt = [None, Some(0_u16), Some(10), Some(65535)][rng.usize(4)];
                let refund_opt = if rng.usize(3) == 0 {
                    None
                } else {
                    Some("bc1qref")
                };
                let recip_opt = if rng.usize(2) == 0 {
                    None
                } else {
                    Some("0xfee")
                };
                let p = serde_json::to_string(&json!({
                    "version": ver,
                    "order_id": "01980000-0000-7000-8000-0000c0ffee43",
                    "quote_id": "01980000-0000-7000-8000-0000c0ffee42",
                    "format": fmt, "deposit_address": "bc1qdep", "from": "bitcoin.btc", "to": "ethereum.usdc",
                    "quoted_amount_in": amt, "to_address": "0xto", "refund_address": refund_opt,
                    "integrator_fee_bps": bps_opt,
                    "integrator_fee_recipient": recip_opt,
                    "deposit_deadline": dl, "signed_at": sa,
                })).unwrap();
                let exp = ExpectedOrderTerms {
                    quote_id: Some("01980000-0000-7000-8000-0000c0ffee42".into()),
                    order_id: Some("01980000-0000-7000-8000-0000c0ffee43".into()),
                    format: if fmt == "raw" {
                        AmountFormat::Raw
                    } else {
                        AmountFormat::Formatted
                    },
                    from: "bitcoin.btc".into(),
                    to: "ethereum.usdc".into(),
                    quoted_amount_in: amt.into(),
                    to_address: "0xto".into(),
                    refund_address: refund_opt.map(str::to_owned),
                    integrator_fee_bps: bps_opt,
                    integrator_fee_recipient: recip_opt.map(str::to_owned),
                };
                let sig = leaf_sk.sign_payload(&p);
                emit(&Case {
                    label: format!("rand_payload_{i}"),
                    expect_valid: None,
                    mode: "verify",
                    root_cert_pem: root_pem.clone(),
                    commitment: OrderCommitment {
                        algorithm: "ml-dsa-65".into(),
                        certificate_chain: leaf_pem.clone(),
                        payload: p,
                        signature: sig,
                    },
                    expected_terms: Some(exp),
                    now: Some("2026-06-02T00:04:00Z".into()),
                });
            }
            2 => {
                // ExpectedOrderTerms + now boundary fuzzing
                let mut exp = base_exp(Some("bc1qref"));
                match rng.usize(5) {
                    0 => {}
                    1 => exp.to_address = "0xevil".into(),
                    2 => exp.refund_address = None,
                    3 => exp.quote_id = Some("01980000-0000-7000-8000-0000c0ffee00".into()),
                    _ => exp.quoted_amount_in = "0.50".into(),
                }
                emit(&Case {
                    label: format!("rand_dep_{i}"),
                    expect_valid: None,
                    mode: "verify",
                    root_cert_pem: root_pem.clone(),
                    commitment: OrderCommitment {
                        algorithm: "ml-dsa-65".into(),
                        certificate_chain: leaf_pem.clone(),
                        payload: ok_payload.clone(),
                        signature: ok_sig.clone(),
                    },
                    expected_terms: Some(exp),
                    now: Some(nows[rng.usize(nows.len())].into()),
                });
            }
            3 => {
                // PEM framing mutations (canonical boundaries)
                let ch = match rng.usize(4) {
                    0 => leaf_pem.replace('\n', "\r\n"),
                    1 => leaf_pem.replace("CERTIFICATE", "PUBLIC KEY"),
                    2 => leaf_pem.repeat(5),
                    _ => {
                        let mut d = leaf_der.clone();
                        d.truncate(rng.usize(d.len()));
                        wrap_pem(&d)
                    }
                };
                emit(&Case {
                    label: format!("rand_pem_{i}"),
                    expect_valid: None,
                    mode: "verify",
                    root_cert_pem: root_pem.clone(),
                    commitment: OrderCommitment {
                        algorithm: "ml-dsa-65".into(),
                        certificate_chain: ch,
                        payload: ok_payload.clone(),
                        signature: ok_sig.clone(),
                    },
                    expected_terms: Some(base_exp(Some("bc1qref"))),
                    now: Some("2026-06-02T00:10:00Z".into()),
                });
            }
            _ => {
                // Signature base64 mutations
                let mut sig = ok_sig.clone();
                match rng.usize(3) {
                    0 => {
                        let mut b = sig.into_bytes();
                        let k = rng.usize(b.len());
                        b[k] = if b[k] == b'A' { b'B' } else { b'A' };
                        sig = String::from_utf8(b).unwrap();
                    }
                    1 => sig.push(' '),
                    _ => sig.truncate(sig.len() - 4),
                }
                emit(&Case {
                    label: format!("rand_sig_{i}"),
                    expect_valid: None,
                    mode: "verify",
                    root_cert_pem: root_pem.clone(),
                    commitment: OrderCommitment {
                        algorithm: "ml-dsa-65".into(),
                        certificate_chain: leaf_pem.clone(),
                        payload: ok_payload.clone(),
                        signature: sig,
                    },
                    expected_terms: Some(base_exp(Some("bc1qref"))),
                    now: Some("2026-06-02T00:10:00Z".into()),
                });
            }
        }
    }
    out.flush().unwrap();
}
