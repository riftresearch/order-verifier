//! Deterministic ML-DSA-65 X.509 issuance helpers for vector generation and differential fuzzing.

use std::str::FromStr as _;
use std::time::SystemTime;

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, SHA256, digest};
use aws_lc_rs::signature::{KeyPair as _, ML_DSA_65_SIGNING, PqdsaKeyPair};
use chrono::{DateTime, Datelike as _, TimeZone as _, Utc};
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

use crate::{DOMAIN_PREFIX, SIGNER_SAN_DNS};
const PK_LEN: usize = 1952;
const SIG_LEN: usize = 3309;

pub const ML_DSA_65_CONST_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");

pub fn ski_of(pk: &[u8]) -> [u8; 20] {
    digest(&SHA1_FOR_LEGACY_USE_ONLY, pk)
        .as_ref()
        .try_into()
        .unwrap()
}

pub fn key_id_of(pk: &[u8]) -> String {
    let d = digest(&SHA256, pk);
    d.as_ref()[..8]
        .iter()
        .fold(String::with_capacity(16), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        })
}

pub struct TestSigningKey {
    key_pair: PqdsaKeyPair,
    public_key: [u8; PK_LEN],
}

impl std::fmt::Debug for TestSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TestSigningKey({})", key_id_of(&self.public_key))
    }
}

impl TestSigningKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let key_pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).unwrap();
        let public_key: [u8; PK_LEN] = key_pair.public_key().as_ref().try_into().unwrap();
        Self {
            key_pair,
            public_key,
        }
    }
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }
    pub fn ski(&self) -> [u8; 20] {
        ski_of(&self.public_key)
    }
    pub fn sign_raw(&self, msg: &[u8]) -> [u8; SIG_LEN] {
        let mut sig = [0_u8; SIG_LEN];
        assert_eq!(self.key_pair.sign(msg, &mut sig).unwrap(), SIG_LEN);
        sig
    }
    pub fn sign_payload(&self, payload_json: &str) -> String {
        let mut msg = Vec::with_capacity(DOMAIN_PREFIX.len() + payload_json.len());
        msg.extend_from_slice(DOMAIN_PREFIX);
        msg.extend_from_slice(payload_json.as_bytes());
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            self.sign_raw(&msg),
        )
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

pub fn spki(pk: &[u8], alg: AlgorithmIdentifierOwned) -> SubjectPublicKeyInfoOwned {
    SubjectPublicKeyInfoOwned {
        algorithm: alg,
        subject_public_key: BitString::from_bytes(pk).unwrap(),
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
    let sig = signer.sign_raw(&tbs.to_der().unwrap());
    Certificate {
        tbs_certificate: tbs,
        signature_algorithm: outer_alg,
        signature: BitString::from_bytes(&sig).unwrap(),
    }
}

pub fn cert_to_pem(cert: &Certificate) -> String {
    cert.to_pem(LineEnding::LF).unwrap()
}

pub fn issue_root(root: &TestSigningKey, cn: &str, path_len: Option<u8>) -> (Certificate, String) {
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
    inter_pk: &[u8],
    cn: &str,
    path_len: Option<u8>,
    bc_critical: bool,
    ca: bool,
    key_cert_sign: bool,
    nb: DateTime<Utc>,
    na: DateTime<Utc>,
) -> (Certificate, String) {
    let subject = Name::from_str(&format!("CN={cn}")).unwrap();
    let ku = if key_cert_sign {
        KeyUsages::KeyCertSign
    } else {
        KeyUsages::DigitalSignature
    };
    let exts: Extensions = vec![
        encode_ext(
            ID_CE_BASIC_CONSTRAINTS,
            bc_critical,
            &BasicConstraints {
                ca,
                path_len_constraint: path_len,
            },
        ),
        encode_ext(ID_CE_KEY_USAGE, true, &KeyUsage(ku.into())),
        encode_ext(
            ID_CE_AUTHORITY_KEY_IDENTIFIER,
            false,
            &AuthorityKeyIdentifier {
                key_identifier: Some(OctetString::new(parent_ski.to_vec()).unwrap()),
                authority_cert_issuer: None,
                authority_cert_serial_number: None,
            },
        ),
        encode_ext(
            ID_CE_SUBJECT_KEY_IDENTIFIER,
            false,
            &SubjectKeyIdentifier(OctetString::new(ski_of(inter_pk).to_vec()).unwrap()),
        ),
    ];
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
        leaf_pk: &[u8],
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
            ski: Some(ski_of(leaf_pk)),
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
    leaf_pk: &[u8],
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
        extensions: (!exts.is_empty()).then_some(exts),
    };
    let cert = sign_tbs_with_alg(parent, tbs, opts.outer_alg);
    let pem = cert_to_pem(&cert);
    (cert, pem)
}

pub fn wrap_and_sign_raw_tbs(signer: &TestSigningKey, tbs_der: &[u8]) -> Vec<u8> {
    const ALG_DER: &[u8] = &[
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
    ];
    let sig = signer.sign_raw(tbs_der);
    let bs_len = sig.len() + 1;
    let mut inner = Vec::with_capacity(tbs_der.len() + ALG_DER.len() + 5 + sig.len());
    inner.extend_from_slice(tbs_der);
    inner.extend_from_slice(ALG_DER);
    inner.extend_from_slice(&[
        0x03,
        0x82,
        u8::try_from(bs_len >> 8).unwrap(),
        u8::try_from(bs_len & 0xff).unwrap(),
        0x00,
    ]);
    inner.extend_from_slice(&sig);
    let mut cert = vec![0x30];
    if inner.len() < 128 {
        cert.push(u8::try_from(inner.len()).unwrap());
    } else if inner.len() <= 0xff {
        cert.extend_from_slice(&[0x81, u8::try_from(inner.len()).unwrap()]);
    } else {
        cert.extend_from_slice(&[
            0x82,
            u8::try_from(inner.len() >> 8).unwrap(),
            u8::try_from(inner.len() & 0xff).unwrap(),
        ]);
    }
    cert.extend_from_slice(&inner);
    cert
}
