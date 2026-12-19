// SPDX-License-Identifier: AGPL-3.0-only
//! The key pair the engine generates must be the one the request, or the
//! policy, named — and the stored record must describe that key.
//!
//! KMIP 3.0 lets a client size an elliptic-curve key with
//! `Cryptographic Length` (§4.17, "the bit length of parameter Q"), with
//! `Recommended Curve` inside `Cryptographic Domain Parameters` (§4.16, which
//! names ECDSA and ECDH alike), or with both. Every check here measures the key
//! in a REAL engine session (public point / modulus size), never the record
//! alone: the original defect was a P-256 key behind a P-384 request.

use std::path::Path;
use std::sync::Arc;

use pqctoday_kmip::auditlog::{AuditSink, RingSink};
use pqctoday_kmip::error::{KmipError, ResultReason};
use pqctoday_kmip::kmip30::{
    Attribute, CreateKeyPairRequest, KmipAlgorithm, ReKeyKeyPairRequest, UsageMask,
};
use pqctoday_kmip::ops::create_key_pair::create_key_pair;
use pqctoday_kmip::ops::rekey::rekey_key_pair;
use pqctoday_kmip::ops::{Deps, DepsConfig};
use pqctoday_kmip::policy::{load_from_str, Engine};
use pqctoday_kmip::server::auth::AuthContext;
use pqctoday_kmip::store::{MemoryStore, ObjectRecord};

const P_256: u32 = 0x07;
const B_283: u32 = 0x09;
const P_384: u32 = 0x0a;
const P_521: u32 = 0x0d;
const CURVE25519: u32 = 0x45;
const CURVE448: u32 = 0x46;

const NIST: [(u32, u32); 3] = [(P_256, 256), (P_384, 384), (P_521, 521)];

/// The engine is process-global; serialize the tests that use it.
fn engine_lock() -> std::sync::MutexGuard<'static, ()> {
    static L: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    L.get_or_init(|| std::sync::Mutex::new(())).lock().unwrap_or_else(|e| e.into_inner())
}

fn deps_with(engine: Engine) -> Deps {
    use softhsmrustv3::native::session;
    let _ = session::finalize();
    session::init().expect("engine init");
    let s = session::bootstrap_default_token(0, "so-pin", "user-pin", "ec-curve-e2e")
        .expect("bootstrap engine session");
    let sink: Arc<dyn AuditSink> = Arc::new(RingSink::new(64));
    Deps::new(engine, Arc::new(MemoryStore::new()), sink, DepsConfig::default())
        .with_engine_session(s)
}

fn policy(rules: &str) -> Engine {
    let yaml = format!(
        "schema_version: 1\nmetadata: {{ name: t, description: t, authority: t, effective: \"always\" }}\nrules:\n{rules}"
    );
    let eng = Engine::deny_all();
    eng.replace_all(load_from_str(&yaml, Path::new("<test>")).expect("policy loads")).unwrap();
    eng
}

fn size_attrs(length: Option<u32>, curve: Option<u32>) -> Vec<Attribute> {
    let mut v = Vec::new();
    if let Some(n) = length {
        v.push(Attribute::CryptographicLength(n));
    }
    if let Some(c) = curve {
        v.push(Attribute::CryptographicDomainParameters {
            qlength: None,
            recommended_curve: Some(c),
        });
    }
    v
}

fn create(
    d: &Deps,
    algo: Option<KmipAlgorithm>,
    length: Option<u32>,
    curve: Option<u32>,
) -> Result<(ObjectRecord, ObjectRecord), KmipError> {
    let agree = algo == Some(KmipAlgorithm::Ecdh);
    let usage = if agree { UsageMask::KEY_AGREEMENT } else { UsageMask::SIGN | UsageMask::VERIFY };
    let mut common = size_attrs(length, curve);
    common.extend(algo.map(Attribute::CryptographicAlgorithm));
    common.push(Attribute::CryptographicUsageMask(usage));
    let kp = create_key_pair(
        d,
        CreateKeyPairRequest {
            common_attributes: common,
            private_key_attributes: vec![],
            public_key_attributes: vec![],
            seed: None,
        },
        if agree { "CreateKeyPair:KeyAgreement" } else { "CreateKeyPair:Sign" },
        &AuthContext::open(),
        "ckp",
    )?;
    Ok(records(d, &kp.private_key_uid, &kp.public_key_uid))
}

fn records(d: &Deps, prv: &str, pbl: &str) -> (ObjectRecord, ObjectRecord) {
    (d.store.get(prv).unwrap().expect("private"), d.store.get(pbl).unwrap().expect("public"))
}

fn rekey(
    d: &Deps,
    uid: &str,
    common_attributes: Vec<Attribute>,
) -> Result<(ObjectRecord, ObjectRecord), KmipError> {
    let r = rekey_key_pair(
        d,
        ReKeyKeyPairRequest {
            uid: uid.to_string(),
            offset: None,
            common_attributes,
            private_key_attributes: vec![],
            public_key_attributes: vec![],
        },
        &AuthContext::open(),
        "rekey",
    )?;
    Ok(records(d, &r.private_key_uid, &r.public_key_uid))
}

fn public_attr(d: &Deps, rec: &ObjectRecord, attr: u32) -> Vec<u8> {
    use softhsmrustv3::constants::{CKA_CLASS, CKO_PUBLIC_KEY};
    use softhsmrustv3::native::{find_all_by_cka_id, get_attribute, get_attribute_u32};
    let s = d.engine_session.unwrap();
    find_all_by_cka_id(s, &rec.pkcs11_cka_id)
        .expect("find handles")
        .into_iter()
        .find(|h| get_attribute_u32(s, *h, CKA_CLASS) == Some(CKO_PUBLIC_KEY))
        .and_then(|h| get_attribute(s, h, attr))
        .expect("public attribute")
}

/// Field size of the NIST-curve key the engine really holds, from the length of
/// its uncompressed point (with or without the DER OCTET STRING header).
fn engine_curve_bits(d: &Deps, rec: &ObjectRecord) -> u32 {
    let point = public_attr(d, rec, softhsmrustv3::constants::CKA_EC_POINT);
    match point.len() {
        65 | 67 => 256,
        97 | 99 => 384,
        133 | 135 | 136 => 521,
        n => panic!("unexpected EC point length {n}"),
    }
}

fn engine_rsa_bits(d: &Deps, rec: &ObjectRecord) -> u32 {
    let n = public_attr(d, rec, softhsmrustv3::constants::CKA_MODULUS);
    let skip = n.iter().take_while(|b| **b == 0).count();
    (n.len() - skip) as u32 * 8
}

fn assert_nist(d: &Deps, pair: &(ObjectRecord, ObjectRecord), bits: u32, what: &str) {
    assert_eq!(engine_curve_bits(d, &pair.1), bits, "{what}: engine key");
    assert_eq!(pair.0.cryptographic_length, bits, "{what}: private record");
    assert_eq!(pair.1.cryptographic_length, bits, "{what}: public record");
}

fn assert_refused(r: Result<(ObjectRecord, ObjectRecord), KmipError>, what: &str) {
    match r {
        Ok(_) => panic!("{what}: must be refused"),
        Err(e) => assert_eq!(e.result_reason(), ResultReason::InvalidAttributeValue, "{what}"),
    }
}

#[test]
fn curve_length_or_both_select_the_same_nist_curve() {
    let _g = engine_lock();
    let d = deps_with(Engine::permissive());
    for algo in [KmipAlgorithm::Ecdsa, KmipAlgorithm::Ecdh] {
        for (curve, bits) in NIST {
            for (length, rc) in
                [(None, Some(curve)), (Some(bits), None), (Some(bits), Some(curve))]
            {
                let what = format!("{algo:?} length={length:?} curve={rc:?}");
                let pair = create(&d, Some(algo), length, rc).expect(&what);
                assert_nist(&d, &pair, bits, &what);
                assert_eq!(pair.0.recommended_curve, rc, "{what}: curve as requested");
            }
        }
    }
}

#[test]
fn no_length_and_no_curve_still_means_p256() {
    let _g = engine_lock();
    let d = deps_with(Engine::permissive());
    for algo in [KmipAlgorithm::Ecdsa, KmipAlgorithm::Ecdh] {
        let pair = create(&d, Some(algo), None, None).unwrap();
        assert_eq!(engine_curve_bits(&d, &pair.1), 256);
    }
}

#[test]
fn a_length_that_contradicts_the_curve_is_refused() {
    let _g = engine_lock();
    let d = deps_with(Engine::permissive());
    for algo in [KmipAlgorithm::Ecdsa, KmipAlgorithm::Ecdh] {
        for (length, curve) in [(256, P_384), (384, P_256), (521, P_384), (256, P_521)] {
            assert_refused(
                create(&d, Some(algo), Some(length), Some(curve)),
                &format!("{algo:?} length={length} curve={curve:#x}"),
            );
        }
    }
    assert_refused(create(&d, Some(KmipAlgorithm::Ecdh), Some(384), Some(CURVE25519)), "X25519/384");
}

#[test]
fn a_curve_the_algorithm_cannot_use_is_refused() {
    let _g = engine_lock();
    let d = deps_with(Engine::permissive());
    for curve in [B_283, CURVE25519, CURVE448] {
        assert_refused(create(&d, Some(KmipAlgorithm::Ecdsa), None, Some(curve)), "ECDSA");
    }
    assert_refused(create(&d, Some(KmipAlgorithm::Ecdh), None, Some(B_283)), "ECDH B-283");
}

#[test]
fn montgomery_curves_record_their_own_length() {
    let _g = engine_lock();
    let d = deps_with(Engine::permissive());
    // 256 is accepted for X25519: its keys are 32 bytes, and clients send it.
    for (length, curve, bits) in [
        (None, CURVE25519, 255),
        (Some(255), CURVE25519, 255),
        (Some(256), CURVE25519, 255),
        (None, CURVE448, 448),
        (Some(448), CURVE448, 448),
    ] {
        let (prv, pbl) = create(&d, Some(KmipAlgorithm::Ecdh), length, Some(curve)).unwrap();
        assert_eq!((prv.cryptographic_length, pbl.cryptographic_length), (bits, bits));
        assert_eq!(prv.recommended_curve, Some(curve));
    }
}

#[test]
fn policy_sees_the_curve_named_by_recommended_curve() {
    let _g = engine_lock();
    let d = deps_with(policy(
        "  - type: algorithm_allowlist\n    ops: [CreateKeyPair]\n    algorithms: [ECDSA-P384, X25519]\n    reason: t\n",
    ));
    let pair = create(&d, Some(KmipAlgorithm::Ecdsa), None, Some(P_384)).expect("P-384 allowed");
    assert_nist(&d, &pair, 384, "allowlisted P-384");
    for curve in [P_256, P_521] {
        assert!(create(&d, Some(KmipAlgorithm::Ecdsa), None, Some(curve)).is_err(), "{curve:#x}");
    }
    create(&d, Some(KmipAlgorithm::Ecdh), None, Some(CURVE25519)).expect("X25519 allowed");
    assert!(create(&d, Some(KmipAlgorithm::Ecdh), None, Some(P_256)).is_err());
}

#[test]
fn a_policy_default_sizes_the_engine_key() {
    let _g = engine_lock();
    for (name, bits) in [("ECDSA-P384", 384), ("ECDSA-P521", 521)] {
        let d = deps_with(policy(&format!(
            "  - type: algorithm_default\n    ops: [CreateKeyPair]\n    default_algorithm: {name}\n    reason: t\n"
        )));
        assert_nist(&d, &create(&d, None, None, None).unwrap(), bits, name);
    }
    let d = deps_with(policy(
        "  - type: algorithm_default\n    ops: [CreateKeyPair]\n    default_algorithm: RSA-3072\n    reason: t\n",
    ));
    let (prv, pbl) = create(&d, None, None, None).unwrap();
    assert_eq!((engine_rsa_bits(&d, &pbl), prv.cryptographic_length), (3072, 3072));
}

#[test]
fn a_policy_substitution_wins_over_the_requested_size() {
    let _g = engine_lock();
    let d = deps_with(policy(
        "  - type: algorithm_substitution\n    ops: [CreateKeyPair]\n    from: ECDSA-P256\n    to: ECDSA-P384\n    reason: t\n",
    ));
    for (length, curve) in [(Some(256), None), (None, Some(P_256)), (Some(256), Some(P_256))] {
        let pair = create(&d, Some(KmipAlgorithm::Ecdsa), length, curve).unwrap();
        assert_nist(&d, &pair, 384, &format!("substituted {length:?}/{curve:?}"));
        assert_eq!(pair.0.recommended_curve, curve.map(|_| P_384), "no stale curve");
    }
}

#[test]
fn rekey_keeps_the_size_of_the_key_it_replaces() {
    let _g = engine_lock();
    let d = deps_with(Engine::permissive());
    for algo in [KmipAlgorithm::Ecdsa, KmipAlgorithm::Ecdh] {
        for (curve, bits) in NIST {
            for (length, rc) in [(None, Some(curve)), (Some(bits), None)] {
                let what = format!("rekey {algo:?} length={length:?} curve={rc:?}");
                let old = create(&d, Some(algo), length, rc).unwrap();
                let new = rekey(&d, &old.0.uid, vec![]).expect(&what);
                assert_nist(&d, &new, bits, &what);
                assert_eq!(new.0.recommended_curve, rc, "{what}");
            }
        }
    }
    let old = create(&d, Some(KmipAlgorithm::Rsa), Some(3072), None).unwrap();
    let new = rekey(&d, &old.0.uid, vec![]).unwrap();
    assert_eq!((engine_rsa_bits(&d, &new.1), new.0.cryptographic_length), (3072, 3072));
}

#[test]
fn rekey_honours_a_requested_curve_or_length() {
    let _g = engine_lock();
    let d = deps_with(Engine::permissive());
    for algo in [KmipAlgorithm::Ecdsa, KmipAlgorithm::Ecdh] {
        for (length, curve) in [(Some(384), None), (None, Some(P_384)), (Some(384), Some(P_384))] {
            let what = format!("rekey {algo:?} to length={length:?} curve={curve:?}");
            let old = create(&d, Some(algo), None, Some(P_256)).unwrap();
            let new = rekey(&d, &old.0.uid, size_attrs(length, curve)).expect(&what);
            assert_nist(&d, &new, 384, &what);
            assert_ne!(new.0.recommended_curve, Some(P_256), "{what}: no stale curve");
        }
        let old = create(&d, Some(algo), None, Some(P_256)).unwrap();
        assert_refused(rekey(&d, &old.0.uid, size_attrs(Some(256), Some(P_384))), "conflict");
    }
}

#[test]
fn rekey_to_a_policy_target_takes_the_target_curve() {
    let _g = engine_lock();
    for (to, bits) in [("ECDH-P384", Some(384)), ("X25519", None), ("ML-KEM-768", None)] {
        let mut d = deps_with(Engine::permissive());
        let old = create(&d, Some(KmipAlgorithm::Ecdh), None, Some(P_256)).unwrap();
        d.engine = policy(&format!(
            "  - type: algorithm_substitution\n    ops: [ReKeyKeyPair]\n    from: ECDH-P256\n    to: {to}\n    reason: t\n"
        ));
        let new = rekey(&d, &old.0.uid, vec![]).expect(to);
        match (to, bits) {
            (_, Some(b)) => assert_nist(&d, &new, b, to),
            ("X25519", _) => {
                assert_eq!(new.0.cryptographic_length, 255);
                assert_eq!(new.0.recommended_curve, Some(CURVE25519));
            }
            _ => {
                assert_eq!(new.0.algorithm, KmipAlgorithm::MlKem768);
                assert_eq!(new.0.recommended_curve, None, "a KEM key has no EC curve");
            }
        }
    }
}
