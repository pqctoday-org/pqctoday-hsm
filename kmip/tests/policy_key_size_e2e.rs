// SPDX-License-Identifier: AGPL-3.0-only
//! The size a policy decides is the size of the key, and the key a policy
//! checks is the key that gets made.
//!
//! Create and Re-key (§6.1.53) are measured in a REAL engine session
//! (`CKA_VALUE_LEN`, `CKA_MODULUS_BITS`, the EC point), never by the stored
//! record alone.

use std::path::Path;
use std::sync::Arc;

use pqctoday_kmip::auditlog::{AuditSink, RingSink};
use pqctoday_kmip::error::KmipError;
use pqctoday_kmip::kmip30::{
    Attribute, CreateKeyPairRequest, CreateRequest, KmipAlgorithm, ObjectType,
    ReKeyKeyPairRequest, ReKeyRequest, UsageMask,
};
use pqctoday_kmip::ops::create::create;
use pqctoday_kmip::ops::create_key_pair::create_key_pair;
use pqctoday_kmip::ops::rekey::{rekey, rekey_key_pair};
use pqctoday_kmip::ops::{Deps, DepsConfig};
use pqctoday_kmip::policy::{load_from_str, Engine};
use pqctoday_kmip::server::auth::AuthContext;
use pqctoday_kmip::store::{MemoryStore, ObjectRecord};

const P_256: u32 = 0x07;
const P_384: u32 = 0x0a;

/// The engine is process-global; serialize the tests that use it.
fn engine_lock() -> std::sync::MutexGuard<'static, ()> {
    static L: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    L.get_or_init(|| std::sync::Mutex::new(())).lock().unwrap_or_else(|e| e.into_inner())
}

fn deps_with(engine: Engine) -> Deps {
    use softhsmrustv3::native::session;
    let _ = session::finalize();
    session::init().expect("engine init");
    let s = session::bootstrap_default_token(0, "so-pin", "user-pin", "policy-size")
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

fn replace_policy(d: &mut Deps, rules: &str) {
    d.engine = policy(rules);
}

fn aes_attrs(algorithm: bool, length: Option<u32>) -> Vec<Attribute> {
    let mut v = vec![Attribute::CryptographicUsageMask(UsageMask::ENCRYPT | UsageMask::DECRYPT)];
    if algorithm {
        v.push(Attribute::CryptographicAlgorithm(KmipAlgorithm::Aes));
    }
    v.extend(length.map(Attribute::CryptographicLength));
    v
}

fn create_aes(d: &Deps, algorithm: bool, length: Option<u32>) -> Result<ObjectRecord, KmipError> {
    let r = create(
        d,
        CreateRequest {
            object_type: ObjectType::SymmetricKey,
            template_attribute: aes_attrs(algorithm, length),
        },
        &AuthContext::open(),
        "create",
    )?;
    Ok(d.store.get(&r.uid).unwrap().expect("record"))
}

fn rekey_aes(d: &Deps, uid: &str, attrs: Vec<Attribute>) -> Result<ObjectRecord, KmipError> {
    let r = rekey(
        d,
        ReKeyRequest { uid: uid.to_string(), offset: None, template_attribute: attrs },
        &AuthContext::open(),
        "rekey",
    )?;
    Ok(d.store.get(&r.uid).unwrap().expect("record"))
}

fn pair(d: &Deps, algo: KmipAlgorithm, size: Attribute) -> ObjectRecord {
    let r = create_key_pair(
        d,
        CreateKeyPairRequest {
            common_attributes: vec![
                Attribute::CryptographicAlgorithm(algo),
                Attribute::CryptographicUsageMask(UsageMask::SIGN | UsageMask::VERIFY),
                size,
            ],
            private_key_attributes: vec![],
            public_key_attributes: vec![],
            seed: None,
        },
        "CreateKeyPair:Sign",
        &AuthContext::open(),
        "ckp",
    )
    .expect("create pair");
    d.store.get(&r.private_key_uid).unwrap().expect("private")
}

/// Re-key and return the new PUBLIC half (the one the engine lets us measure).
fn rekey_pair(
    d: &Deps,
    uid: &str,
    common_attributes: Vec<Attribute>,
) -> Result<ObjectRecord, KmipError> {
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
    Ok(d.store.get(&r.public_key_uid).unwrap().expect("public"))
}

fn length(n: u32) -> Attribute {
    Attribute::CryptographicLength(n)
}

fn curve(c: u32) -> Attribute {
    Attribute::CryptographicDomainParameters { qlength: None, recommended_curve: Some(c) }
}

fn engine_u32(d: &Deps, rec: &ObjectRecord, attr: u32) -> u32 {
    use softhsmrustv3::native::{find_all_by_cka_id, get_attribute_u32};
    let s = d.engine_session.unwrap();
    find_all_by_cka_id(s, &rec.pkcs11_cka_id)
        .expect("find handles")
        .into_iter()
        .find_map(|h| get_attribute_u32(s, h, attr))
        .expect("size attribute")
}

fn assert_aes(d: &Deps, rec: &ObjectRecord, bits: u32, what: &str) {
    let real = engine_u32(d, rec, softhsmrustv3::constants::CKA_VALUE_LEN) * 8;
    assert_eq!(real, bits, "{what}: engine key");
    assert_eq!(rec.cryptographic_length, bits, "{what}: record");
}

fn assert_rsa(d: &Deps, rec: &ObjectRecord, bits: u32, what: &str) {
    let real = engine_u32(d, rec, softhsmrustv3::constants::CKA_MODULUS_BITS);
    assert_eq!((real, rec.cryptographic_length), (bits, bits), "{what}");
}

const AES_UPGRADE: &str = "  - type: algorithm_substitution\n    ops: [Create, ReKey]\n    from: AES-128\n    to: AES-256\n    reason: t\n";
const AES_MIN_256: &str = "  - type: min_key_length\n    algorithm: AES\n    min_bits: 256\n    reason: t\n";
const RSA_MIN_3072: &str = "  - type: min_key_length\n    algorithm: RSA\n    min_bits: 3072\n    reason: t\n";

fn pair_allowlist(names: &str) -> String {
    format!("  - type: algorithm_allowlist\n    ops: [ReKeyKeyPair]\n    algorithms: [{names}]\n    reason: t\n")
}

fn pair_denylist(names: &str) -> String {
    pair_allowlist(names).replace("algorithm_allowlist", "algorithm_denylist")
}

// ── Create ──────────────────────────────────────────────────────────────────

#[test]
fn create_takes_the_size_the_policy_upgraded_to() {
    let _g = engine_lock();
    let d = deps_with(policy(AES_UPGRADE));
    assert_aes(&d, &create_aes(&d, true, Some(128)).unwrap(), 256, "AES-128 upgraded");
    assert_aes(&d, &create_aes(&d, true, Some(192)).unwrap(), 192, "AES-192 untouched");
    assert_aes(&d, &create_aes(&d, true, Some(256)).unwrap(), 256, "AES-256 untouched");
}

#[test]
fn create_takes_the_size_of_the_policy_default() {
    let _g = engine_lock();
    for (name, bits) in [("AES-128", 128), ("AES-256", 256)] {
        let d = deps_with(policy(&format!(
            "  - type: algorithm_default\n    ops: [Create]\n    default_algorithm: {name}\n    reason: t\n"
        )));
        assert_aes(&d, &create_aes(&d, false, None).unwrap(), bits, name);
        // A bare length is not a choice of algorithm: the rules approved `name`.
        assert_aes(&d, &create_aes(&d, false, Some(192)).unwrap(), bits, "length only");
    }
}

#[test]
fn create_without_policy_choice_keeps_the_requested_size() {
    let _g = engine_lock();
    let d = deps_with(Engine::permissive());
    for bits in [128, 192, 256] {
        assert_aes(&d, &create_aes(&d, true, Some(bits)).unwrap(), bits, "as requested");
    }
}

#[test]
fn a_minimum_size_is_checked_against_the_upgraded_key() {
    let _g = engine_lock();
    let d = deps_with(policy(&format!("{AES_UPGRADE}{AES_MIN_256}")));
    assert_aes(&d, &create_aes(&d, true, Some(128)).expect("upgraded, so allowed"), 256, "min");
    assert!(create_aes(&d, true, Some(192)).is_err(), "AES-192 is below the minimum");
}

// ── Re-key ──────────────────────────────────────────────────────────────────

#[test]
fn rekey_follows_the_policy_even_when_the_client_names_the_algorithm() {
    let _g = engine_lock();
    let mut d = deps_with(Engine::permissive());
    let (a, b, c) = (
        create_aes(&d, true, Some(128)).unwrap(),
        create_aes(&d, true, Some(128)).unwrap(),
        create_aes(&d, true, Some(256)).unwrap(),
    );
    replace_policy(
        &mut d,
        &format!("{AES_UPGRADE}  - type: algorithm_denylist\n    ops: [ReKey]\n    algorithms: [AES-128]\n    reason: t\n"),
    );
    assert_aes(&d, &rekey_aes(&d, &a.uid, vec![]).unwrap(), 256, "inherited");
    assert_aes(&d, &rekey_aes(&d, &b.uid, aes_attrs(true, None)).unwrap(), 256, "named");
    assert_aes(&d, &rekey_aes(&d, &c.uid, aes_attrs(true, Some(128))).unwrap(), 256, "downgrade");
}

#[test]
fn rekey_works_for_a_key_created_without_a_length() {
    let _g = engine_lock();
    let d = deps_with(Engine::permissive());
    let old = create_aes(&d, true, None).unwrap();
    assert_aes(&d, &old, 256, "engine default");
    let mut new = rekey_aes(&d, &old.uid, vec![]).unwrap();
    assert_aes(&d, &new, 256, "re-keyed");
    // A key saved by an earlier server version carries length 0.
    new.cryptographic_length = 0;
    d.store.update(new.clone()).unwrap();
    assert_aes(&d, &rekey_aes(&d, &new.uid, vec![]).unwrap(), 256, "older record");
}

#[test]
fn rekey_key_pair_cannot_move_to_a_size_the_policy_forbids() {
    let _g = engine_lock();
    let mut d = deps_with(Engine::permissive());
    let rsa = pair(&d, KmipAlgorithm::Rsa, length(3072));
    let ec = pair(&d, KmipAlgorithm::Ecdsa, curve(P_384));
    for rules in [pair_allowlist("RSA-3072, ECDSA-P384"), pair_denylist("RSA-2048, ECDSA-P256")] {
        replace_policy(&mut d, &rules);
        assert!(rekey_pair(&d, &rsa.uid, vec![length(2048)]).is_err(), "RSA: {rules}");
        assert!(rekey_pair(&d, &ec.uid, vec![length(256)]).is_err(), "EC length: {rules}");
        assert!(rekey_pair(&d, &ec.uid, vec![curve(P_256)]).is_err(), "EC curve: {rules}");
        assert!(
            rekey_pair(&d, &rsa.uid, vec![Attribute::CryptographicAlgorithm(KmipAlgorithm::Ecdsa)])
                .is_err(),
            "another algorithm, default size P-256: {rules}"
        );
    }
    // A refusal leaves the pair usable, and the allowed size still works.
    assert_rsa(&d, &rekey_pair(&d, &rsa.uid, vec![]).unwrap(), 3072, "like for like");
}

#[test]
fn rekey_key_pair_can_leave_a_size_the_policy_forbids() {
    let _g = engine_lock();
    for rules in [pair_allowlist("RSA-3072"), pair_denylist("RSA-2048"), RSA_MIN_3072.to_string()] {
        let mut d = deps_with(Engine::permissive());
        let old = pair(&d, KmipAlgorithm::Rsa, length(2048));
        replace_policy(&mut d, &rules);
        assert!(rekey_pair(&d, &old.uid, vec![]).is_err(), "2,048 again: {rules}");
        assert_rsa(&d, &rekey_pair(&d, &old.uid, vec![length(3072)]).expect(&rules), 3072, &rules);
    }
}

#[test]
fn rekey_key_pair_follows_the_policy_for_the_requested_key() {
    let _g = engine_lock();
    let mut d = deps_with(Engine::permissive());
    let named = pair(&d, KmipAlgorithm::Rsa, length(2048));
    let smaller = pair(&d, KmipAlgorithm::Rsa, length(3072));
    let chosen = pair(&d, KmipAlgorithm::Rsa, length(2048));
    let alg = |a| Attribute::CryptographicAlgorithm(a);
    replace_policy(
        &mut d,
        &format!("  - type: algorithm_substitution\n    ops: [ReKeyKeyPair]\n    from: RSA-2048\n    to: RSA-3072\n    reason: t\n{RSA_MIN_3072}"),
    );
    let new = rekey_pair(&d, &named.uid, vec![alg(KmipAlgorithm::Rsa)]).unwrap();
    assert_rsa(&d, &new, 3072, "client repeats the old algorithm");
    let new = rekey_pair(&d, &smaller.uid, vec![length(2048)]).unwrap();
    assert_rsa(&d, &new, 3072, "client asks for the size the policy replaces");
    // The rule is about RSA-2048; a client choosing something else is not held to it.
    let new = rekey_pair(&d, &chosen.uid, vec![alg(KmipAlgorithm::MlDsa65)]).unwrap();
    assert_eq!(new.algorithm, KmipAlgorithm::MlDsa65);
}
