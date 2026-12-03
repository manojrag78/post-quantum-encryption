//! Official NIST ACVP FIPS 203 Known Answer Tests (KATs) for ML-KEM.

use crate::{MlKem1024, MlKem512, MlKem768, MlKemParameterSet, PublicKey, SecretKey};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyGenFile {
    test_groups: Vec<KeyGenGroup>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyGenGroup {
    parameter_set: String,
    tests: Vec<KeyGenCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyGenCase {
    tc_id: u32,
    z: String,
    d: String,
    ek: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncapDecapFile {
    test_groups: Vec<EncapDecapGroup>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncapDecapGroup {
    parameter_set: String,
    function: String,
    tests: Vec<EncapDecapCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncapDecapCase {
    tc_id: u32,
    ek: Option<String>,
    c: Option<String>,
    k: Option<String>,
    m: Option<String>,
}

fn check_keygen_case<P: MlKemParameterSet>(tc: &KeyGenCase) {
    let d = hex::decode(&tc.d).expect("valid hex d");
    let z = hex::decode(&tc.z).expect("valid hex z");
    let expected_ek = hex::decode(&tc.ek).expect("valid hex ek");

    let mut seed = [0u8; 64];
    seed[..32].copy_from_slice(&d);
    seed[32..].copy_from_slice(&z);

    let sk = SecretKey::<P>::from_bytes(&seed).expect("valid seed");
    let ek = sk.public_key().to_bytes();
    assert_eq!(
        ek, expected_ek,
        "ML-KEM keyGen KAT mismatch at tcId {}",
        tc.tc_id
    );
}

fn check_encap_case<P: MlKemParameterSet>(tc: &EncapDecapCase) {
    let ek_bytes = hex::decode(tc.ek.as_ref().expect("ek")).expect("valid hex ek");
    let m_bytes = hex::decode(tc.m.as_ref().expect("m")).expect("valid hex m");
    let expected_c = hex::decode(tc.c.as_ref().expect("c")).expect("valid hex c");
    let expected_k = hex::decode(tc.k.as_ref().expect("k")).expect("valid hex k");

    let ek = PublicKey::<P>::from_bytes(&ek_bytes).expect("valid ek");
    let m = ml_kem::B32::try_from(m_bytes.as_slice()).expect("32-byte m");
    let (ct, ss) = P::encaps_deterministic(&ek.inner, &m);

    assert_eq!(
        P::ct_as_slice(&ct),
        expected_c.as_slice(),
        "ML-KEM encap ciphertext mismatch at tcId {}",
        tc.tc_id
    );
    assert_eq!(
        ss.expose_secret(),
        expected_k.as_slice(),
        "ML-KEM encap shared secret mismatch at tcId {}",
        tc.tc_id
    );
}

#[test]
fn nist_acvp_fips203_keygen_vectors() {
    let raw = include_str!("../../../tests/kat/ml-kem-keygen-fips203.json");
    let parsed: KeyGenFile = serde_json::from_str(raw).expect("valid ACVP keyGen JSON");
    let mut count = 0usize;

    for group in &parsed.test_groups {
        for tc in &group.tests {
            match group.parameter_set.as_str() {
                "ML-KEM-512" => check_keygen_case::<MlKem512>(tc),
                "ML-KEM-768" => check_keygen_case::<MlKem768>(tc),
                "ML-KEM-1024" => check_keygen_case::<MlKem1024>(tc),
                other => panic!("unexpected parameterSet: {other}"),
            }
            count += 1;
        }
    }
    assert!(count > 0, "expected at least one ACVP keyGen test vector");
}

#[test]
fn nist_acvp_fips203_encapsulation_vectors() {
    let raw = include_str!("../../../tests/kat/ml-kem-encapdecap-fips203.json");
    let parsed: EncapDecapFile = serde_json::from_str(raw).expect("valid ACVP encapDecap JSON");
    let mut count = 0usize;

    for group in &parsed.test_groups {
        if group.function != "encapsulation" {
            continue;
        }
        for tc in &group.tests {
            match group.parameter_set.as_str() {
                "ML-KEM-512" => check_encap_case::<MlKem512>(tc),
                "ML-KEM-768" => check_encap_case::<MlKem768>(tc),
                "ML-KEM-1024" => check_encap_case::<MlKem1024>(tc),
                other => panic!("unexpected parameterSet: {other}"),
            }
            count += 1;
        }
    }
    assert!(
        count > 0,
        "expected at least one ACVP encapsulation test vector"
    );
}
