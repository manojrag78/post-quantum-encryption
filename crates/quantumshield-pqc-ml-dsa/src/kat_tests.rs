//! Official NIST ACVP FIPS 204 Known Answer Tests (KATs) for ML-DSA.

use crate::{MlDsa44, MlDsa65, MlDsa87, MlDsaParameterSet, PublicKey, SecretKey, Signature};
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
    seed: String,
    pk: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigVerFile {
    test_groups: Vec<SigVerGroup>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigVerGroup {
    parameter_set: String,
    signature_interface: String,
    pre_hash: String,
    external_mu: Option<bool>,
    tests: Vec<SigVerCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigVerCase {
    tc_id: u32,
    test_passed: bool,
    pk: String,
    message: Option<String>,
    context: Option<String>,
    signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigGenFile {
    test_groups: Vec<SigGenGroup>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigGenGroup {
    parameter_set: String,
    deterministic: bool,
    signature_interface: String,
    pre_hash: String,
    external_mu: Option<bool>,
    tests: Vec<SigGenCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigGenCase {
    tc_id: u32,
    sk: String,
    message: Option<String>,
    context: Option<String>,
    signature: String,
}

fn check_keygen<P: MlDsaParameterSet>(tc: &KeyGenCase) {
    let seed = hex::decode(&tc.seed).expect("valid hex seed");
    let expected_pk = hex::decode(&tc.pk).expect("valid hex pk");
    let sk = SecretKey::<P>::from_bytes(&seed).expect("valid 32-byte seed");
    assert_eq!(
        sk.public_key().to_bytes(),
        expected_pk,
        "ML-DSA keyGen pk mismatch at tcId {}",
        tc.tc_id
    );
}

fn check_sigver<P: MlDsaParameterSet>(group: &SigVerGroup, tc: &SigVerCase) {
    let pk_bytes = hex::decode(&tc.pk).expect("valid hex pk");
    let sig_bytes = hex::decode(&tc.signature).expect("valid hex sig");
    let msg = tc
        .message
        .as_deref()
        .map(|h| hex::decode(h).expect("valid hex msg"))
        .unwrap_or_default();
    let ctx = tc
        .context
        .as_deref()
        .map(|h| hex::decode(h).expect("valid hex ctx"))
        .unwrap_or_default();

    let Ok(pk) = PublicKey::<P>::from_bytes(&pk_bytes) else {
        assert!(
            !tc.test_passed,
            "unexpected invalid pk at tcId {}",
            tc.tc_id
        );
        return;
    };

    let Ok(sig) = Signature::<P>::from_bytes(&sig_bytes) else {
        assert!(
            !tc.test_passed,
            "unexpected invalid sig at tcId {}",
            tc.tc_id
        );
        return;
    };

    let actual = if group.signature_interface == "internal" {
        pk.inner.verify_internal(&msg, &sig.inner)
    } else {
        crate::verify_with_context(&pk, &msg, &ctx, &sig)
    };

    assert_eq!(
        actual, tc.test_passed,
        "ML-DSA sigVer mismatch at tcId {} (interface={})",
        tc.tc_id, group.signature_interface
    );
}

#[allow(deprecated)]
fn check_siggen<P: MlDsaParameterSet>(group: &SigGenGroup, tc: &SigGenCase) {
    let sk_bytes = hex::decode(&tc.sk).expect("valid hex sk");
    let expected_sig = hex::decode(&tc.signature).expect("valid hex sig");
    let msg = tc
        .message
        .as_deref()
        .map(|h| hex::decode(h).expect("valid hex msg"))
        .unwrap_or_default();
    let ctx = tc
        .context
        .as_deref()
        .map(|h| hex::decode(h).expect("valid hex ctx"))
        .unwrap_or_default();

    let expanded_bytes = ml_dsa::ExpandedSigningKeyBytes::<P::Inner>::try_from(sk_bytes.as_slice())
        .expect("valid expanded ML-DSA secret key length");
    let expanded = ml_dsa::ExpandedSigningKey::<P::Inner>::from_expanded(&expanded_bytes);
    let sig = if group.signature_interface == "internal" {
        expanded.sign_internal(&[&msg], (&[0u8; 32]).into())
    } else {
        expanded
            .sign_deterministic(&msg, &ctx)
            .expect("deterministic signing succeeds")
    };

    assert_eq!(
        sig.encode().as_slice(),
        expected_sig.as_slice(),
        "ML-DSA sigGen mismatch at tcId {} (interface={})",
        tc.tc_id,
        group.signature_interface
    );
}

#[test]
fn nist_acvp_fips204_keygen_vectors() {
    let raw = include_str!("../../../tests/kat/ml-dsa-keygen-fips204.json");
    let parsed: KeyGenFile = serde_json::from_str(raw).expect("valid ACVP keyGen JSON");
    let mut count = 0usize;

    for group in &parsed.test_groups {
        for tc in &group.tests {
            match group.parameter_set.as_str() {
                "ML-DSA-44" => check_keygen::<MlDsa44>(tc),
                "ML-DSA-65" => check_keygen::<MlDsa65>(tc),
                "ML-DSA-87" => check_keygen::<MlDsa87>(tc),
                other => panic!("unexpected parameterSet: {other}"),
            }
            count += 1;
        }
    }
    assert!(count > 0);
}

#[test]
fn nist_acvp_fips204_sigver_vectors() {
    let raw = include_str!("../../../tests/kat/ml-dsa-sigver-fips204.json");
    let parsed: SigVerFile = serde_json::from_str(raw).expect("valid ACVP sigVer JSON");
    let mut count = 0usize;

    for group in &parsed.test_groups {
        if group.pre_hash != "pure" || group.external_mu.unwrap_or(false) {
            continue;
        }
        for tc in &group.tests {
            match group.parameter_set.as_str() {
                "ML-DSA-44" => check_sigver::<MlDsa44>(group, tc),
                "ML-DSA-65" => check_sigver::<MlDsa65>(group, tc),
                "ML-DSA-87" => check_sigver::<MlDsa87>(group, tc),
                other => panic!("unexpected parameterSet: {other}"),
            }
            count += 1;
        }
    }
    assert!(count > 0);
}

#[test]
fn nist_acvp_fips204_siggen_vectors() {
    let raw = include_str!("../../../tests/kat/ml-dsa-siggen-fips204.json");
    let parsed: SigGenFile = serde_json::from_str(raw).expect("valid ACVP sigGen JSON");
    let mut count = 0usize;

    for group in &parsed.test_groups {
        if !group.deterministic || group.pre_hash != "pure" || group.external_mu.unwrap_or(false) {
            continue;
        }
        for tc in &group.tests {
            match group.parameter_set.as_str() {
                "ML-DSA-44" => check_siggen::<MlDsa44>(group, tc),
                "ML-DSA-65" => check_siggen::<MlDsa65>(group, tc),
                "ML-DSA-87" => check_siggen::<MlDsa87>(group, tc),
                other => panic!("unexpected parameterSet: {other}"),
            }
            count += 1;
        }
    }
    assert!(count > 0);
}
