//! Official NIST ACVP FIPS 205 Known Answer Tests (KATs) for SLH-DSA.

use crate::{
    PublicKey, Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Sha2_256s, Shake128f,
    Shake128s, Shake192f, Shake192s, Shake256f, Shake256s, Signature, SlhDsaParameterSet,
};
use serde::Deserialize;
use slh_dsa::signature::Keypair;
use std::path::Path;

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
    sk_seed: String,
    sk_prf: String,
    pk_seed: String,
    sk: String,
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

fn check_keygen<P: SlhDsaParameterSet>(tc: &KeyGenCase) {
    let sk_seed = hex::decode(&tc.sk_seed).expect("valid hex skSeed");
    let sk_prf = hex::decode(&tc.sk_prf).expect("valid hex skPrf");
    let pk_seed = hex::decode(&tc.pk_seed).expect("valid hex pkSeed");
    let want_secret = hex::decode(&tc.sk).expect("valid hex sk");
    let want_public = hex::decode(&tc.pk).expect("valid hex pk");

    let sk = slh_dsa::SigningKey::<P::Inner>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
    assert_eq!(
        sk.to_vec(),
        want_secret,
        "SLH-DSA keyGen sk mismatch at tcId {}",
        tc.tc_id
    );
    assert_eq!(
        sk.verifying_key().to_vec(),
        want_public,
        "SLH-DSA keyGen pk mismatch at tcId {}",
        tc.tc_id
    );
}

fn check_sigver<P: SlhDsaParameterSet>(group: &SigVerGroup, tc: &SigVerCase) {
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
        pk.inner
            .slh_verify_internal(&[msg.as_slice()], &sig.inner)
            .is_ok()
    } else {
        crate::verify_with_context(&pk, &msg, &ctx, &sig)
    };

    assert_eq!(
        actual, tc.test_passed,
        "SLH-DSA sigVer mismatch at tcId {} ({}, interface={})",
        tc.tc_id, group.parameter_set, group.signature_interface
    );
}

#[test]
fn nist_acvp_fips205_keygen_vectors() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/kat/slh-dsa-keygen-fips205.json");
    let raw = std::fs::read_to_string(path).expect("read ACVP keyGen JSON");
    let parsed: KeyGenFile = serde_json::from_str(&raw).expect("valid ACVP keyGen JSON");
    let mut count = 0usize;

    for group in &parsed.test_groups {
        for tc in &group.tests {
            match group.parameter_set.as_str() {
                "SLH-DSA-SHA2-128s" => check_keygen::<Sha2_128s>(tc),
                "SLH-DSA-SHA2-128f" => check_keygen::<Sha2_128f>(tc),
                "SLH-DSA-SHA2-192s" => check_keygen::<Sha2_192s>(tc),
                "SLH-DSA-SHA2-192f" => check_keygen::<Sha2_192f>(tc),
                "SLH-DSA-SHA2-256s" => check_keygen::<Sha2_256s>(tc),
                "SLH-DSA-SHA2-256f" => check_keygen::<Sha2_256f>(tc),
                "SLH-DSA-SHAKE-128s" => check_keygen::<Shake128s>(tc),
                "SLH-DSA-SHAKE-128f" => check_keygen::<Shake128f>(tc),
                "SLH-DSA-SHAKE-192s" => check_keygen::<Shake192s>(tc),
                "SLH-DSA-SHAKE-192f" => check_keygen::<Shake192f>(tc),
                "SLH-DSA-SHAKE-256s" => check_keygen::<Shake256s>(tc),
                "SLH-DSA-SHAKE-256f" => check_keygen::<Shake256f>(tc),
                other => panic!("unexpected parameterSet: {other}"),
            }
            count += 1;
        }
    }
    assert!(count > 0);
}

#[test]
fn nist_acvp_fips205_sigver_vectors() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/kat/slh-dsa-sigver-fips205.json");
    let raw = std::fs::read_to_string(path).expect("read ACVP sigVer JSON");
    let parsed: SigVerFile = serde_json::from_str(&raw).expect("valid ACVP sigVer JSON");
    let mut count = 0usize;

    for group in &parsed.test_groups {
        if group.pre_hash != "pure" {
            continue;
        }
        for tc in &group.tests {
            match group.parameter_set.as_str() {
                "SLH-DSA-SHA2-128s" => check_sigver::<Sha2_128s>(group, tc),
                "SLH-DSA-SHA2-128f" => check_sigver::<Sha2_128f>(group, tc),
                "SLH-DSA-SHA2-192s" => check_sigver::<Sha2_192s>(group, tc),
                "SLH-DSA-SHA2-192f" => check_sigver::<Sha2_192f>(group, tc),
                "SLH-DSA-SHA2-256s" => check_sigver::<Sha2_256s>(group, tc),
                "SLH-DSA-SHA2-256f" => check_sigver::<Sha2_256f>(group, tc),
                "SLH-DSA-SHAKE-128s" => check_sigver::<Shake128s>(group, tc),
                "SLH-DSA-SHAKE-128f" => check_sigver::<Shake128f>(group, tc),
                "SLH-DSA-SHAKE-192s" => check_sigver::<Shake192s>(group, tc),
                "SLH-DSA-SHAKE-192f" => check_sigver::<Shake192f>(group, tc),
                "SLH-DSA-SHAKE-256s" => check_sigver::<Shake256s>(group, tc),
                "SLH-DSA-SHAKE-256f" => check_sigver::<Shake256f>(group, tc),
                other => panic!("unexpected parameterSet: {other}"),
            }
            count += 1;
        }
    }
    assert!(count > 0);
}
