//! Rust benchmark harness for `QuantumShield`.

use std::time::Instant;

use quantumshield_pqc::hybrid::{self, EncryptOptions, RecipientPublicKey, RecipientSecretKey};
use quantumshield_pqc::ml_dsa::{self, MlDsa65};
use quantumshield_pqc::ml_kem::{self, MlKem768};

fn bench<F: FnMut()>(label: &str, iterations: u32, mut f: F) {
    for _ in 0..3 {
        f();
    }
    let start = Instant::now();
    for _ in 0..iterations {
        f();
    }
    let elapsed = start.elapsed();
    let avg_us = elapsed.as_secs_f64() * 1_000_000.0 / f64::from(iterations);
    let ops = f64::from(iterations) / elapsed.as_secs_f64();
    println!("{label:<32} {avg_us:>9.2} us/op ({ops:>8.1} ops/s)");
}

fn main() {
    println!("=== QuantumShield Rust Benchmark ===");
    let (kem_pub, kem_sec) = ml_kem::generate_keypair::<MlKem768>().unwrap();
    bench("ML-KEM-768 keygen", 200, || {
        let _ = ml_kem::generate_keypair::<MlKem768>().unwrap();
    });
    let (ct, _) = ml_kem::encapsulate(&kem_pub).unwrap();
    bench("ML-KEM-768 encapsulate", 200, || {
        let _ = ml_kem::encapsulate(&kem_pub).unwrap();
    });
    bench("ML-KEM-768 decapsulate", 200, || {
        let _ = ml_kem::decapsulate(&kem_sec, &ct).unwrap();
    });

    let (dsa_pub, dsa_sec) = ml_dsa::generate_keypair::<MlDsa65>().unwrap();
    let msg = [0x41u8; 256];
    bench("ML-DSA-65 keygen", 100, || {
        let _ = ml_dsa::generate_keypair::<MlDsa65>().unwrap();
    });
    let sig = ml_dsa::sign(&dsa_sec, &msg).unwrap();
    bench("ML-DSA-65 sign", 100, || {
        let _ = ml_dsa::sign(&dsa_sec, &msg).unwrap();
    });
    bench("ML-DSA-65 verify", 100, || {
        assert!(ml_dsa::verify(&dsa_pub, &msg, &sig));
    });

    let recipient_pub = RecipientPublicKey::MlKem768(kem_pub);
    let recipient_sec = RecipientSecretKey::MlKem768(kem_sec);
    let payload = [0x55u8; 4096];
    let opts = EncryptOptions::default();
    bench("Hybrid encrypt (4 KiB)", 200, || {
        let _ = hybrid::encrypt(&recipient_pub, &payload, &opts).unwrap();
    });
    let env = hybrid::encrypt(&recipient_pub, &payload, &opts).unwrap();
    bench("Hybrid decrypt (4 KiB)", 200, || {
        let _ = hybrid::decrypt(&recipient_sec, &env, &[]).unwrap();
    });
}
