#![no_main]

use libfuzzer_sys::fuzz_target;
use quantumshield_pqc::ml_kem::{Ciphertext, MlKem1024, MlKem512, MlKem768, PublicKey, SecretKey};

fuzz_target!(|data: &[u8]| {
    let _ = PublicKey::<MlKem512>::from_bytes(data);
    let _ = PublicKey::<MlKem768>::from_bytes(data);
    let _ = PublicKey::<MlKem1024>::from_bytes(data);
    let _ = SecretKey::<MlKem768>::from_bytes(data);
    let _ = Ciphertext::<MlKem768>::from_bytes(data);
});
