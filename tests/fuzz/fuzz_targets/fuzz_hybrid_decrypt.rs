#![no_main]

use libfuzzer_sys::fuzz_target;
use quantumshield_pqc::hybrid::{self, HybridKem, RecipientSecretKey};

fuzz_target!(|data: &[u8]| {
    let sk = RecipientSecretKey::from_bytes(HybridKem::MlKem768, &[0x42u8; 64]).unwrap();
    let _ = hybrid::decrypt(&sk, data, b"fuzz-aad");
});
