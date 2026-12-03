#![no_main]

use libfuzzer_sys::fuzz_target;
use quantumshield_pqc::ml_dsa::{MlDsa44, MlDsa65, MlDsa87, PublicKey, SecretKey, Signature};

fuzz_target!(|data: &[u8]| {
    let _ = PublicKey::<MlDsa44>::from_bytes(data);
    let _ = PublicKey::<MlDsa65>::from_bytes(data);
    let _ = PublicKey::<MlDsa87>::from_bytes(data);
    let _ = SecretKey::<MlDsa65>::from_bytes(data);
    let _ = Signature::<MlDsa65>::from_bytes(data);
});
