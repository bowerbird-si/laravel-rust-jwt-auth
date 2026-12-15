#![no_main]

use std::sync::LazyLock;

use laravel_rust_jwt_auth_core::{Algorithm, JwtVerifier, Secret, Token, VerifyingKey};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

static VERIFIERS: LazyLock<Vec<JwtVerifier>> = LazyLock::new(|| {
    // All keys in the shared conformance file are synthetic. Only public keys are used here.
    let keys: Value = serde_json::from_str(include_str!("../../conformance/cases/keys.json"))
        .expect("valid synthetic key fixtures");
    let symmetric = [Algorithm::HS256, Algorithm::HS384, Algorithm::HS512]
        .map(|algorithm| VerifyingKey::from_secret(algorithm, Secret::new([b'f'; 64])));
    let asymmetric = [
        (Algorithm::RS256, "rsa2048"),
        (Algorithm::RS384, "rsa2048"),
        (Algorithm::RS512, "rsa2048"),
        (Algorithm::ES256, "ec_p256"),
        (Algorithm::ES384, "ec_p384"),
        (Algorithm::ES512, "ec_p521"),
        (Algorithm::EdDSA, "ed25519"),
    ]
    .map(|(algorithm, fixture)| {
        let pem = keys[fixture]["public_pem"]
            .as_str()
            .expect("synthetic public key");
        VerifyingKey::from_pem(algorithm, pem)
    });
    symmetric
        .into_iter()
        .chain(asymmetric)
        .map(|key| JwtVerifier::new(key.expect("valid synthetic verification key")))
        .collect()
});

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = std::str::from_utf8(data) {
        let _ = Token::new(value);
        for verifier in &*VERIFIERS {
            let _ = verifier.verify(value);
        }
    }
});
