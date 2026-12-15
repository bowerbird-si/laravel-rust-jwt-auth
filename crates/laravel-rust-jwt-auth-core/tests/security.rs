//! Regression tests for the core threat model.
#![allow(clippy::unwrap_used)]

use std::{
    sync::{
        Arc, Barrier,
        atomic::{AtomicI64, Ordering},
    },
    thread,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use laravel_rust_jwt_auth_core::*;
use serde_json::{Value, json};
use sha2::Sha256;

const NOW: i64 = 1_700_000_000;
const SECRET: &[u8] = &[b'x'; 64];
const ENCODING: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn keys() -> Value {
    serde_json::from_str(include_str!("../../../conformance/cases/keys.json")).unwrap()
}

fn claims(value: Value) -> Payload {
    Payload::new(value.as_object().unwrap().clone())
}

fn key() -> SigningKey {
    SigningKey::from_secret(Algorithm::HS256, Secret::new(SECRET)).unwrap()
}

fn verifier() -> JwtVerifier {
    JwtVerifier::new(key().verifying_key())
}

fn hmac_token(header: &str, payload: &str, secret: &[u8]) -> String {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(payload)
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
    mac.update(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

#[test]
fn rejects_algorithm_confusion() {
    let verifier_hs = verifier();
    for header in [
        r#"{"alg":"none"}"#,
        r#"{"alg":"NONE"}"#,
        r#"{"alg":"None"}"#,
        r#"{"alg":"RS256"}"#,
        r#"{"alg":"HS384"}"#,
        r#"{"typ":"JWT"}"#,
        r#"{"alg":null}"#,
        r#"{"alg":"HS256","crit":["extension"]}"#,
        r#"{"alg":"HS256","b64":false}"#,
    ] {
        assert_eq!(
            verifier_hs.verify(&hmac_token(header, "{}", SECRET)),
            Err(Error::TokenInvalid)
        );
    }

    let keys = keys();
    let rsa_public = keys["rsa2048"]["public_pem"].as_str().unwrap();
    let verifier_rsa = JwtVerifier::new(VerifyingKey::from_pem(Algorithm::RS256, rsa_public).unwrap());
    let forged = hmac_token(r#"{"alg":"HS256"}"#, "{}", rsa_public.as_bytes());
    assert_eq!(verifier_rsa.verify(&forged), Err(Error::TokenInvalid));
    assert!(matches!(
        VerifyingKey::from_secret(Algorithm::HS256, Secret::new(rsa_public.as_bytes())),
        Err(Error::InvalidKey)
    ));
    assert!(matches!(
        VerifyingKey::from_secret(Algorithm::RS256, Secret::new(SECRET)),
        Err(Error::InvalidKey)
    ));
    let rsa_signer = JwtSigner::new(
        SigningKey::from_pem(
            Algorithm::RS256,
            keys["rsa2048"]["private_pem"].as_str().unwrap(),
            None,
        )
        .unwrap(),
    );
    let rsa_token = rsa_signer.encode(&claims(json!({}))).unwrap();
    assert_eq!(verifier_hs.verify(rsa_token.as_str()), Err(Error::TokenInvalid));

    let p384 = keys["ec_p384"]["public_pem"].as_str().unwrap();
    assert!(matches!(
        VerifyingKey::from_pem(Algorithm::ES256, p384),
        Err(Error::InvalidKey)
    ));
    let verifier_p384 = JwtVerifier::new(VerifyingKey::from_pem(Algorithm::ES384, p384).unwrap());
    assert_eq!(
        verifier_p384.verify(keys["reference_ecdsa_tokens"]["ES256"].as_str().unwrap()),
        Err(Error::TokenInvalid)
    );
}

#[test]
fn requires_valid_key_ids_and_exact_algorithm() {
    let mut ring = Keyring::new();
    ring.insert("key-1", key().verifying_key()).unwrap();
    ring.insert(
        "different-alg",
        VerifyingKey::from_secret(Algorithm::HS384, Secret::new(SECRET)).unwrap(),
    )
    .unwrap();
    let verifier = JwtVerifier::with_resolver(Algorithm::HS256, Arc::new(ring));
    let signer = JwtSigner::new(key()).with_key_id("key-1").unwrap();
    let token = signer.encode(&claims(json!({}))).unwrap();
    assert!(verifier.verify(token.as_str()).is_ok());

    let long = "x".repeat(257);
    for kid in [
        Some(""),
        Some("../key-1"),
        Some("a\\key-1"),
        Some("key-1\0"),
        Some("key-1\n"),
        Some("é"),
        Some(&long),
        Some("KEY-1"),
        Some("key-2"),
        Some("different-alg"),
        None,
    ] {
        let header = kid.map_or_else(
            || json!({"alg": "HS256"}),
            |kid| json!({"alg": "HS256", "kid": kid}),
        );
        let token = hmac_token(&header.to_string(), "{}", SECRET);
        assert_eq!(verifier.verify(&token), Err(Error::TokenInvalid));
    }
}

#[test]
fn rejects_duplicate_keys_at_any_depth() {
    let verifier = verifier();
    let duplicate_cases = [
        (r#"{"alg":"HS384","alg":"HS256"}"#, "{}"),
        (r#"{"alg":"HS256","\u0061lg":"HS256"}"#, "{}"),
        (r#"{"alg":"HS256","ext":{"key":0,"key":1}}"#, "{}"),
        (r#"{"alg":"HS256"}"#, r#"{"sub":"a","sub":"b"}"#),
        (r#"{"alg":"HS256"}"#, r#"{"a":[{"b":true,"\u0062":false}]}"#),
        (r#"{"alg":"HS256"}"#, r#"{"a":0}{}"#),
        (r#"{"alg":"HS256"}"#, "[]"),
    ];
    for (header, payload) in duplicate_cases {
        assert_eq!(
            verifier.verify(&hmac_token(header, payload, SECRET)),
            Err(Error::TokenInvalid)
        );
    }
}

#[test]
fn enforces_token_size_depth_and_canonical_segments() {
    let header = r#"{"alg":"HS256"}"#;
    let token = hmac_token(header, "{}", SECRET);
    assert!(verifier().with_limits(token.len(), 1).verify(&token).is_ok());
    assert_eq!(
        verifier().with_limits(token.len() - 1, 1).verify(&token),
        Err(Error::TokenInvalid)
    );
    assert_eq!(verifier().verify(&"a".repeat(16_385)), Err(Error::TokenInvalid));
    let nested = |count| format!(r#"{{"nested":{}0{}}}"#, "[".repeat(count), "]".repeat(count));
    assert!(
        verifier()
            .verify(&hmac_token(header, &nested(31), SECRET))
            .is_ok()
    );
    assert_eq!(
        verifier().verify(&hmac_token(header, &nested(32), SECRET)),
        Err(Error::TokenInvalid)
    );
    let nested_header = format!(
        r#"{{"alg":"HS256","nested":{}0{}}}"#,
        "[".repeat(32),
        "]".repeat(32)
    );
    assert_eq!(
        verifier().verify(&hmac_token(&nested_header, "{}", SECRET)),
        Err(Error::TokenInvalid)
    );

    let mut invalid = token.clone();
    invalid.push('=');
    assert_eq!(verifier().verify(&invalid), Err(Error::TokenInvalid));
    let mut invalid = token;
    let last = invalid.pop().unwrap() as u8;
    let index = ENCODING.iter().position(|byte| *byte == last).unwrap();
    invalid.push(char::from(ENCODING[index + 1]));
    assert_eq!(verifier().verify(&invalid), Err(Error::TokenInvalid));
    for malformed in [
        "a.b.c.",
        ".a.b.c",
        "a..c",
        " a.b.c",
        "a.b.\tc",
        "a.b.c\u{a0}",
        "a.b.c\0",
        "a+.b.c",
    ] {
        assert!(matches!(Token::new(malformed), Err(Error::TokenInvalid)));
    }
}

#[test]
fn rejects_timestamp_type_errors_and_overflow() {
    let mut config = CoreConfig::default();
    config.leeway = 1;
    let clock = FixedClock::new(NOW);
    for claim in ["exp", "nbf", "iat"] {
        for value in [
            json!("1700000000"),
            json!(1.0),
            json!(false),
            Value::Null,
            json!([]),
            json!(u64::MAX),
        ] {
            let payload =
                claims(json!({"iss":"test","iat":NOW,"nbf":NOW,"exp":NOW,"sub":"42","jti":"id",claim:value}));
            for mode in [DecodeMode::Standard, DecodeMode::Refresh] {
                assert_eq!(
                    PayloadValidator::new(&config, &clock).validate(&payload, mode),
                    Err(Error::InvalidClaim)
                );
            }
        }
        let limit = if claim == "exp" { i64::MAX } else { i64::MIN };
        let payload =
            claims(json!({"iss":"test","iat":NOW,"nbf":NOW,"exp":NOW,"sub":"42","jti":"id",claim:limit}));
        assert_eq!(
            PayloadValidator::new(&config, &clock).validate(&payload, DecodeMode::Standard),
            Err(Error::TokenInvalid)
        );
    }

    let payload = claims(json!({"iss":"test","iat":NOW,"nbf":NOW,"exp":NOW,"sub":"42","jti":"id"}));
    config.leeway = i64::MAX;
    assert_eq!(
        PayloadValidator::new(&config, &clock).validate(&payload, DecodeMode::Standard),
        Err(Error::TokenInvalid)
    );
    config.leeway = 0;
    config.refresh_ttl = Some(u64::MAX);
    assert_eq!(
        PayloadValidator::new(&config, &clock).validate(&payload, DecodeMode::Refresh),
        Err(Error::InvalidConfig)
    );

    config.refresh_ttl = Some(60);
    let extreme = i64::MAX - 10;
    let clock = FixedClock::new(extreme);
    let payload =
        claims(json!({"iss":"test","iat":extreme,"nbf":extreme,"exp":extreme,"sub":"42","jti":"id"}));
    assert_eq!(
        PayloadValidator::new(&config, &clock).validate(&payload, DecodeMode::Refresh),
        Err(Error::TokenInvalid)
    );
}

#[test]
fn refresh_applies_leeway_at_the_exact_boundary() {
    let payload = claims(json!({"iss":"test","iat":NOW,"nbf":NOW,"exp":NOW,"sub":"42","jti":"id"}));
    let mut config = CoreConfig::default();
    config.refresh_ttl = Some(1);
    config.leeway = 5;
    let boundary = FixedClock::new(NOW + 65);
    let after_boundary = FixedClock::new(NOW + 66);
    assert_eq!(
        PayloadValidator::new(&config, &boundary).validate(&payload, DecodeMode::Refresh),
        Ok(())
    );
    assert_eq!(
        PayloadValidator::new(&config, &after_boundary).validate(&payload, DecodeMode::Refresh),
        Err(Error::TokenExpired)
    );
}

struct TestClock(AtomicI64);

impl Clock for TestClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn manager(config: CoreConfig, clock: Arc<dyn Clock>, storage: Arc<dyn BlacklistStorage>) -> Manager {
    let key = key();
    let verifier = JwtVerifier::new(key.verifying_key());
    Manager::new(config, JwtSigner::new(key), verifier, storage, clock).unwrap()
}

fn refresh_workers(manager: &Manager, token: &Token) -> Vec<Result<Token, Error>> {
    let barrier = Barrier::new(8);
    thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    manager.refresh(token, RefreshOptions::default())
                })
            })
            .collect();
        workers.into_iter().map(|worker| worker.join().unwrap()).collect()
    })
}

#[test]
fn concurrent_refresh_with_zero_grace_issues_one_replacement() {
    let clock = Arc::new(FixedClock::new(NOW));
    let store = Arc::new(InMemoryStorage::new(clock.clone()));
    let manager = manager(CoreConfig::default(), clock, store.clone());
    let original = claims(json!({"iss":"test","iat":NOW,"nbf":NOW,"exp":NOW+3600,"sub":"42","jti":"old"}));
    let token = manager.encode(&original).unwrap();
    let results = refresh_workers(&manager, &token);
    let mut successes = 0;
    for result in results {
        match result {
            Ok(replacement) => {
                successes += 1;
                let decoded = manager.decode(&replacement, true).unwrap();
                assert_ne!(decoded.jti(), original.jti());
            }
            Err(error) => assert_eq!(error, Error::TokenBlacklisted),
        }
    }
    assert_eq!(successes, 1);
    assert_eq!(store.get("old").unwrap(), Some(BlacklistEntry::GraceUntil(NOW)));
}

#[test]
fn concurrent_refresh_never_extends_an_existing_grace_deadline() {
    let clock = Arc::new(TestClock(AtomicI64::new(NOW)));
    let store = Arc::new(InMemoryStorage::new(clock.clone()));
    let mut config = CoreConfig::default();
    config.blacklist_grace_period = 30;
    let manager = manager(config, clock.clone(), store.clone());
    let original = claims(json!({"iss":"test","iat":NOW,"nbf":NOW,"exp":NOW+3600,"sub":"42","jti":"old"}));
    let token = manager.encode(&original).unwrap();
    manager.refresh(&token, RefreshOptions::default()).unwrap();
    clock.0.store(NOW + 20, Ordering::SeqCst);
    assert!(refresh_workers(&manager, &token).iter().all(Result::is_ok));
    assert_eq!(
        store.get("old").unwrap(),
        Some(BlacklistEntry::GraceUntil(NOW + 30))
    );
    clock.0.store(NOW + 30, Ordering::SeqCst);
    assert_eq!(
        manager.refresh(&token, RefreshOptions::default()),
        Err(Error::TokenBlacklisted)
    );
    assert_eq!(manager.decode(&token, true), Err(Error::TokenBlacklisted));
    assert!(manager.invalidate(&token, true).unwrap());
    assert_eq!(store.get("old").unwrap(), Some(BlacklistEntry::Forever));
}

#[test]
fn unlimited_refresh_keeps_revocation_and_expired_storage_is_reusable() {
    let clock = Arc::new(TestClock(AtomicI64::new(NOW)));
    let store = Arc::new(InMemoryStorage::new(clock.clone()));
    let mut config = CoreConfig::default();
    config.refresh_ttl = None;
    let manager = manager(config, clock.clone(), store.clone());
    let token = manager
        .encode(&claims(
            json!({"iss":"test","iat":NOW,"nbf":NOW,"exp":NOW+60,"sub":"42","jti":"old"}),
        ))
        .unwrap();
    manager.invalidate(&token, false).unwrap();
    assert!(
        store
            .add_if_absent("temp", BlacklistEntry::GraceUntil(NOW), Some(1))
            .unwrap()
    );
    clock.0.store(NOW + 365 * 86_400, Ordering::SeqCst);
    assert_eq!(manager.decode_for_refresh(&token), Err(Error::TokenBlacklisted));
    assert_eq!(store.get("temp").unwrap(), None);
    assert!(
        store
            .add_if_absent("temp", BlacklistEntry::Forever, None)
            .unwrap()
    );
}

#[test]
fn refresh_preserves_binding_and_regenerates_time_claims_and_id() {
    let clock = Arc::new(FixedClock::new(NOW));
    let manager = manager(
        CoreConfig::default(),
        clock.clone(),
        Arc::new(InMemoryStorage::new(clock)),
    );
    let original = claims(
        json!({"iss":"test","iat":NOW-30,"nbf":NOW-30,"exp":NOW,"sub":"42","jti":"old","prv":subject_model_hash("User"),"role":"user"}),
    );
    let token = manager.encode(&original).unwrap();
    let mut options = RefreshOptions::default();
    options.extra_claims =
        json!({"sub":"99","prv":"override","nbf":0,"exp":0,"iat":0,"jti":"old","role":"editor"})
            .as_object()
            .unwrap()
            .clone();
    let renewed = manager.refresh(&token, options).unwrap();
    let payload = manager.decode(&renewed, true).unwrap();
    assert_eq!(payload.sub(), original.sub());
    assert_eq!(payload.prv(), original.prv());
    assert_eq!(payload.iat(), original.iat());
    assert_eq!(payload.nbf(), Some(NOW));
    assert_eq!(payload.exp(), Some(NOW + 3600));
    assert_ne!(payload.jti(), original.jti());
    assert_eq!(payload.get("role"), Some(&json!("editor")));
    assert!(!verify_subject_model(&claims(json!({"prv":null})), "User"));
}

#[test]
fn enforces_secret_and_rsa_limits() {
    for (algorithm, size) in [
        (Algorithm::HS256, 32),
        (Algorithm::HS384, 48),
        (Algorithm::HS512, 64),
    ] {
        assert!(SigningKey::from_secret(algorithm, Secret::new(vec![b'x'; size])).is_ok());
        assert!(matches!(
            SigningKey::from_secret(algorithm, Secret::new(vec![b'x'; size - 1])),
            Err(Error::InvalidKey)
        ));
        assert!(matches!(
            VerifyingKey::from_secret(algorithm, Secret::new(vec![b'x'; size - 1])),
            Err(Error::InvalidKey)
        ));
    }
    let keys = keys();
    assert!(matches!(
        SigningKey::from_pem(
            Algorithm::RS256,
            keys["rsa1024_weak"]["private_pem"].as_str().unwrap(),
            None
        ),
        Err(Error::InvalidKey)
    ));
    assert!(matches!(
        VerifyingKey::from_pem(
            Algorithm::RS256,
            keys["rsa1024_weak"]["public_pem"].as_str().unwrap()
        ),
        Err(Error::InvalidKey)
    ));
    for bits in [1024, 8193] {
        assert!(matches!(generate_rsa_keypair(bits, None), Err(Error::InvalidKey)));
    }
    assert!(matches!(generate_secret(31), Err(Error::InvalidKey)));
}

#[test]
fn debug_and_errors_redact_sensitive_data() {
    const CANARY: &str = "synthetic-private-material-never-log-this";
    let secret = Secret::new(CANARY.as_bytes());
    let key = SigningKey::from_secret(Algorithm::HS256, secret.clone()).unwrap();
    let verifier = key.verifying_key();
    let token = Token::new("token-segment.payload.signature").unwrap();
    let mut config = CoreConfig::default();
    config.cookie_key_name = CANARY.into();
    let mut options = RefreshOptions::default();
    options.extra_claims.insert("claim".into(), CANARY.into());
    let error = SigningKey::from_pem(Algorithm::RS256, CANARY, Some(CANARY)).unwrap_err();
    for output in [
        format!("{secret:?}"),
        format!("{key:?}"),
        format!("{verifier:?}"),
        format!("{token:?}"),
        format!("{config:?}"),
        format!("{options:?}"),
        format!("{error:?}"),
        error.to_string(),
    ] {
        assert!(!output.contains(CANARY));
        assert!(!output.contains("token-segment"));
        assert!(!output.contains("signature"));
    }
}

#[test]
fn generated_keypairs_roundtrip_including_encrypted_pkcs8() {
    let payload = claims(json!({"sub":"42"}));
    let verify = |algo, pair: GeneratedKeyPair, passphrase| {
        let signer = JwtSigner::new(SigningKey::from_pem(algo, pair.private_pem(), passphrase).unwrap());
        let verifier = JwtVerifier::new(VerifyingKey::from_pem(algo, pair.public_pem()).unwrap());
        let token = signer.encode(&payload).unwrap();
        assert_eq!(verifier.verify(token.as_str()).unwrap(), payload);
        if passphrase.is_some() {
            assert!(matches!(
                SigningKey::from_pem(algo, pair.private_pem(), Some("wrong passphrase")),
                Err(Error::InvalidKey)
            ));
        }
        assert!(!format!("{pair:?}").contains("PRIVATE KEY"));
    };
    verify(Algorithm::RS256, generate_rsa_keypair(2048, None).unwrap(), None);
    for (curve, algo) in [
        (EcCurve::P256, Algorithm::ES256),
        (EcCurve::P384, Algorithm::ES384),
        (EcCurve::P521, Algorithm::ES512),
    ] {
        verify(algo, generate_ec_keypair(curve, None).unwrap(), None);
    }
    let passphrase = Some("synthetic passphrase for PKCS8 regression");
    verify(
        Algorithm::EdDSA,
        generate_ed25519_keypair(passphrase).unwrap(),
        passphrase,
    );
}

#[test]
fn accepts_pkcs1_and_sec1_private_keys_and_pkcs1_public_keys() {
    use pkcs8::{DecodePrivateKey, LineEnding};
    use rsa::pkcs1::{EncodeRsaPrivateKey, EncodeRsaPublicKey};

    let keys = keys();
    let rsa = rsa::PrivateKey::from_pkcs8_pem(keys["rsa2048"]["private_pem"].as_str().unwrap()).unwrap();
    let rsa_pkcs1 = rsa.to_pkcs1_pem(LineEnding::LF).unwrap();
    let public_pkcs1 = rsa.to_public_key().to_pkcs1_pem(LineEnding::LF).unwrap();
    assert!(SigningKey::from_pem(Algorithm::RS256, &rsa_pkcs1, None).is_ok());
    assert!(VerifyingKey::from_pem(Algorithm::RS256, &public_pkcs1).is_ok());

    let ec = p256::SecretKey::from_pkcs8_pem(keys["ec_p256"]["private_pem"].as_str().unwrap()).unwrap();
    let sec1 = ec.to_sec1_pem(LineEnding::LF).unwrap();
    assert!(SigningKey::from_pem(Algorithm::ES256, &sec1, None).is_ok());
    assert!(matches!(
        SigningKey::from_pem(Algorithm::ES384, &sec1, None),
        Err(Error::InvalidKey)
    ));
}

#[test]
fn rejects_header_injection_and_cookie_decryption_failures() {
    struct Request<'a>(&'a str);
    impl TokenSource for Request<'_> {
        fn header(&self, _: &str) -> Option<&str> {
            Some(self.0)
        }
        fn cookie(&self, _: &str) -> Option<&str> {
            Some("encrypted")
        }
    }

    for header in [
        "Bearer aaa.bbb.ccc\r",
        "Bearer aaa.bbb.ccc\n",
        "Bearer aaa.bbb.ccc\0",
        "Bearer aaa.bbb.ccc, Basic x\n",
    ] {
        assert_eq!(
            ParserChain::default().parse_token(&Request(header)),
            Err(Error::TokenInvalid)
        );
    }
    let mut config = CoreConfig::default();
    config.decrypt_cookies = true;
    assert!(matches!(
        ParserChain::new(&config, None),
        Err(Error::InvalidConfig)
    ));
    let request = Request("");
    let decrypt = Arc::new(|_: &str| Err(Error::InvalidKey));
    assert_eq!(
        ParserChain::new(&config, Some(decrypt))
            .unwrap()
            .parse_token(&request),
        Err(Error::TokenInvalid)
    );
    let decrypt = Arc::new(|cookie: &str| {
        assert_eq!(cookie, "encrypted");
        Ok("aaa.bbb.ccc".to_owned())
    });
    let parsed = ParserChain::new(&config, Some(decrypt))
        .unwrap()
        .parse_token(&request)
        .unwrap()
        .unwrap();
    assert!(parsed.as_str() == "aaa.bbb.ccc");
}
