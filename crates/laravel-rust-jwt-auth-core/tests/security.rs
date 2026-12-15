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
    config.lock_subject = false;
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
    config.leeway = MAX_LEEWAY_SECS + 1;
    assert_eq!(
        PayloadValidator::new(&config, &clock).validate(&payload, DecodeMode::Standard),
        Err(Error::InvalidConfig)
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
    config.lock_subject = false;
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

fn refresh_workers(manager: &Manager, token: &Token, force_forever: bool) -> Vec<Result<Token, Error>> {
    let barrier = Barrier::new(8);
    thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    let mut options = RefreshOptions::default();
                    options.force_forever = force_forever;
                    manager.refresh(token, options)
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
    for (jti, force_forever, expected_entry) in [
        ("old", false, BlacklistEntry::Revoked),
        ("forced", true, BlacklistEntry::Forever),
    ] {
        let original = gate_claims(jti, NOW, NOW + 3600);
        let token = manager.encode(&original).unwrap();
        let results = refresh_workers(&manager, &token, force_forever);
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
        assert_eq!(store.get(jti).unwrap(), Some(expected_entry));
    }
}

#[test]
fn concurrent_refresh_never_extends_an_existing_grace_deadline() {
    let clock = Arc::new(TestClock(AtomicI64::new(NOW)));
    let store = Arc::new(InMemoryStorage::new(clock.clone()));
    let mut config = CoreConfig::default();
    config.blacklist_grace_period = 30;
    let manager = manager(config, clock.clone(), store.clone());
    let original = claims(
        json!({"iss":"test","iat":NOW,"nbf":NOW,"exp":NOW+3600,"sub":"42","jti":"old","prv":subject_model_hash("User")}),
    );
    let token = manager.encode(&original).unwrap();
    manager.refresh(&token, RefreshOptions::default()).unwrap();
    clock.0.store(NOW + 20, Ordering::SeqCst);
    assert!(refresh_workers(&manager, &token, false).iter().all(Result::is_ok));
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
            json!({"iss":"test","iat":NOW,"nbf":NOW,"exp":NOW+60,"sub":"42","jti":"old","prv":subject_model_hash("User")}),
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

fn gate_claims(jti: &str, iat: i64, exp: i64) -> Payload {
    claims(json!({
        "iss": "https://api.example.test",
        "iat": iat, "nbf": iat, "exp": exp,
        "sub": "42", "jti": jti, "prv": subject_model_hash("Member"),
    }))
}

struct Model(&'static str, serde_json::Map<String, Value>);

impl JwtSubject for Model {
    fn jwt_identifier(&self) -> String {
        "42".into()
    }
    fn jwt_custom_claims(&self) -> serde_json::Map<String, Value> {
        self.1.clone()
    }
    fn jwt_subject_model(&self) -> &'static str {
        self.0
    }
}

#[test]
fn subject_issuance_guards_reserved_claims_and_model_boundaries() {
    let clock = Arc::new(FixedClock::new(NOW));
    let storage = Arc::new(InMemoryStorage::new(clock.clone()));
    let manager = Arc::new(manager(CoreConfig::default(), clock, storage));
    let jwt = Jwt::new(manager.clone());
    let subject = Model("Member", serde_json::Map::new());
    let admin = Model("Admin", serde_json::Map::new());
    assert_eq!(subject.jwt_identifier(), admin.jwt_identifier());
    let issuer = "https://api.example.test/login?tracking=private#fragment";
    let token = jwt.from_subject(&subject, issuer).unwrap();
    let payload = jwt.payload(&token).unwrap();
    assert_eq!(payload.iss(), Some("https://api.example.test/login"));
    assert!(jwt.check(&token));
    assert_eq!(jwt.check_or_fail(&token), Ok(payload.clone()));
    assert!(jwt.check_subject_model(&payload, subject.jwt_subject_model()));
    assert!(!jwt.check_subject_model(&payload, admin.jwt_subject_model()));

    for name in ["sub", "prv", "exp", "iat", "nbf", "jti", "iss"] {
        let custom = serde_json::Map::from_iter([(name.into(), json!("overridden"))]);
        let bad_subject = Model("Member", custom.clone());
        assert_eq!(
            jwt.from_subject(&bad_subject, issuer),
            Err(Error::InvalidClaim),
            "{name}"
        );
        assert_eq!(
            jwt.from_subject_with_claims(&subject, issuer, custom),
            Err(Error::InvalidClaim),
            "{name}"
        );
    }

    for malformed in [None, Some(Value::Null), Some(json!(42)), Some(json!(""))] {
        let mut unbound = payload.claims().clone();
        unbound.remove("prv");
        if let Some(value) = malformed {
            unbound.insert("prv".into(), value);
        }
        let unbound = manager.encode(&Payload::new(unbound)).unwrap();
        assert_eq!(
            manager.refresh(&unbound, RefreshOptions::default()),
            Err(Error::TokenInvalid)
        );
    }

    let mut unlocked = CoreConfig::default();
    unlocked.lock_subject = false;
    assert!(!verify_subject_model_with_config(&payload, "Admin", &unlocked));
    assert!(verify_subject_model_with_config(&payload, "Member", &unlocked));
}

#[test]
fn revocation_allows_either_time_window_and_refresh_enforces_nbf() {
    let clock = Arc::new(FixedClock::new(NOW));
    let storage = Arc::new(InMemoryStorage::new(clock.clone()));
    let mut config = CoreConfig::default();
    config.refresh_ttl = Some(2);
    config.leeway = 5;
    let manager = manager(config, clock, storage.clone());

    for (jti, force) in [("expired", false), ("expired-forever", true)] {
        let original = gate_claims(jti, NOW - 60, NOW - 15);
        let token = manager.encode(&original).unwrap();
        assert_eq!(manager.decode(&token, true), Err(Error::TokenExpired));
        assert_eq!(manager.invalidate(&token, force), Ok(true));
        assert_eq!(
            manager.refresh(&token, RefreshOptions::default()),
            Err(Error::TokenBlacklisted)
        );
        assert_eq!(
            storage.get(jti).unwrap(),
            Some(if force {
                BlacklistEntry::Forever
            } else {
                BlacklistEntry::Revoked
            })
        );
    }

    let accessible = manager
        .encode(&gate_claims("access", NOW - 300, NOW + 60))
        .unwrap();
    assert!(manager.decode(&accessible, true).is_ok());
    assert_eq!(
        manager.refresh(&accessible, RefreshOptions::default()),
        Err(Error::TokenExpired)
    );
    assert_eq!(manager.invalidate(&accessible, false), Ok(true));
    assert_eq!(manager.decode(&accessible, true), Err(Error::TokenBlacklisted));

    let stale = manager
        .encode(&gate_claims("stale", NOW - 300, NOW - 30))
        .unwrap();
    assert_eq!(manager.invalidate(&stale, false), Err(Error::TokenExpired));

    let mut future = gate_claims("future", NOW, NOW + 60).claims().clone();
    future.insert("nbf".into(), (NOW + 6).into());
    let token = manager.encode(&Payload::new(future)).unwrap();
    assert_eq!(
        manager.refresh(&token, RefreshOptions::default()),
        Err(Error::TokenInvalid)
    );
}

#[test]
fn zero_grace_revocation_is_immediate_for_a_behind_worker() {
    let ahead = Arc::new(FixedClock::new(NOW));
    let behind = Arc::new(FixedClock::new(NOW - 5));
    let shared = Arc::new(InMemoryStorage::new(ahead.clone()));
    let writer = manager(CoreConfig::default(), ahead, shared.clone());
    let reader = manager(CoreConfig::default(), behind, shared.clone());

    for (jti, refresh, force_forever) in [
        ("logout", false, false),
        ("refresh", true, false),
        ("permanent", true, true),
    ] {
        let token = writer.encode(&gate_claims(jti, NOW - 60, NOW + 60)).unwrap();
        assert!(reader.decode(&token, true).is_ok());
        if refresh {
            let mut options = RefreshOptions::default();
            options.force_forever = force_forever;
            writer.refresh(&token, options).unwrap();
        } else {
            writer.invalidate(&token, false).unwrap();
        }
        assert_eq!(reader.decode(&token, true), Err(Error::TokenBlacklisted));
        assert_eq!(
            reader.refresh(&token, RefreshOptions::default()),
            Err(Error::TokenBlacklisted)
        );
    }
    assert_eq!(shared.get("permanent").unwrap(), Some(BlacklistEntry::Forever));
}

#[test]
fn validates_issuer_audiences_and_registered_identifiers_on_decode_and_refresh() {
    let clock = FixedClock::new(NOW);
    let mut config = CoreConfig::default();
    config.expected_issuer = Some("https://api.example.test".into());
    config.expected_audiences = vec!["account-api".into(), "mobile-api".into()];
    let validator = PayloadValidator::new(&config, &clock);
    let base = gate_claims("valid", NOW, NOW + 60);
    for mode in [DecodeMode::Standard, DecodeMode::Refresh] {
        for aud in [json!("account-api"), json!(["other", "mobile-api"])] {
            let mut body = base.claims().clone();
            body.insert("aud".into(), aud);
            assert_eq!(validator.validate(&Payload::new(body.clone()), mode), Ok(()));
            for (name, value) in [
                ("iss", json!("https://other.example.test")),
                ("iss", json!(1)),
                ("aud", json!("elsewhere")),
                ("aud", json!("")),
                ("aud", json!([])),
                ("aud", json!(["account-api", ""])),
                ("aud", json!(["account-api", 42])),
                ("sub", Value::Null),
                ("sub", json!("")),
                ("jti", Value::Null),
                ("jti", json!("")),
            ] {
                let mut malformed = body.clone();
                malformed.insert(name.into(), value);
                assert_eq!(
                    validator.validate(&Payload::new(malformed), mode),
                    Err(Error::TokenInvalid),
                    "{name}"
                );
            }
            body.remove("iss");
            assert_eq!(
                validator.validate(&Payload::new(body), mode),
                Err(Error::TokenInvalid)
            );
        }
        assert_eq!(validator.validate(&base, mode), Err(Error::TokenInvalid));
    }
    let mut body = base.claims().clone();
    body.insert("aud".into(), json!("account-api"));
    assert_eq!(
        PayloadValidator::new(&CoreConfig::default(), &clock)
            .validate(&Payload::new(body.clone()), DecodeMode::Standard),
        Err(Error::TokenInvalid)
    );
    body.insert("sub".into(), json!(42));
    assert_eq!(
        validator.validate(&Payload::new(body.clone()), DecodeMode::Standard),
        Ok(())
    );

    let clock = Arc::new(clock);
    let storage = Arc::new(InMemoryStorage::new(clock.clone()));
    let manager = manager(config, clock, storage);
    let token = manager.encode(&Payload::new(body)).unwrap();
    let mut options = RefreshOptions::default();
    options.extra_claims.insert("aud".into(), Value::Null);
    assert_eq!(manager.refresh(&token, options), Err(Error::InvalidClaim));
    let mut options = RefreshOptions::default();
    options.reset_claims = true;
    let renewed = manager.refresh(&token, options).unwrap();
    assert_eq!(
        manager.decode(&renewed, true).unwrap().aud(),
        Some(&json!("account-api"))
    );
}

#[test]
fn enforces_maximum_operational_leeway() {
    let clock = Arc::new(FixedClock::new(NOW));
    let storage = Arc::new(InMemoryStorage::new(clock.clone()));
    let mut config = CoreConfig::default();
    let claims = gate_claims("valid", NOW, NOW + 60);
    config.leeway = MAX_LEEWAY_SECS;
    assert_eq!(
        PayloadValidator::new(&config, clock.as_ref()).validate(&claims, DecodeMode::Standard),
        Ok(())
    );
    config.leeway += 1;
    assert_eq!(
        PayloadValidator::new(&config, clock.as_ref()).validate(&claims, DecodeMode::Standard),
        Err(Error::InvalidConfig)
    );
    let key = key();
    let verifier = JwtVerifier::new(key.verifying_key());
    assert!(matches!(
        Manager::new(config, JwtSigner::new(key), verifier, storage, clock),
        Err(Error::InvalidConfig)
    ));
}

#[test]
fn decode_check_and_refresh_enforce_prv_presence_and_shape() {
    let clock = Arc::new(FixedClock::new(NOW));
    let storage = Arc::new(InMemoryStorage::new(clock.clone()));
    let strict_mgr = manager(CoreConfig::default(), clock.clone(), storage.clone());
    let unbound = claims(json!({"iss":"test","iat":NOW,"nbf":NOW,"exp":NOW + 60,"sub":"42","jti":"unbound"}));
    let unbound_tok = strict_mgr.encode(&unbound).unwrap();
    assert_eq!(strict_mgr.decode(&unbound_tok, true), Err(Error::TokenInvalid));
    assert_eq!(
        strict_mgr.refresh(&unbound_tok, RefreshOptions::default()),
        Err(Error::TokenInvalid)
    );
    let jwt_strict = laravel_rust_jwt_auth_core::Jwt::new(Arc::new(strict_mgr));
    assert!(!jwt_strict.check(&unbound_tok));

    for (lock_subject, allow_unbound) in [(false, false), (true, true)] {
        let mut cfg = CoreConfig::default();
        cfg.lock_subject = lock_subject;
        cfg.allow_unbound_subject = allow_unbound;
        let mgr = manager(cfg, clock.clone(), storage.clone());
        for bad_prv in [Value::Null, json!(""), json!(123), json!([])] {
            let malformed = claims(json!({
                "iss":"test","iat":NOW,"nbf":NOW,"exp":NOW + 60,"sub":"42","jti":"bad-prv","prv":bad_prv
            }));
            let tok = mgr.encode(&malformed).unwrap();
            assert_eq!(mgr.decode(&tok, true), Err(Error::TokenInvalid));
            assert_eq!(
                mgr.refresh(&tok, RefreshOptions::default()),
                Err(Error::TokenInvalid)
            );
        }
    }
}

#[test]
fn retention_ttl_covers_lagging_verifier_through_cache_expiry() {
    let leeway = 120;
    let ahead = Arc::new(FixedClock::new(NOW));
    let behind = Arc::new(FixedClock::new(NOW - leeway));
    let shared = Arc::new(InMemoryStorage::new(ahead.clone()));
    let mut cfg = CoreConfig::default();
    cfg.leeway = leeway;
    cfg.ttl = Some(1);
    cfg.refresh_ttl = Some(1);
    let writer = manager(cfg.clone(), ahead.clone(), shared.clone());
    let reader = manager(cfg, behind.clone(), shared);
    let tok = writer.encode(&gate_claims("skew-ttl", NOW, NOW + 60)).unwrap();
    writer.invalidate(&tok, false).unwrap();

    // Advance writer clock to exp + leeway + 120: a verifier lagging by `leeway` is at exp + 120
    // (still within its own leeway window for exp=NOW+60 + leeway=120 = NOW+180) and must still
    // observe the blacklist entry before cache expiry.
    ahead.set(NOW + 60 + 2 * leeway);
    behind.set(NOW + 60 + leeway);
    assert_eq!(reader.decode(&tok, true), Err(Error::TokenBlacklisted));
    assert_eq!(
        reader.refresh(&tok, RefreshOptions::default()),
        Err(Error::TokenBlacklisted)
    );
}
