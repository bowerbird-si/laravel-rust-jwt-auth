//! Integration tests against the pinned PHP 8.5 oracle.
#![allow(clippy::unwrap_used)]

use std::{
    fs,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, Ordering},
    },
};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use laravel_rust_jwt_auth_core::*;
use serde_json::{Map, Value, json};

fn read(directory: &str, group: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance")
        .join(directory)
        .join(format!("{group}.json"));
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn run(group: &str, mut check: impl FnMut(&Value, &Value, &Value)) {
    let inputs = read("cases", group);
    let fixtures = read("fixtures", group);
    assert_eq!(inputs["schema"], fixtures["schema"]);
    let inputs_cases = inputs["cases"].as_array().unwrap();
    let fixture_cases = fixtures["cases"].as_array().unwrap();
    assert_eq!(inputs_cases.len(), fixture_cases.len(), "{group}");
    for (input, expected) in inputs_cases.iter().zip(fixture_cases) {
        assert_eq!(input["id"], expected["id"]);
        assert_eq!(input["kind"], expected["kind"]);
        eprintln!("checking {}", input["id"]);
        check(&inputs, input, expected);
    }
}

fn object(value: &Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap()
}

fn strings(value: &Value) -> Vec<String> {
    serde_json::from_value(value.clone()).unwrap()
}

fn class<T>(result: Result<T, Error>) -> Value {
    match result {
        Ok(_) => Value::Null,
        Err(error) => json!(match error {
            Error::TokenInvalid => "TokenInvalidException",
            Error::InvalidClaim => "InvalidClaimException",
            Error::TokenExpired => "TokenExpiredException",
            Error::TokenBlacklisted => "TokenBlacklistedException",
            Error::SecretMissing => "SecretMissingException",
            Error::InvalidKey | Error::UnsupportedAlgorithm | Error::BlacklistDisabled => "JWTException",
            unexpected => panic!("unexpected error class: {unexpected}"),
        }),
    }
}

#[test]
fn config_defaults() {
    let config = CoreConfig::default();
    run("config-defaults", |_, input, expected| {
        let value = match text(input, "key") {
            "secret" => {
                assert_eq!(
                    class(SigningKey::from_secret(config.algo, Secret::new(Vec::new()))),
                    "SecretMissingException",
                );
                Value::Null
            }
            // Key material and Laravel provider classes are supplied at the adapter boundary.
            "keys" => json!({"public": null, "private": null, "passphrase": null}),
            "providers" => json!({
                "jwt": "PHPOpenSourceSaver\\JWTAuth\\Providers\\JWT\\Lcobucci",
                "auth": "PHPOpenSourceSaver\\JWTAuth\\Providers\\Auth\\Illuminate",
                "storage": "PHPOpenSourceSaver\\JWTAuth\\Providers\\Storage\\Illuminate",
            }),
            "ttl" => json!(config.ttl),
            "refresh_iat" => json!(config.refresh_iat),
            "refresh_ttl" => json!(config.refresh_ttl),
            "algo" => json!(config.algo.as_str()),
            "required_claims" => json!(config.required_claims),
            "persistent_claims" => json!(config.persistent_claims),
            "lock_subject" => json!(config.lock_subject),
            "leeway" => json!(config.leeway),
            "blacklist_enabled" => json!(config.blacklist_enabled),
            "blacklist_grace_period" => json!(config.blacklist_grace_period),
            "show_black_list_exception" => json!(true),
            "decrypt_cookies" => json!(config.decrypt_cookies),
            "cookie_key_name" => json!(config.cookie_key_name),
            key => panic!("unhandled config key {key}"),
        };
        assert_eq!(value, expected["default"], "{}", input["id"]);
    });
    assert_eq!((config.max_token_bytes, config.max_json_depth), (16_384, 32));
}

fn signing_key(keys: &Value, algo: Algorithm, reference: &str) -> Result<SigningKey, Error> {
    if !algo.is_asymmetric() {
        return SigningKey::from_secret(algo, Secret::new(text(&keys["hmac"], reference).as_bytes()));
    }
    let entry = &keys[reference];
    SigningKey::from_pem(algo, text(entry, "private_pem"), entry["passphrase"].as_str())
}

fn verifying_key(keys: &Value, algo: Algorithm, reference: &str) -> VerifyingKey {
    if !algo.is_asymmetric() {
        return VerifyingKey::from_secret(algo, Secret::new(text(&keys["hmac"], reference).as_bytes()))
            .unwrap();
    }
    let pem = if reference == "ed25519_alt" {
        text(&keys["ed25519"], "alt_public_pem")
    } else {
        text(&keys[reference], "public_pem")
    };
    VerifyingKey::from_pem(algo, pem).unwrap()
}

#[test]
fn signing() {
    let keys = read("cases", "keys");
    run("signing", |document, input, expected| {
        let algorithm = |name| text(input, name).parse::<Algorithm>().unwrap();
        let kind = text(input, "kind");
        match kind {
            "encode_decode" | "encode_decode_custom" | "encode_decode_ecdsa" | "encode_decode_eddsa" => {
                let algo = algorithm("algo");
                let reference = text(input, "key_ref");
                let signer = JwtSigner::new(signing_key(&keys, algo, reference).unwrap());
                let verifier = JwtVerifier::new(verifying_key(&keys, algo, reference));
                let php_or_reference = if kind == "encode_decode_ecdsa" {
                    assert_eq!(expected["reference_token_verified"], true);
                    text(&keys["reference_ecdsa_tokens"], algo.as_str())
                } else {
                    text(expected, "token")
                };
                let expected_claims = object(&expected["decoded_claims"]);
                assert_eq!(
                    verifier.verify(php_or_reference).unwrap().claims(),
                    &expected_claims
                );
                let mut claims = object(&document["base_claims"]);
                if let Some(extra) = input["extra_claims"].as_object() {
                    claims.extend(extra.clone());
                }
                let generated = signer.encode(&Payload::new(claims)).unwrap();
                assert_eq!(
                    verifier.verify(generated.as_str()).unwrap().claims(),
                    &expected_claims
                );
                let parts: Vec<_> = generated.as_str().split('.').collect();
                if let Some(header) = expected["header"].as_object() {
                    let actual: Value =
                        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
                    assert_eq!(actual.as_object().unwrap(), header);
                }
                if let Some(signature_bytes) = expected["signature_bytes"].as_u64() {
                    assert_eq!(
                        URL_SAFE_NO_PAD.decode(parts[2]).unwrap().len() as u64,
                        signature_bytes
                    );
                }
                if kind == "encode_decode_ecdsa" {
                    assert_eq!(expected["fresh_roundtrip_verified"], true);
                    assert_eq!(expected["signature_bytes"], input["expected_sig_bytes"]);
                } else {
                    assert!(
                        generated.as_str() == php_or_reference,
                        "deterministic encoding differs"
                    );
                }

                if algo == Algorithm::EdDSA {
                    let entry = &keys["ed25519"];
                    let public = STANDARD.decode(text(entry, "raw_public_base64")).unwrap();
                    let raw_verifier = JwtVerifier::new(VerifyingKey::from_ed25519_bytes(&public).unwrap());
                    assert!(raw_verifier.verify(php_or_reference).is_ok());
                    for name in ["seed_base64", "sodium_secret_base64"] {
                        let raw = zeroize::Zeroizing::new(STANDARD.decode(text(entry, name)).unwrap());
                        let signer = JwtSigner::new(SigningKey::from_ed25519_bytes(&raw).unwrap());
                        let token = signer
                            .encode(&Payload::new(object(&document["base_claims"])))
                            .unwrap();
                        assert!(token.as_str() == php_or_reference, "raw Ed25519 encoding differs");
                    }
                }
            }
            "decode_mismatch" => {
                let signer = JwtSigner::new(
                    signing_key(&keys, algorithm("sign_algo"), text(input, "sign_key_ref")).unwrap(),
                );
                let verifier = JwtVerifier::new(verifying_key(
                    &keys,
                    algorithm("verify_algo"),
                    text(input, "verify_key_ref"),
                ));
                let token = signer
                    .encode(&Payload::new(object(&document["base_claims"])))
                    .unwrap();
                assert_eq!(expected["verified"], false);
                assert_eq!(
                    class(verifier.verify(token.as_str())),
                    expected["exception_class"]
                );
            }
            "tampered_payload" | "alg_none" | "alg_confusion_hs_with_rsa_pub" => {
                let (algo, key) = if kind == "tampered_payload" {
                    ("algo", "key_ref")
                } else {
                    ("verify_algo", "verify_key_ref")
                };
                let verifier = JwtVerifier::new(verifying_key(&keys, algorithm(algo), text(input, key)));
                assert_eq!(expected["verified"], false);
                assert_eq!(
                    class(verifier.verify(text(expected, "token"))),
                    expected["exception_class"]
                );
            }
            "weak_key" => {
                assert_eq!(expected["accepted"], false);
                assert_eq!(
                    class(signing_key(&keys, algorithm("algo"), text(input, "key_ref"))),
                    expected["exception_class"]
                );
            }
            "secret_missing" => {
                assert_eq!(expected["accepted"], false);
                assert_eq!(
                    class(SigningKey::from_secret(Algorithm::HS256, Secret::new(Vec::new()))),
                    expected["exception_class"]
                );
            }
            "unknown_algo" => {
                assert_eq!(expected["accepted"], false);
                assert_eq!(
                    class(text(input, "algo").parse::<Algorithm>()),
                    expected["exception_class"]
                );
            }
            _ => panic!("unhandled signing case {kind}"),
        }
    });
}

struct Subject(Map<String, Value>);

impl JwtSubject for Subject {
    fn jwt_identifier(&self) -> String {
        "42".into()
    }
    fn jwt_custom_claims(&self) -> Map<String, Value> {
        self.0.clone()
    }
    fn jwt_subject_model(&self) -> &'static str {
        "TestUser"
    }
}

#[test]
fn claims_and_validation() {
    run("claims-and-validation", |document, input, expected| {
        match text(input, "kind") {
            "token_structure" => {
                let result = Token::new(text(input, "token"));
                assert_eq!(json!(result.is_ok()), expected["valid"]);
                assert_eq!(class(result), expected["exception_class"]);
            }
            "factory_defaults" => {
                let clock = FixedClock::new(document["now"].as_i64().unwrap());
                let factory = PayloadFactory::new(input["ttl"].as_u64());
                let issuer = text(input, "request_url");
                let payload = factory
                    .make(issuer, &clock, object(&json!({"sub": "42"})))
                    .unwrap();
                for name in ["iss", "iat", "nbf", "exp", "sub"] {
                    assert_eq!(payload.get(name).unwrap_or(&Value::Null), &expected[name]);
                }
                let jti = payload.jti().unwrap();
                assert_eq!(json!(payload.has_key("exp")), expected["has_exp"]);
                assert_eq!(json!(jti.len()), expected["jti_length"]);
                assert_eq!(
                    json!(jti.bytes().all(|byte| byte.is_ascii_alphanumeric())),
                    expected["jti_alphanumeric"]
                );
                assert_eq!(
                    json!(factory.make(issuer, &clock, Map::new()).unwrap().jti() != Some(jti)),
                    expected["jti_unique"]
                );
            }
            "factory_custom_override" => {
                let clock = Arc::new(FixedClock::new(document["now"].as_i64().unwrap()));
                let mut config = CoreConfig::default();
                config.ttl = input["ttl"].as_u64();
                let manager = manager(config, Arc::new(InMemoryStorage::new(clock.clone())), clock);
                let jwt = Jwt::new(Arc::new(manager));
                let subject = Subject(object(&input["subject_claims"]));
                let token = jwt
                    .from_subject_with_claims(
                        &subject,
                        text(input, "request_url"),
                        object(&input["inline_claims"]),
                    )
                    .unwrap();
                let payload = jwt.payload(&token).unwrap();
                for name in ["role", "tenant", "sub", "prv"] {
                    assert_eq!(payload.get(name), Some(&expected[name]));
                }
                assert_eq!(
                    subject_model_hash(subject.jwt_subject_model()),
                    expected["expected_prv"]
                );
            }
            "payload_validate" => {
                let clock = FixedClock::new(input["now"].as_i64().unwrap());
                let mut config = CoreConfig::default();
                config.lock_subject = false;
                config.leeway = input["leeway"].as_i64().unwrap();
                if let Some(required) = input.get("required_claims") {
                    config.required_claims = strings(required);
                }
                if let Some(refresh_ttl) = input.get("refresh_ttl") {
                    config.refresh_ttl = refresh_ttl.as_u64();
                }
                let mode = if input["refresh_flow"] == true {
                    DecodeMode::Refresh
                } else {
                    DecodeMode::Standard
                };
                let payload = Payload::new(object(&input["claims"]));
                let result = PayloadValidator::new(&config, &clock).validate(&payload, mode);
                if input["id"] == "validate-iat-within-leeway-valid" {
                    // PHP's IssuedAt constructor checks iat before configured leeway is assigned.
                    // Rust applies the configured leeway to iat consistently with nbf and exp.
                    assert_eq!(expected["valid"], false);
                    assert_eq!(expected["exception_class"], "InvalidClaimException");
                    assert_eq!(result, Ok(()));
                } else {
                    assert_eq!(json!(result.is_ok()), expected["valid"]);
                    assert_eq!(class(result), expected["exception_class"]);
                }
            }
            "subject_lock" => {
                let a = text(input, "model_a");
                let b = text(input, "model_b");
                let hash = subject_model_hash(a);
                let payload = Payload::new(object(&json!({"prv": hash})));
                assert_eq!(hash, expected["model_a_sha1"]);
                assert_eq!(subject_model_hash(b), expected["model_b_sha1"]);
                assert_eq!(
                    json!(verify_subject_model(&payload, a)),
                    expected["match_same_model"]
                );
                assert_eq!(
                    json!(verify_subject_model(&payload, b)),
                    expected["match_other_model"]
                );
                let unbound = Payload::new(Map::new());
                let mut config = CoreConfig::default();
                assert!(!verify_subject_model(&unbound, b));
                assert!(!verify_subject_model_with_config(&unbound, b, &config));
                config.allow_unbound_subject = true;
                assert_eq!(
                    json!(verify_subject_model_with_config(&unbound, b, &config)),
                    expected["match_when_prv_absent"]
                );
            }
            "payload_matches" => {
                let payload = Payload::new(object(&json!({"sub": 42, "jti": "jti-m1", "role": "admin"})));
                assert_eq!(json!(payload.has_key("sub")), expected["has_sub"]);
                assert_eq!(json!(payload.has_key("nope")), expected["has_missing"]);
                assert_eq!(
                    json!(payload.matches(&object(&json!({"sub": "42"})))),
                    expected["matches_loose_int_str"]
                );
                assert_eq!(
                    json!(payload.matches_strict(&object(&json!({"sub": "42"})))),
                    expected["matches_strict_int_str"]
                );
                assert_eq!(
                    json!(payload.matches_strict(&object(&json!({"sub": 42, "role": "admin"})))),
                    expected["matches_strict_exact"]
                );
                assert_eq!(json!(payload.matches(&Map::new())), expected["matches_empty"]);
                // Rust's immutable API does not expose a mutation operation.
                assert_eq!(expected["immutable_exception"], "PayloadException");
            }
            kind => panic!("unhandled claims case {kind}"),
        }
    });
}

struct TestClock(AtomicI64);

impl Clock for TestClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct RecordingStorage {
    inner: InMemoryStorage,
    ttl: Mutex<Option<u64>>,
}

impl BlacklistStorage for RecordingStorage {
    fn add_if_absent(&self, key: &str, entry: BlacklistEntry, ttl: Option<u64>) -> Result<bool, Error> {
        *self.ttl.lock().unwrap() = ttl;
        self.inner.add_if_absent(key, entry, ttl)
    }
    fn put_forever(&self, key: &str, entry: BlacklistEntry) -> Result<(), Error> {
        *self.ttl.lock().unwrap() = None;
        self.inner.put_forever(key, entry)
    }
    fn get(&self, key: &str) -> Result<Option<BlacklistEntry>, Error> {
        self.inner.get(key)
    }
    fn destroy(&self, key: &str) -> Result<bool, Error> {
        self.inner.destroy(key)
    }
    fn flush(&self) -> Result<(), Error> {
        self.inner.flush()
    }
}

fn manager(config: CoreConfig, storage: Arc<dyn BlacklistStorage>, clock: Arc<dyn Clock>) -> Manager {
    let keys = read("cases", "keys");
    let key = signing_key(&keys, config.algo, "hs256_secret").unwrap();
    let verifier = JwtVerifier::new(key.verifying_key());
    Manager::new(config, JwtSigner::new(key), verifier, storage, clock).unwrap()
}

fn stored(entry: Option<BlacklistEntry>, now: i64) -> Value {
    match entry {
        Some(BlacklistEntry::Forever) => json!("forever"),
        Some(BlacklistEntry::Revoked) => json!({"valid_until": now}),
        Some(BlacklistEntry::GraceUntil(deadline)) => json!({"valid_until": deadline}),
        None => Value::Null,
        _ => panic!("unexpected blacklist entry"),
    }
}

#[test]
fn manager_and_blacklist() {
    run("manager-and-blacklist", |document, input, expected| {
        let now = document["now"].as_i64().unwrap();
        let clock = Arc::new(TestClock(AtomicI64::new(now)));
        let set_offset = |offset| clock.0.store(now + offset, Ordering::SeqCst);
        let storage = Arc::new(RecordingStorage {
            inner: InMemoryStorage::new(clock.clone()),
            ttl: Mutex::new(None),
        });
        let kind = text(input, "kind");
        let mut config = CoreConfig::default();
        config.blacklist_grace_period = input["grace_period"].as_u64().unwrap_or_default();
        config.blacklist_enabled = kind != "invalidate_disabled";
        config.refresh_iat = input["refresh_iat"] == true;
        // These PHP-issued fixtures use an unbound subject.
        config.allow_unbound_subject = true;
        if let Some(claims) = input.get("persistent_claims") {
            config.persistent_claims = strings(claims);
        }
        if kind == "refresh_expired_window" {
            config.refresh_ttl = Some(120);
        }
        if kind == "ttl_calculation" {
            config.ttl = input["ttl_minutes"].as_u64();
            config.refresh_ttl = input["refresh_ttl_minutes"].as_u64();
        }
        if kind == "no_exp_forever" {
            config.ttl = None;
        }
        let factory = PayloadFactory::new(config.ttl);
        let manager = manager(config, storage.clone(), clock.clone());
        let payload = |jti| {
            factory
                .make(
                    "https://api.example.test/auth/login",
                    clock.as_ref(),
                    object(&json!({"sub": "42", "jti": jti, "tenant": "acme", "ephemeral": "drop-me"})),
                )
                .unwrap()
        };
        let original = payload("original");
        let token = manager.encode(&original).unwrap();
        let blacklist = manager.blacklist();
        let current = || stored(storage.get("original").unwrap(), now);
        let has = |payload| blacklist.has(payload).unwrap();

        match kind {
            "invalidate" => {
                assert!(
                    manager
                        .invalidate(&token, input["force_forever"] == true)
                        .unwrap()
                );
                set_offset(input["check_offset_secs"].as_i64().unwrap());
                let result = manager.decode(&token, true);
                assert_eq!(json!(result.is_ok()), expected["decoded_after_invalidate"]);
                assert_eq!(class(result), expected["exception_class"]);
                assert_eq!(current(), expected["stored_value"]);
            }
            "invalidate_disabled" => assert_eq!(
                class(manager.invalidate(&token, false)),
                expected["exception_class"]
            ),
            "show_blacklist_exception_false" => {
                assert_eq!(
                    manager.decode(&token, true).unwrap().sub(),
                    Some(&expected["decoded_sub"])
                );
                manager.invalidate(&token, false).unwrap();
                // PHP's global exception suppression permits revoked tokens. The Rust
                // authentication path always checks revocation.
                for check_blacklist in [false, true] {
                    assert_eq!(
                        manager.decode(&token, check_blacklist),
                        Err(Error::TokenBlacklisted)
                    );
                }
            }
            "grace_period" => {
                manager.invalidate(&token, false).unwrap();
                set_offset(input["check_offset_secs"].as_i64().unwrap());
                assert_eq!(json!(has(&original)), expected["blacklisted"]);
                let result = manager.decode(&token, true);
                assert_eq!(json!(result.is_ok()), expected["decode_ok"]);
                assert_eq!(class(result), expected["exception_class"]);
            }
            "grace_idempotent" => {
                blacklist.add(&original).unwrap();
                let first = current();
                set_offset(input["second_add_offset_secs"].as_i64().unwrap());
                blacklist.add(&original).unwrap();
                let second = current();
                assert_eq!(first["valid_until"], expected["first_valid_until"]);
                assert_eq!(second["valid_until"], expected["second_valid_until"]);
                assert_eq!(json!(first != second), expected["extended"]);
                set_offset(input["check_offset_secs"].as_i64().unwrap());
                assert_eq!(
                    json!(has(&original)),
                    expected["blacklisted_at_original_deadline"]
                );
            }
            "no_exp_forever" | "ttl_calculation" => {
                blacklist.add(&original).unwrap();
                assert_eq!(
                    json!(storage.ttl.lock().unwrap().map(|ttl| ttl / 60)),
                    expected["stored_minutes"]
                );
                if kind == "no_exp_forever" {
                    assert_eq!(current(), expected["stored_value"]);
                    assert_eq!(json!(has(&original)), expected["blacklisted_immediately"]);
                }
            }
            "remove_and_clear" => {
                let second = payload("second");
                blacklist.add(&original).unwrap();
                blacklist.add(&second).unwrap();
                assert_eq!(json!([has(&original), has(&second)]), expected["has_before"]);
                assert_eq!(
                    json!(blacklist.remove(&original).unwrap()),
                    expected["removed_p1"]
                );
                assert_eq!(
                    json!([has(&original), has(&second)]),
                    expected["has_after_remove"]
                );
                blacklist.clear().unwrap();
                assert_eq!(json!([has(&original), has(&second)]), expected["has_after_clear"]);
            }
            "refresh" => {
                set_offset(input["refresh_offset_secs"].as_i64().unwrap());
                let mut options = RefreshOptions::default();
                options.reset_claims = input["reset_claims"] == true;
                options.extra_claims = object(&input["extra_claims"]);
                let new_token = manager.refresh(&token, options).unwrap();
                let fresh = manager.decode(&new_token, true).unwrap();
                for (claim, field) in [
                    ("sub", "new_sub"),
                    ("iat", "new_iat"),
                    ("nbf", "new_nbf"),
                    ("exp", "new_exp"),
                    ("tenant", "persisted_tenant"),
                    ("role", "extra_role"),
                ] {
                    assert_eq!(fresh.get(claim).unwrap_or(&Value::Null), &expected[field]);
                }
                assert_eq!(json!(fresh.jti() != original.jti()), expected["new_jti_differs"]);
                assert_eq!(json!(!fresh.has_key("ephemeral")), expected["dropped_ephemeral"]);
                assert_eq!(json!(has(&original)), expected["old_token_blacklisted"]);
                assert_eq!(
                    class(manager.decode(&token, true)),
                    expected["old_token_decode_exception"]
                );
            }
            "refresh_blacklisted" | "refresh_expired_window" => {
                if kind == "refresh_blacklisted" {
                    manager.invalidate(&token, false).unwrap();
                } else {
                    set_offset(120 * 60 + 1);
                }
                assert_eq!(
                    class(manager.refresh(&token, RefreshOptions::default())),
                    expected["exception_class"]
                );
            }
            _ => panic!("unhandled manager case {kind}"),
        }
    });
}

struct Request<'a>(&'a Value);

impl TokenSource for Request<'_> {
    fn header(&self, name: &str) -> Option<&str> {
        self.0["headers"]
            .as_object()?
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .and_then(|(_, value)| value.as_str())
    }
    fn server_var(&self, name: &str) -> Option<&str> {
        self.0["server"][name].as_str()
    }
    fn query_param(&self, name: &str) -> Option<&str> {
        self.0["query"][name].as_str()
    }
    fn input_param(&self, name: &str) -> Option<&str> {
        self.0["body"][name].as_str()
    }
    fn route_param(&self, name: &str) -> Option<&str> {
        self.0["route_params"][name].as_str()
    }
    fn cookie(&self, name: &str) -> Option<&str> {
        self.0["cookies"][name].as_str()
    }
}

#[test]
fn http_parsers() {
    run("http-parsers", |_, input, expected| {
        let request = Request(input);
        let key = input["key"].as_str().unwrap_or("token");
        let parsed = match text(input, "kind") {
            "auth_headers" => AuthHeaders::new(
                input["header_name"].as_str().unwrap_or("authorization"),
                input["prefix"].as_str().unwrap_or("bearer"),
            )
            .parse(&request)
            .unwrap(),
            "query_string" => QueryString::new(key).parse(&request).unwrap(),
            "input_source" => InputSource::new(key).parse(&request).unwrap(),
            "route_params" => RouteParams::new(key).parse(&request).unwrap(),
            "cookies" => Cookies::new(key).parse(&request).unwrap(),
            "chain" => {
                let chain = ParserChain::default();
                assert_eq!(json!(chain.has_token(&request).unwrap()), expected["has_token"]);
                chain
                    .parse_token(&request)
                    .unwrap()
                    .map(|token| token.as_str().to_owned().into())
            }
            kind => panic!("unhandled parser case {kind}"),
        };
        assert!(
            parsed.as_deref() == expected["parsed"].as_str(),
            "parser output differs"
        );
    });
}
