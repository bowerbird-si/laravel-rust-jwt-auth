# Cookbook

Complete recipes for API login and logout, asymmetric key rotation with `kid`, encrypted cookie tokens, deterministic clock testing, and framework-free usage.

## 1. JSON API login, profile, refresh, and logout

**Goal:** Issue a token from email/password credentials, read the authenticated user and custom claims on a protected route, rotate the token, and revoke it on logout.

**Setup:** Register `JwtAuthServiceProvider::<Users>::new()` with your `UserProvider` (where `Users::User` implements both `Authenticatable` and `JwtSubject`).

```rust
use laravel::auth::{Authenticatable, Authenticated};
use laravel::container::Inject;
use laravel::http::{Json, Request, StatusCode};
use laravel_rust_jwt_auth::{
    JwtAuthenticate, JwtClaims, JwtGuard, JwtRefreshToken,
};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize, laravel::validation::Validate)]
struct LoginInput {
    email: String,
    password: String,
}

async fn login(
    guard: Inject<JwtGuard<Users>>,
    Json(input): Json<LoginInput>,
) -> (StatusCode, Json<Value>) {
    match guard.attempt(&input.email, &input.password).await {
        Ok(Some(token)) => (
            StatusCode::OK,
            Json(json!({
                "access_token": token,
                "token_type": "bearer",
                "expires_in": guard.ttl().map(|m| m * 60),
            })),
        ),
        Ok(None) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid credentials" })),
        ),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "authentication unavailable" })),
        ),
    }
}

async fn me(
    Authenticated(user): Authenticated<User>,
    request: Request,
) -> Json<Value> {
    let role = request
        .extension::<JwtClaims>()
        .and_then(|claims| claims.0.get("role"))
        .cloned()
        .unwrap_or(Value::Null);
    Json(json!({ "id": user.auth_id(), "role": role }))
}

async fn logout(
    guard: Inject<JwtGuard<Users>>,
    request: Request,
) -> StatusCode {
    match guard.logout_request(&request, true).await {
        Ok(()) => StatusCode::NO_CONTENT,
        Err(_) => StatusCode::UNAUTHORIZED,
    }
}

pub fn register_auth_routes(routes: &mut laravel::routing::Router) {
    routes.post("/api/auth/login", login);
    routes
        .get("/api/auth/me", me)
        .middleware(JwtAuthenticate::<Users>::new());
    routes
        .post("/api/auth/refresh", || async { StatusCode::NO_CONTENT })
        .middleware(JwtRefreshToken::<Users>::new());
    routes.post("/api/auth/logout", logout);
}
```

**How it works and pitfalls:** The logout route verifies the token in `logout_request` so clients can revoke expired tokens still inside the refresh window. `logout_request(&request, true)` passes `force_forever = true`, bypassing any `JWT_BLACKLIST_GRACE_PERIOD` so the revoked token is rejected immediately. Use `force_forever = false` only when concurrent requests from the same client must finish within the grace window.

## 2. Asymmetric signing with `kid` key rotation

**Goal:** Sign new tokens with an active Ed25519 or RS256 key carrying a `kid` header while still verifying tokens issued under a previous key during rollout.

**Setup:** Generate keys with `cargo run -- jwt:generate-certs --algo ed25519 --dir storage/certs` (or `--algo rsa --bits 4096 --sha 256`), then register a `Keyring` on `JwtAuthServiceProvider`.

```rust
use std::sync::Arc;
use laravel_rust_jwt_auth::{
    Algorithm, JwtAuthServiceProvider, JwtConfig, Keyring, VerifyingKey,
};
use zeroize::Zeroizing;

pub fn rotating_provider<P: laravel::auth::UserProvider>(
    active_private_pem: String,
    active_public_pem: &str,
    previous_public_pem: &str,
) -> Result<JwtAuthServiceProvider<P>, laravel_rust_jwt_auth::Error> {
    let mut config = JwtConfig::default();
    config.core.algo = Algorithm::EdDSA;
    config.private_key = Some(Zeroizing::new(active_private_pem));
    config.public_key = Some(active_public_pem.to_owned());
    config.key_id = Some("ed-2026-12".to_owned());

    let mut keyring = Keyring::new();
    keyring.insert(
        "ed-2026-12",
        VerifyingKey::from_pem(Algorithm::EdDSA, active_public_pem)?,
    )?;
    keyring.insert(
        "ed-2026-06",
        VerifyingKey::from_pem(Algorithm::EdDSA, previous_public_pem)?,
    )?;

    Ok(JwtAuthServiceProvider::<P>::new()
        .with_config(config)
        .with_keyring(Arc::new(keyring)))
}
```

**How it works and pitfalls:** Every `Keyring` entry is bound to an explicit `Algorithm`. Tokens with a missing `kid`, an unknown `kid`, invalid `kid` characters, or a header `alg` that differs from the resolved key's algorithm are rejected with `Error::TokenInvalid`.

## 3. Header and encrypted cookie extraction only

**Goal:** Restrict token parsing to `Authorization: Bearer` headers and encrypted cookies, disabling query string, body, and route parameter extraction.

**Setup:** Configure `JWT_DECRYPT_COOKIES=true` (and optionally `JWT_COOKIE_KEY_NAME`) and pass a restricted `ParserChain` to `JwtAuthServiceProvider::with_parser_chain`.

```rust
use laravel_rust_jwt_auth::{
    AuthHeaders, Cookies, JwtAuthServiceProvider, JwtConfig, ParserChain,
};

pub fn cookie_and_header_provider<P: laravel::auth::UserProvider>(
    mut config: JwtConfig,
) -> JwtAuthServiceProvider<P> {
    config.core.decrypt_cookies = true;
    config.core.cookie_key_name = "access_token".to_owned();

    let mut chain = ParserChain::default();
    chain.set_chain(vec![
        Box::new(AuthHeaders::default()),
        Box::new(Cookies::new("access_token")),
    ]);

    JwtAuthServiceProvider::<P>::new()
        .with_config(config)
        .with_parser_chain(chain)
}
```

**How it works and pitfalls:** When `decrypt_cookies` is `true`, the adapter decrypts the cookie against its actual name. A tampered, renamed, or unencrypted cookie fails closed with `Error::TokenInvalid`. Always set `HttpOnly`, `Secure`, and `SameSite` attributes when issuing JWT cookies.

## 4. Deterministic tests with `FixedClock`

**Goal:** Test expiry, `nbf`, leeway, refresh windows, and blacklist grace periods without sleeping.

**Setup:** Inject an `Arc<FixedClock>` through `JwtAuthServiceProvider::with_clock` (test hooks only; clocks are never driven by headers or environment variables).

```rust
use std::sync::Arc;
use laravel_rust_jwt_auth::{
    AsyncInMemoryStorage, FixedClock, JwtAuthServiceProvider, JwtConfig,
};

pub fn test_provider<P: laravel::auth::UserProvider>(
    config: JwtConfig,
) -> (JwtAuthServiceProvider<P>, Arc<FixedClock>) {
    let clock = Arc::new(FixedClock::new(1_700_000_000));
    let storage = Arc::new(AsyncInMemoryStorage::new(clock.clone()));
    let provider = JwtAuthServiceProvider::<P>::new()
        .with_config(config)
        .with_clock(clock.clone())
        .with_storage(storage);
    (provider, clock)
}
```

**How it works and pitfalls:** Call `clock.set(1_700_003_601)` to advance past a 60-minute `exp` or `clock.set(1_700_000_030)` to step across a 30-second blacklist grace deadline cleanly.

## 5. Framework-free signing, validation, and revocation

**Goal:** Use `laravel-rust-jwt-auth-core` directly inside a standalone worker, CLI, or microservice without pulling in `laravel-rust`.

**Setup:** Depend on `laravel-rust-jwt-auth-core` and construct a `Manager` with `InMemoryStorage` (or your own `BlacklistStorage`).

```rust
use std::sync::Arc;
use laravel_rust_jwt_auth_core::{
    Algorithm, Clock, CoreConfig, FixedClock, InMemoryStorage, JwtSigner, JwtVerifier, Manager,
    Payload, RefreshOptions, Secret, SigningKey, subject_model_hash,
};
use serde_json::{Map, json};

pub fn standalone_roundtrip() -> Result<(), laravel_rust_jwt_auth_core::Error> {
    let clock = Arc::new(FixedClock::new(1_700_000_000));
    let config = CoreConfig::default();
    let key = SigningKey::from_secret(
        Algorithm::HS256,
        Secret::new([b'x'; 32]),
    )?;
    let verifier = JwtVerifier::new(key.verifying_key());
    let signer = JwtSigner::new(key);
    let storage = Arc::new(InMemoryStorage::new(clock.clone()));
    let now = clock.now_unix();
    let manager = Manager::new(config, signer, verifier, storage, clock)?;
    let mut claims = Map::new();
    claims.insert("iss".into(), json!("https://service.example.test"));
    claims.insert("iat".into(), json!(now));
    claims.insert("nbf".into(), json!(now));
    claims.insert("exp".into(), json!(now + 3600));
    claims.insert("sub".into(), json!("42"));
    claims.insert("prv".into(), json!(subject_model_hash("Member")));
    claims.insert("jti".into(), json!("tok-standalone-1"));

    let token = manager.encode(&Payload::new(claims))?;
    let decoded = manager.decode(&token, true)?;
    assert_eq!(decoded.sub_str(), Some("42"));

    let refreshed = manager.refresh(&token, RefreshOptions::default())?;
    assert!(manager.decode(&refreshed, true).is_ok());
    assert!(manager.decode(&token, true).is_err());
    Ok(())
}
```
