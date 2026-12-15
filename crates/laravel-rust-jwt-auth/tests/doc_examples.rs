//! Compile and exercise the snippets published on the package docs site.
#![allow(clippy::unwrap_used)]

use laravel::{
    Application,
    auth::{Authenticatable, UserProvider},
    container::Inject,
    hash::PasswordHash,
    http::{Request, StatusCode},
    testing::MakesHttpRequests,
};
use laravel_rust_jwt_auth::{
    Clock, JwtAuthServiceProvider, JwtConfig, JwtGuard, JwtManager, JwtSubject, Secret,
    core::generate_ed25519_keypair,
};
use serde_json::{Map, Value, json};

#[derive(Clone)]
struct Member {
    password: Option<PasswordHash>,
}

impl Authenticatable for Member {
    type Id = u64;

    fn auth_id(&self) -> u64 {
        42
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        self.password.as_ref()
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

impl JwtSubject for Member {
    fn jwt_identifier(&self) -> String {
        self.auth_id().to_string()
    }

    fn jwt_custom_claims(&self) -> Map<String, Value> {
        Map::from_iter([("role".into(), json!("member"))])
    }

    fn jwt_subject_model(&self) -> &'static str {
        "App\\Models\\Member"
    }
}

struct Members;

impl UserProvider for Members {
    type User = Member;

    async fn find(&self, id: &u64) -> laravel::Result<Option<Member>> {
        Ok((*id == 42).then_some(Member { password: None }))
    }

    async fn find_for_login(&self, login: &str) -> laravel::Result<Option<Member>> {
        if login != "member-login" {
            return Ok(None);
        }
        let password = laravel::hash::make("synthetic-password").await?;
        Ok(Some(Member {
            password: Some(password),
        }))
    }

    async fn update_password(&self, _: &Member, _: &PasswordHash) -> laravel::Result<()> {
        Ok(())
    }

    async fn update_remember_token(&self, _: &Member, _: &str) -> laravel::Result<()> {
        Ok(())
    }
}

fn config() -> JwtConfig {
    let mut config = JwtConfig::default();
    config.secret = Some(Secret::new([b'd'; 32]));
    config
}

fn app_builder() -> laravel::foundation::ApplicationBuilder {
    Application::configure()
        .replace_env(
            [
                ("APP_ENV", "testing"),
                ("BCRYPT_ROUNDS", "4"),
                ("JWT_SECRET", "synthetic-docs-key-32-bytes-long"),
            ]
            .into_iter()
            .collect(),
        )
        .with_services(|services| {
            services.instance(Members);
        })
}

fn app(provider: JwtAuthServiceProvider<Members>) -> laravel::foundation::ApplicationBuilder {
    app_builder().with_providers(|providers| {
        providers.add(provider);
    })
}

async fn issue(app: &Application) -> String {
    app.scope(async || {
        let manager = laravel::container::resolve::<JwtManager>().await.unwrap();
        manager
            .from_subject(&Member { password: None }, "https://api.example.test")
            .unwrap()
            .as_str()
            .to_owned()
    })
    .await
}

async fn migrate(guard: Inject<JwtGuard<Members>>, request: Request) -> StatusCode {
    migration_example::example(guard, request).await.unwrap();
    StatusCode::NO_CONTENT
}

#[tokio::test]
async fn cookbook_examples_run() {
    let app = app(JwtAuthServiceProvider::new().with_config(config()))
        .with_routing(|routing, _| {
            routing.routes(login_recipe::register_auth_routes);
        })
        .create();
    let login = app
        .post("/api/auth/login")
        .json(json!({
            "email": "member-login", "password": "synthetic-password",
        }))
        .await;
    assert_eq!(login.status(), 200);
    let response: Value = serde_json::from_str(&login.text()).unwrap();
    let token = response["access_token"].as_str().unwrap();
    let me = app
        .get("/api/auth/me")
        .header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(me.status(), 200);
    assert_eq!(
        serde_json::from_str::<Value>(&me.text()).unwrap(),
        json!({"id": 42, "role": "member"})
    );
    let refreshed = app
        .post("/api/auth/refresh")
        .header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(refreshed.status(), 204);
    let authorization = refreshed.header("Authorization").unwrap();
    let logout = app
        .post("/api/auth/logout")
        .header("Authorization", authorization)
        .await;
    assert_eq!(logout.status(), 204);

    let active = generate_ed25519_keypair(None).unwrap();
    let previous = generate_ed25519_keypair(None).unwrap();
    let rotating = rotation_recipe::rotating_provider::<Members>(
        active.private_pem().to_owned(),
        active.public_pem(),
        previous.public_pem(),
    )
    .unwrap();
    let rotating = self::app(rotating).create();
    rotating.boot().await.unwrap();

    let cookie = self::app(cookie_recipe::cookie_and_header_provider::<Members>(config()))
        .with_routing(|routing, _| {
            routing.routes(guard_example::protect_route::<Members>);
        })
        .create();
    let token = issue(&cookie).await;
    assert_eq!(cookie.get(format!("/me?token={token}")).await.status(), 401);
    assert_eq!(
        cookie
            .get("/me")
            .header("Authorization", format!("Bearer {token}"))
            .await
            .status(),
        200
    );

    let (provider, clock) = clock_recipe::test_provider::<Members>(config());
    self::app(provider).create().boot().await.unwrap();
    clock.set(1_700_003_601);
    assert_eq!(clock.now_unix(), 1_700_003_601);
    standalone_recipe::standalone_roundtrip().unwrap();
}

#[tokio::test]
async fn guard_configuration_and_migration_examples_run() {
    let repository = app_builder()
        .create()
        .scope(async || laravel::cache::manager().default_store().unwrap())
        .await;
    let provider =
        configuration_example::configure_provider::<Members>(vec![b'd'; 32]).with_cache_store(repository);
    let app = app(provider)
        .with_routing(|routing, _| {
            routing.routes(|routes| {
                guard_example::protect_route::<Members>(routes);
                routes.post("/migrate", migrate);
            });
        })
        .create();
    let token = issue(&app).await;
    let auth = format!("Bearer {token}");
    let profile = app.get("/me").header("Authorization", &auth).await;
    assert_eq!(profile.status(), 200);
    assert_eq!(profile.text(), "42");
    let migration = app.post("/migrate").header("Authorization", &auth).await;
    assert_eq!(migration.status(), 204);
}

#[tokio::test]
async fn home_examples_run() {
    let app = home_route::configure(app_builder()).create();
    let token = issue(&app).await;
    let profile = app
        .get("/profile")
        .header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(profile.status(), 200);
    assert_eq!(profile.text(), "42");
    app.scope(async || {
        home_rotation::rotate_token(&Member { password: None })
            .await
            .unwrap()
    })
    .await;
    home_core::sign_and_verify().unwrap();
}

#[test]
fn compiled_examples_match_published_snippets() {
    let docs = [
        (include_str!("../../../docs/cookbook.md"), "```rust\n", "```"),
        (
            include_str!("../../../docs/guard-and-middleware.md"),
            "```rust\n",
            "```",
        ),
        (include_str!("../../../docs/configuration.md"), "```rust\n", "```"),
        (
            include_str!("../../../docs/migrating-from-php.md"),
            "```rust\n",
            "```",
        ),
        (
            include_str!("../../../docs/home.toml"),
            "code = \"\"\"\n",
            "\"\"\"",
        ),
    ];
    let published: Vec<_> = docs
        .iter()
        .flat_map(|(source, start, end)| {
            source
                .split(start)
                .skip(1)
                .map(move |part| part.split(end).next().unwrap().trim())
        })
        .collect();
    let markers = concat!("// BEGIN", " DOC EXAMPLE\n");
    let end = concat!("// END", " DOC EXAMPLE");
    let compiled: Vec<_> = include_str!("doc_examples.rs")
        .split(markers)
        .skip(1)
        .map(move |part| part.split(end).next().unwrap().trim())
        .collect();
    assert_eq!(compiled, published);
}

// Each module keeps the published snippet verbatim. The test above checks both copies.

#[rustfmt::skip]
mod login_recipe {
use super::{Member as User, Members as Users};

// BEGIN DOC EXAMPLE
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
// END DOC EXAMPLE
}

#[rustfmt::skip]
mod rotation_recipe {
// BEGIN DOC EXAMPLE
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
// END DOC EXAMPLE
}

#[rustfmt::skip]
mod cookie_recipe {
// BEGIN DOC EXAMPLE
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
// END DOC EXAMPLE
}

#[rustfmt::skip]
mod clock_recipe {
// BEGIN DOC EXAMPLE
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
// END DOC EXAMPLE
}

#[rustfmt::skip]
mod standalone_recipe {
// BEGIN DOC EXAMPLE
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
// END DOC EXAMPLE
}

#[rustfmt::skip]
mod guard_example {
// BEGIN DOC EXAMPLE
use laravel::auth::{Authenticate, Authenticated};
use laravel_rust_jwt_auth::JwtGuard;

async fn me<U: laravel::auth::Authenticatable>(Authenticated(user): Authenticated<U>) -> String {
    serde_json::to_string(&user.auth_id()).unwrap_or_default()
}

pub fn protect_route<P>(routes: &mut laravel::routing::Router)
where
    P: laravel::auth::UserProvider,
    P::User: laravel_rust_jwt_auth::JwtSubject,
{
    routes.get("/me", me::<P::User>).middleware(Authenticate::via::<JwtGuard<P>>());
}
// END DOC EXAMPLE
}

#[rustfmt::skip]
mod configuration_example {
// BEGIN DOC EXAMPLE
use laravel_rust_jwt_auth::{Algorithm, JwtAuthServiceProvider, JwtConfig, Secret};

pub fn configure_provider<P>(secret_bytes: Vec<u8>) -> JwtAuthServiceProvider<P>
where
    P: laravel::auth::UserProvider,
{
    let mut config = JwtConfig::default();
    config.core.algo = Algorithm::HS256;
    config.core.ttl = Some(30);
    config.core.leeway = 5;
    config.core.blacklist_grace_period = 10;
    config.cache_store = Some("redis".into());
    config.expected_issuer = Some("https://api.example.test".into());
    config.core.max_token_bytes = 8 * 1024;
    config.core.max_json_depth = 16;
    config.secret = Some(Secret::new(secret_bytes));

    JwtAuthServiceProvider::<P>::new().with_config(config)
}
// END DOC EXAMPLE
}

#[rustfmt::skip]
mod migration_example {
// BEGIN DOC EXAMPLE
use laravel::container::Inject;
use laravel::http::Request;
use laravel_rust_jwt_auth::{Error, JwtGuard, JwtSubject, RefreshOptions, Token};

pub async fn example<P>(
    guard: Inject<JwtGuard<P>>,
    request: Request,
) -> Result<(), Error>
where
    P: laravel::auth::UserProvider,
    P::User: JwtSubject,
{
    let issued = guard
        .attempt("member-login", "synthetic-password")
        .await?
        .ok_or(Error::UserNotDefined)?;
    let _user = guard.user_or_fail(&request).await?;
    let token = Token::new(issued)?;
    let refreshed = guard.refresh(&token, RefreshOptions::default()).await?;
    guard.logout(&refreshed, true).await?;
    Ok(())
}
// END DOC EXAMPLE
}

#[rustfmt::skip]
mod home_route {
use super::{Member, Members};

// BEGIN DOC EXAMPLE
use laravel::auth::{Authenticatable, Authenticated};
use laravel_rust_jwt_auth::{JwtAuthServiceProvider, JwtAuthenticate};

async fn profile(Authenticated(member): Authenticated<Member>) -> String {
    member.auth_id().to_string()
}

pub fn configure(app: laravel::foundation::ApplicationBuilder) -> laravel::foundation::ApplicationBuilder {
    app.with_providers(|providers| {
        providers.add(JwtAuthServiceProvider::<Members>::new());
    })
    .with_routing(|routing, _| {
        routing.routes(|routes| {
            routes
                .get("/profile", profile)
                .middleware(JwtAuthenticate::<Members>::new());
        });
    })
}
// END DOC EXAMPLE
}

#[rustfmt::skip]
mod home_rotation {
use super::Member;

// BEGIN DOC EXAMPLE
use laravel_rust_jwt_auth::{JwtManager, RefreshOptions};

pub async fn rotate_token(member: &Member) -> Result<(), laravel_rust_jwt_auth::Error> {
    let jwt = laravel::container::resolve::<JwtManager>()
        .await
        .map_err(|_| laravel_rust_jwt_auth::Error::InvalidConfig)?;
    let token = jwt.from_subject(member, "https://api.example.test/auth/login")?;
    let refreshed = jwt.refresh(&token, RefreshOptions::default()).await?;

    assert!(jwt.check(&refreshed).await);
    assert!(!jwt.check(&token).await);
    jwt.invalidate(&refreshed, true).await?;
    assert!(!jwt.check(&refreshed).await);
    Ok(())
}
// END DOC EXAMPLE
}

#[rustfmt::skip]
mod home_core {
// BEGIN DOC EXAMPLE
use laravel_rust_jwt_auth_core::{
    Algorithm, JwtSigner, JwtVerifier, Payload, Secret, SigningKey,
};
use serde_json::json;

pub fn sign_and_verify() -> Result<(), laravel_rust_jwt_auth_core::Error> {
    let key = SigningKey::from_secret(
        Algorithm::HS256,
        Secret::new([b'x'; 32]),
    )?;
    let verifier = JwtVerifier::new(key.verifying_key());
    let signer = JwtSigner::new(key);

    let claims = json!({ "sub": "42", "jti": "tok-1" })
        .as_object()
        .cloned()
        .unwrap_or_default();
    let token = signer.encode(&Payload::new(claims))?;
    let verified = verifier.verify(token.as_str())?;
    assert_eq!(verified.sub_str(), Some("42"));
    Ok(())
}
// END DOC EXAMPLE
}
