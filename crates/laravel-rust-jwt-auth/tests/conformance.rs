//! Laravel adapter comparisons against the pinned PHP fixtures.
#![allow(clippy::unwrap_used)]

use std::{
    sync::{
        Arc,
        atomic::{AtomicI64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use laravel::{
    Application,
    auth::{Auth, Authenticatable, Authenticate, Authenticated, UserProvider},
    axum::{body::Body, http},
    config::Env,
    container::Inject,
    hash::PasswordHash,
    http::{__extract, Middleware, Next, Request, Response},
    testing::MakesHttpRequests,
};
use laravel_rust_core::cookie::Cookie;
use laravel_rust_http::{auth::RequestUser, cookie::EncryptCookies};
use laravel_rust_jwt_auth::{
    AsyncBlacklist, AsyncBlacklistStorage, AuthHeaders, BlacklistEntry, CacheBlacklistStorage, Clock,
    CoreConfig, Error, FixedClock, JwtAuthServiceProvider, JwtAuthenticate, JwtAuthenticateAndRenew,
    JwtCheck, JwtClaims, JwtConfig, JwtGuard, JwtManager, JwtRefreshToken, JwtSubject, LaravelRequestParser,
    ParserChain, Payload, RefreshOptions, Secret, Token,
};
use serde_json::{Map, Value, json};

const NOW: i64 = 1_700_000_000;
const LOGIN: &str = "member@example.test";
const PASSWORD: &str = "fixture-password";

#[derive(Clone)]
struct User {
    password: Option<PasswordHash>,
    model: &'static str,
}

impl Authenticatable for User {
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

impl JwtSubject for User {
    fn jwt_identifier(&self) -> String {
        "42".into()
    }
    fn jwt_custom_claims(&self) -> Map<String, Value> {
        Map::from_iter([("role".into(), "member".into())])
    }
    fn jwt_subject_model(&self) -> &'static str {
        self.model
    }
}

struct Users(User);

impl UserProvider for Users {
    type User = User;

    async fn find(&self, id: &u64) -> laravel::Result<Option<User>> {
        Ok((*id == 42).then(|| self.0.clone()))
    }
    async fn find_for_login(&self, login: &str) -> laravel::Result<Option<User>> {
        Ok((login == LOGIN).then(|| self.0.clone()))
    }
    async fn update_password(&self, _: &User, _: &PasswordHash) -> laravel::Result<()> {
        Ok(())
    }
    async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> {
        Ok(())
    }
}

struct TestClock(AtomicI64);
impl Clock for TestClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}

fn file(content: &str) -> Vec<Value> {
    serde_json::from_str::<Value>(content).unwrap()["cases"]
        .as_array()
        .unwrap()
        .clone()
}

fn fixture(id: &str) -> Value {
    file(include_str!(
        "../../../conformance/fixtures/guard-and-middleware.json"
    ))
    .into_iter()
    .find(|case| case["id"] == id)
    .unwrap()
}

fn config() -> JwtConfig {
    let mut config = JwtConfig::default();
    config.secret = Some(Secret::new([b't'; 64]));
    config
}

fn app(config: JwtConfig, clock: Arc<TestClock>) -> Application {
    app_with_provider(
        JwtAuthServiceProvider::<Users>::new()
            .with_config(config)
            .with_clock(clock),
    )
}

#[derive(Default)]
struct HandlerCalls(AtomicUsize);

fn app_with_provider(provider: JwtAuthServiceProvider<Users>) -> Application {
    Application::configure()
        .replace_env(
            [
                ("APP_KEY", "01234567890123456789012345678901"),
                ("CACHE_STORE", "memory"),
                ("APP_ENV", "testing"),
                ("BCRYPT_ROUNDS", "4"),
            ]
            .into_iter()
            .collect(),
        )
        .with_providers(|providers| {
            providers.add(provider);
        })
        .with_auth(|auth, _| {
            auth.session::<Users>();
        })
        .with_services(|services| {
            services.singleton::<HandlerCalls, _, _>(|_| async { Ok(HandlerCalls::default()) });
            services.singleton::<Users, _, _>(|_| async {
                let password = laravel::hash::make(PASSWORD).await?;
                Ok(Users(User {
                    password: Some(password),
                    model: "App\\Models\\User",
                }))
            });
        })
        .with_routing(|routing, _| {
            routing.web(|routes| {
                routes
                    .get("/cached-auth", who_model)
                    .middleware(CacheSessionPrincipal)
                    .middleware(JwtAuthenticate::<Users>::new());
                routes
                    .get("/cached-check", who_model)
                    .middleware(CacheSessionPrincipal)
                    .middleware(JwtCheck::<Users>::new());
                routes
                    .get("/cached-renew", who_model)
                    .middleware(CacheSessionPrincipal)
                    .middleware(JwtAuthenticateAndRenew::<Users>::new());
                routes
                    .get("/web-session-preserved", who_model)
                    .middleware(CacheSessionPrincipal)
                    .middleware(JwtCheck::<Users>::new());
                routes
                    .get("/web-stale-claims", optional_web)
                    .middleware(JwtAuthenticate::<Users>::new())
                    .middleware(RemoveJwtHeader {
                        use_invalid_token: false,
                    })
                    .middleware(JwtCheck::<Users>::new());
                routes
                    .get("/web-stale-invalid-claims", optional_web)
                    .middleware(JwtAuthenticate::<Users>::new())
                    .middleware(RemoveJwtHeader {
                        use_invalid_token: true,
                    })
                    .middleware(JwtCheck::<Users>::new());
            });
            routing.routes(|routes| {
                routes
                    .get("/native-cookie", send_native_cookie)
                    .middleware(EncryptCookies::default());
                routes
                    .get("/stale-claims", optional)
                    .middleware(JwtAuthenticate::<Users>::new())
                    .middleware(RemoveJwtHeader {
                        use_invalid_token: false,
                    })
                    .middleware(JwtCheck::<Users>::new());
                routes
                    .get("/stale-invalid-claims", optional)
                    .middleware(JwtAuthenticate::<Users>::new())
                    .middleware(RemoveJwtHeader {
                        use_invalid_token: true,
                    })
                    .middleware(JwtCheck::<Users>::new());
                routes
                    .post("/effect", effect)
                    .middleware(JwtAuthenticateAndRenew::<Users>::new());
                routes
                    .get("/renew-bad", || async {
                        Response::new("bad request").with_status(400)
                    })
                    .middleware(JwtAuthenticateAndRenew::<Users>::new());
                routes
                    .get("/renew-failed", || async {
                        Response::new("failure").with_status(500)
                    })
                    .middleware(JwtAuthenticateAndRenew::<Users>::new());
                routes
                    .get("/refresh-bad", || async {
                        Response::new("bad request").with_status(400)
                    })
                    .middleware(JwtRefreshToken::<Users>::new());
                routes
                    .get("/refresh-failed", || async {
                        Response::new("failure").with_status(500)
                    })
                    .middleware(JwtRefreshToken::<Users>::new());
                routes
                    .get("/who", who)
                    .middleware(JwtAuthenticate::<Users>::new());
                routes
                    .get("/via", who)
                    .middleware(Authenticate::via::<JwtGuard<Users>>());
                routes
                    .get("/optional", optional)
                    .middleware(JwtCheck::<Users>::new());
                routes
                    .get("/renew", who)
                    .middleware(JwtAuthenticateAndRenew::<Users>::new());
                routes
                    .get("/refresh", || async { "refreshed" })
                    .middleware(JwtRefreshToken::<Users>::new());
                routes
                    .get("/route/{token}", who)
                    .middleware(JwtAuthenticate::<Users>::new());
                routes
                    .post("/body", who)
                    .middleware(LoadInput)
                    .middleware(JwtAuthenticate::<Users>::new());
            });
        })
        .create()
}

struct CacheSessionPrincipal;

impl Middleware for CacheSessionPrincipal {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let session_user = User {
            password: None,
            model: "session user",
        };
        let auth: Auth<User> = match __extract(&mut request).await {
            Ok(auth) => auth,
            Err(response) => return Ok(*response),
        };
        auth.login(&session_user).await?;
        assert_eq!(auth.user().await?.unwrap().model, "session user");
        RequestUser::insert(request.extensions_mut(), session_user);
        Ok(next.run(request).await)
    }
}

async fn who_model(auth: Auth<User>) -> laravel::Result<&'static str> {
    Ok(auth.user().await?.unwrap().model)
}

struct RemoveJwtHeader {
    use_invalid_token: bool,
}

impl Middleware for RemoveJwtHeader {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        assert!(request.extension::<JwtClaims>().is_some());
        let auth: Auth<User> = match __extract(&mut request).await {
            Ok(auth) => auth,
            Err(response) => return Ok(*response),
        };
        assert_eq!(auth.user().await?.unwrap().auth_id(), 42);
        if self.use_invalid_token {
            request
                .headers_mut()
                .insert("authorization", http::HeaderValue::from_static("Bearer aa.bb.cc"));
        } else {
            request.headers_mut().remove("authorization");
        }
        Ok(next.run(request).await)
    }
}

async fn effect(calls: Inject<HandlerCalls>) -> &'static str {
    (*calls).0.fetch_add(1, Ordering::Relaxed);
    "committed"
}

async fn send_native_cookie(guard: Inject<JwtGuard<Users>>) -> laravel::Result<Response> {
    let user = User {
        password: None,
        model: "App\\Models\\User",
    };
    let token = guard
        .login(&user)
        .await
        .map_err(|error| laravel::Error::msg(error.to_string()))?;
    Ok(Response::new("cookie").with_cookie(Cookie::new("token", token)))
}

struct LoadInput;
impl Middleware for LoadInput {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        request.load_input().await?;
        Ok(next.run(request).await)
    }
}

async fn who(Authenticated(user): Authenticated<User>) -> String {
    user.auth_id().to_string()
}

async fn optional(request: Request) -> String {
    let auth_id = request
        .user::<User>()
        .await
        .ok()
        .flatten()
        .map(|u| u.auth_id().to_string());
    let claim_id = request
        .extension::<JwtClaims>()
        .and_then(|claims| claims.0.sub())
        .and_then(Value::as_str)
        .map(str::to_owned);
    match (auth_id, claim_id) {
        (None, None) => "guest".to_owned(),
        (Some(a), Some(c)) if a == c => a,
        (a, c) => format!("mismatch:{a:?}:{c:?}"),
    }
}

async fn optional_web(auth: Auth<User>, request: Request) -> String {
    let auth_id = auth.user().await.ok().flatten().map(|u| u.auth_id().to_string());
    let claim_id = request
        .extension::<JwtClaims>()
        .and_then(|claims| claims.0.sub())
        .and_then(Value::as_str)
        .map(str::to_owned);
    match (auth_id, claim_id) {
        (None, None) => "guest".to_owned(),
        (Some(a), Some(c)) if a == c => a,
        (a, c) => format!("mismatch:{a:?}:{c:?}"),
    }
}

fn setup() -> Application {
    app(config(), Arc::new(TestClock(AtomicI64::new(NOW))))
}

fn request(token: Option<&str>) -> Request {
    let builder = http::Request::builder().uri("/").header("host", "example.test");
    let builder = match token {
        Some(token) => builder.header("authorization", format!("Bearer {token}")),
        None => builder,
    };
    Request::from_http(builder.body(Body::empty()).unwrap())
}

async fn token(app: &Application) -> String {
    app.scope(async || {
        let guard = laravel::resolve::<JwtGuard<Users>>().await.unwrap();
        guard.token_by_id(&42).await.unwrap().unwrap()
    })
    .await
}

#[test]
fn config_defaults() {
    let jwt = JwtConfig::from_env(&Env::default()).unwrap();
    let config = jwt.core_config().unwrap();
    for case in file(include_str!("../../../conformance/fixtures/config-defaults.json")) {
        let actual = match case["key"].as_str().unwrap() {
            "secret" => {
                assert!(jwt.secret.is_none());
                Value::Null
            }
            "keys" => {
                json!({"public": jwt.public_key, "private": jwt.private_key.is_some().then_some("configured"), "passphrase": jwt.passphrase.is_some().then_some("configured")})
            }
            "ttl" => json!(config.ttl),
            "refresh_ttl" => json!(config.refresh_ttl),
            "refresh_iat" => json!(config.refresh_iat),
            "algo" => json!(config.algo.as_str()),
            "required_claims" => json!(config.required_claims),
            "persistent_claims" => json!(config.persistent_claims),
            "leeway" => json!(config.leeway),
            "blacklist_enabled" => json!(config.blacklist_enabled),
            "blacklist_grace_period" => json!(config.blacklist_grace_period),
            "lock_subject" => json!(config.lock_subject),
            "decrypt_cookies" => json!(config.decrypt_cookies),
            "cookie_key_name" => json!(config.cookie_key_name),
            "show_black_list_exception" => {
                assert!(case["default"].as_bool().unwrap());
                continue;
            }
            "providers" => {
                assert!(
                    case["default"]["storage"]
                        .as_str()
                        .unwrap()
                        .ends_with("Illuminate")
                );
                continue;
            }
            _ => panic!("missing config fixture assertion"),
        };
        assert_eq!(actual, case["default"], "fixture {}", case["id"]);
    }
    let env = [
        ("JWT_TTL", "none"),
        ("JWT_REFRESH_TTL", "120"),
        ("JWT_REFRESH_IAT", "yes"),
        ("JWT_DECRYPT_COOKIES", "true"),
        ("JWT_COOKIE_KEY_NAME", "session-jwt"),
        ("JWT_REQUIRED_CLAIMS", "iss, sub"),
        ("JWT_PERSISTENT_CLAIMS", "role,scope"),
        ("JWT_KEY_ID", "current"),
        ("JWT_CACHE_STORE", "jwt"),
        ("JWT_SECRET", "synthetic-configuration"),
    ]
    .into_iter()
    .collect();
    let overrides = JwtConfig::from_env(&env).unwrap();
    assert_eq!(overrides.core.ttl, None);
    assert_eq!(overrides.core.refresh_ttl, Some(120));
    assert!(overrides.core.refresh_iat && overrides.core.decrypt_cookies);
    assert_eq!(overrides.core.cookie_key_name, "session-jwt");
    assert_eq!(overrides.core.required_claims, ["iss", "sub"]);
    assert_eq!(overrides.core.persistent_claims, ["role", "scope"]);
    assert_eq!(overrides.key_id.as_deref(), Some("current"));
    assert_eq!(overrides.cache_store.as_deref(), Some("jwt"));
    assert!(!format!("{overrides:?}").contains("synthetic-configuration"));
}

#[test]
fn nullable_runtime_ttls() {
    const CHILD: &str = "JWT_AUTH_TEST_NULLABLE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let config = JwtConfig::from_env(&Env::from_process()).unwrap();
        assert_eq!(config.core.ttl, None);
        assert_eq!(config.core.refresh_ttl, None);
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(".env"), "JWT_REFRESH_TTL=null\n").unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .current_dir(dir.path())
        .env(CHILD, "1")
        .env("JWT_TTL", "")
        .env_remove("JWT_REFRESH_TTL")
        .args(["--exact", "nullable_runtime_ttls"])
        .status()
        .unwrap();
    assert!(status.success());
}

#[tokio::test]
async fn guard_attempt_and_user() {
    let case = fixture("guard-attempt-and-user");
    setup()
        .scope(async || {
            let guard = laravel::resolve::<JwtGuard<Users>>().await.unwrap();
            let token = guard.attempt(LOGIN, PASSWORD).await.unwrap();
            assert_eq!(json!(token.is_some()), case["attempt_returned_token"]);
            let request = request(token.as_deref());
            let user = guard.user_or_fail(&request).await.unwrap();
            assert_eq!(json!(user.auth_id().to_string()), case["logged_in_user_id"]);
            assert_eq!(json!(guard.id(&request).await.unwrap()), case["bearer_user_id"]);
            assert_eq!(
                guard.payload(&request).await.unwrap().get("role").unwrap(),
                &case["bearer_claim_role"]
            );
        })
        .await;
}

#[tokio::test]
async fn guard_attempt_wrong_credentials() {
    let case = fixture("guard-attempt-wrong-credentials");
    setup()
        .scope(async || {
            let guard = laravel::resolve::<JwtGuard<Users>>().await.unwrap();
            assert_eq!(
                json!(guard.attempt(LOGIN, "wrong").await.unwrap().is_some()),
                case["attempt_result"]
            );
            assert_eq!(
                json!(guard.user(&request(None)).await.unwrap().is_none()),
                case["user_is_null"]
            );
        })
        .await;
}

#[tokio::test]
async fn guard_validate_and_once() {
    let case = fixture("guard-validate-and-once");
    setup()
        .scope(async || {
            let guard = laravel::resolve::<JwtGuard<Users>>().await.unwrap();
            assert_eq!(
                json!(guard.validate(LOGIN, PASSWORD).await.unwrap()),
                case["validate_valid"]
            );
            assert_eq!(
                json!(guard.validate(LOGIN, "wrong").await.unwrap()),
                case["validate_invalid"]
            );
            assert_eq!(
                json!(guard.user(&request(None)).await.unwrap().is_none()),
                case["user_after_validate_is_null"]
            );
            let user = guard.once(LOGIN, PASSWORD).await.unwrap();
            assert_eq!(json!(user.is_some()), case["once_valid"]);
            assert_eq!(
                json!(user.unwrap().auth_id().to_string()),
                case["user_after_once"]
            );
        })
        .await;
}

#[tokio::test]
async fn guard_login_logout_invalidate() {
    let case = fixture("guard-login-logout-invalidate");
    let app = setup();
    let token = token(&app).await;
    app.scope(async || {
        let guard = laravel::resolve::<JwtGuard<Users>>().await.unwrap();
        guard.logout_request(&request(Some(&token)), false).await.unwrap();
        assert_eq!(
            json!(guard.user(&request(None)).await.unwrap().is_none()),
            case["user_after_logout_is_null"]
        );
        assert_eq!(
            json!(guard.user(&request(Some(&token))).await.unwrap().is_none()),
            case["user_with_logged_out_token_is_null"]
        );
        let manager = laravel::resolve::<JwtManager>().await.unwrap();
        assert!(matches!(
            manager
                .decode_without_blacklist(&Token::new(token).unwrap())
                .await,
            Err(Error::TokenBlacklisted)
        ));
    })
    .await;
}

#[tokio::test]
async fn guard_token_by_id_and_by_id() {
    let case = fixture("guard-token-by-id-and-by-id");
    setup()
        .scope(async || {
            let guard = laravel::resolve::<JwtGuard<Users>>().await.unwrap();
            assert_eq!(
                json!(guard.token_by_id(&42).await.unwrap().is_some()),
                case["token_by_id_found"]
            );
            assert_eq!(
                json!(guard.token_by_id(&43).await.unwrap().is_none()),
                case["token_by_id_missing_is_null"]
            );
            let user = guard.by_id(&42).await.unwrap();
            assert_eq!(json!(user.is_some()), case["by_id_found"]);
            assert_eq!(json!(user.unwrap().auth_id().to_string()), case["by_id_user"]);
            assert!(guard.once_using_id(&42).await.unwrap().is_some());
        })
        .await;
}

#[tokio::test]
async fn guard_subject_lock_mismatch() {
    let case = fixture("guard-subject-lock-mismatch-returns-null");
    setup()
        .scope(async || {
            let guard = laravel::resolve::<JwtGuard<Users>>().await.unwrap();
            let token = guard
                .login(&User {
                    password: None,
                    model: "App\\Models\\Admin",
                })
                .await
                .unwrap();
            assert_eq!(
                json!(guard.user(&request(Some(&token))).await.unwrap().is_none()),
                case["user_is_null_on_prv_mismatch"]
            );
        })
        .await;
}

#[tokio::test]
async fn guard_user_or_fail_guest() {
    let case = fixture("guard-user-or-fail-throws-when-guest");
    setup()
        .scope(async || {
            let guard = laravel::resolve::<JwtGuard<Users>>().await.unwrap();
            assert!(matches!(
                guard.user_or_fail(&request(None)).await,
                Err(Error::UserNotDefined)
            ));
            assert_eq!(case["exception_class"], "UserNotDefinedException");
        })
        .await;
}

#[tokio::test]
async fn middleware_authenticate() {
    let case = fixture("middleware-authenticate-valid-and-missing");
    let app = setup();
    let token = token(&app).await;
    let valid = app
        .get("/who")
        .header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(json!(valid.status().as_u16()), case["valid_status"]);
    let missing = app.get("/who").await;
    assert_eq!(json!(missing.status().as_u16()), case["missing_status"]);
    assert_eq!(
        json!(missing.header("WWW-Authenticate")),
        case["missing_www_authenticate"]
    );
    let invalid = app
        .get("/who")
        .header("Authorization", "Bearer invalid.invalid.invalid")
        .await;
    assert_eq!(invalid.status(), 401);
    assert_eq!(invalid.text(), "Unauthorized");
}

#[tokio::test]
async fn middleware_check() {
    let case = fixture("middleware-check-passes-guest-and-auth");
    let app = setup();
    let guest = app.get("/optional").await;
    assert_eq!(json!(guest.status().as_u16()), case["guest_status"]);
    assert_eq!(guest.text(), "guest");
    let valid = app
        .get("/optional")
        .header("Authorization", format!("Bearer {}", token(&app).await))
        .await;
    assert_eq!(json!(valid.status().as_u16()), case["auth_status"]);
    assert_eq!(json!(valid.text()), case["authenticated_user_id"]);
}

#[tokio::test]
async fn middleware_refresh() {
    let case = fixture("middleware-refresh-sets-auth-header");
    let clock = Arc::new(TestClock(AtomicI64::new(NOW)));
    let app = app(config(), clock.clone());
    let token = token(&app).await;
    clock.0.store(NOW + 3601, Ordering::Relaxed);
    let response = app
        .get("/refresh")
        .header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(json!(response.status().as_u16()), case["status"]);
    let renewed = response
        .header("Authorization")
        .and_then(|value| value.strip_prefix("Bearer "));
    assert_eq!(json!(renewed.is_some()), case["has_bearer_header"]);
    assert_eq!(
        json!(renewed.is_some_and(|new| new != token)),
        case["token_rotated"]
    );
    assert_eq!(response.header("Cache-Control"), Some("no-store"));
}

#[tokio::test]
async fn middleware_renew() {
    let case = fixture("middleware-authenticate-and-renew");
    let app = setup();
    let token = token(&app).await;
    let response = app
        .get("/renew")
        .header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(json!(response.status().as_u16()), case["status"]);
    assert_eq!(json!(response.text()), case["authenticated_user_id"]);
    let renewed = response
        .header("Authorization")
        .and_then(|value| value.strip_prefix("Bearer "));
    assert_eq!(json!(renewed.is_some()), case["has_bearer_header"]);
    assert_eq!(
        json!(renewed.is_some_and(|new| new != token)),
        case["token_rotated"]
    );
    assert_eq!(response.header("Cache-Control"), Some("no-store"));
}

#[tokio::test]
async fn provider_boot_and_framework_guard() {
    let app = setup();
    app.boot().await.unwrap();
    app.scope(async || {
        let console = laravel::console::commands();
        assert!(console.find_subcommand("jwt:secret").is_some());
        assert!(console.find_subcommand("jwt:generate-certs").is_some());
    })
    .await;
    let token = token(&app).await;
    let response = app
        .get("/via")
        .header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.text(), "42");

    let invalid = Application::configure()
        .replace_env(Env::default())
        .with_providers(|providers| {
            providers.add(JwtAuthServiceProvider::<Users>::new());
        })
        .create();
    assert!(invalid.boot().await.is_err());
}

#[tokio::test]
async fn laravel_parser_sources_and_encrypted_cookies() {
    let mut config = config();
    config.core.decrypt_cookies = true;
    let app = app(config, Arc::new(TestClock(AtomicI64::new(NOW))));
    let jwt = token(&app).await;
    let native = app.get("/native-cookie").await;
    let encrypted = laravel_rust_core::cookie::parse_set_cookie(
        &http::HeaderValue::from_str(native.header("Set-Cookie").unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        app.get("/who").cookie("token", encrypted.value()).await.status(),
        200
    );
    assert_eq!(app.get("/who").cookie("token", &jwt).await.status(), 401);
    app.scope(async || {
        let mut policy = CoreConfig::default();
        policy.decrypt_cookies = true;
        policy.cookie_key_name = "another-cookie".into();
        let parser = LaravelRequestParser::new(policy);
        for value in [encrypted.value(), "invalid-ciphertext"] {
            let request = Request::from_http(
                http::Request::builder()
                    .uri("/")
                    .header("Cookie", format!("another-cookie={value}"))
                    .body(Body::empty())
                    .unwrap(),
            );
            assert_eq!(parser.parse_token(&request), Err(Error::TokenInvalid));
        }
    })
    .await;
    let token = jwt;
    assert_eq!(app.get(format!("/who?token={token}")).await.status(), 200);
    assert_eq!(app.get(format!("/route/{token}")).await.status(), 200);
    assert_eq!(
        app.post("/body").json(json!({"token": &token})).await.status(),
        200
    );
    assert_eq!(
        app.post("/body")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(format!("token={token}"))
            .await
            .status(),
        200
    );

    let mut chain = ParserChain::default();
    chain.set_chain(vec![Box::new(AuthHeaders::new("x-app-auth", "jwt"))]);
    let parser = LaravelRequestParser::new(CoreConfig::default()).with_parser_chain(chain);
    let request = Request::from_http(
        http::Request::builder()
            .uri("/?token=aa.bb.cc")
            .header("x-app-auth", format!("Basic example, jWt {token}"))
            .body(Body::empty())
            .unwrap(),
    );
    assert!(
        parser
            .parse_token(&request)
            .unwrap()
            .is_some_and(|parsed| parsed.as_str() == token)
    );
}

#[tokio::test]
async fn cache_blacklist() {
    let app = setup();
    let clock = Arc::new(TestClock(AtomicI64::new(NOW)));
    app.scope(async || {
        let cache = laravel::cache::manager();
        cache.add_store("jwt-test", laravel::cache::MemoryStore::default());
        let repository = cache.store("jwt-test").unwrap();
        let storage = Arc::new(CacheBlacklistStorage::new(repository.clone()));
        let mut core = CoreConfig::default();
        core.blacklist_grace_period = 5;
        let blacklist = AsyncBlacklist::new(storage.clone(), clock.clone(), &core);
        let payload = Payload::new(Map::from_iter([
            ("jti".into(), "item".into()),
            ("iat".into(), NOW.into()),
            ("exp".into(), (NOW + 60).into()),
        ]));
        repository
            .put("item", "application", Duration::from_secs(900))
            .await
            .unwrap();
        assert_eq!(blacklist.grace_period(), 5);
        assert_eq!(blacklist.refresh_ttl(), core.refresh_ttl);
        assert_eq!(blacklist.key(&payload).unwrap(), "item");
        assert_eq!(blacklist.calculate_ttl_minutes(&payload).unwrap(), Some(20_161));
        blacklist.add(&payload).await.unwrap();

        clock.0.store(NOW + 4, Ordering::Relaxed);
        let (first, second) = tokio::join!(blacklist.add(&payload), blacklist.add(&payload));
        assert!(first.unwrap() && second.unwrap());
        assert!(!blacklist.has(&payload).await.unwrap());
        clock.0.store(NOW + 5, Ordering::Relaxed);
        assert!(blacklist.has(&payload).await.unwrap());

        assert!(blacklist.remove(&payload).await.unwrap());
        blacklist.add(&payload).await.unwrap();
        assert!(!blacklist.has(&payload).await.unwrap());
        blacklist.add_forever(&payload).await.unwrap();
        assert!(blacklist.has(&payload).await.unwrap());
        assert_eq!(
            repository.get::<String>("item").await.unwrap().as_deref(),
            Some("application")
        );

        storage
            .add_if_absent("short", BlacklistEntry::GraceUntil(NOW), Some(1))
            .await
            .unwrap();
        assert!(storage.get("short").await.unwrap().is_some());
        app.travel(Duration::from_secs(2));
        assert!(storage.get("short").await.unwrap().is_none());
        blacklist.clear().await.unwrap();
        assert!(!blacklist.has(&payload).await.unwrap());
        assert_eq!(
            repository.get::<String>("item").await.unwrap().as_deref(),
            Some("application")
        );
    })
    .await;
}

#[tokio::test]
async fn concurrent_refresh_revokes_once() {
    let app = setup();
    let token = Token::new(token(&app).await).unwrap();
    app.scope(async || {
        let manager = laravel::resolve::<JwtManager>().await.unwrap();
        let (a, b) = tokio::join!(
            manager.refresh(&token, RefreshOptions::default()),
            manager.refresh(&token, RefreshOptions::default()),
        );
        assert_ne!(a.is_ok(), b.is_ok());
        assert!(matches!(
            a.err().or_else(|| b.err()),
            Some(Error::TokenBlacklisted)
        ));
    })
    .await;
}

#[tokio::test]
async fn adapter_subject_claims_and_issuer_policy() {
    let mut config = config();
    config.core.lock_subject = false;
    let app = app(config, Arc::new(TestClock(AtomicI64::new(NOW))));
    app.scope(async || {
        let guard = laravel::resolve::<JwtGuard<Users>>().await.unwrap();
        let manager = laravel::resolve::<JwtManager>().await.unwrap();
        let subject = User {
            password: None,
            model: "App\\Models\\User",
        };
        let issuer = "https://example.test/login?tracking=private#fragment";
        let jwt = manager.from_subject(&subject, issuer).unwrap();
        let payload = manager.decode(&jwt).await.unwrap();
        assert_eq!(payload.iss(), Some("https://example.test/login"));
        assert!(!payload.has_key("prv"));

        let mut different_model = payload.claims().clone();
        different_model.insert(
            "prv".into(),
            laravel_rust_jwt_auth::core::subject_model_hash("Other").into(),
        );
        let signed = manager.encode(&Payload::new(different_model)).unwrap();
        assert!(
            guard
                .user(&request(Some(signed.as_str())))
                .await
                .unwrap()
                .is_none()
        );

        for name in ["sub", "prv", "exp", "iat", "nbf", "jti", "iss"] {
            let extra = Map::from_iter([(name.into(), json!("overridden"))]);
            assert!(matches!(
                guard.with_claims(extra.clone()),
                Err(Error::InvalidClaim)
            ));
            assert_eq!(
                guard.login_with_claims(&subject, extra.clone()).await,
                Err(Error::InvalidClaim)
            );
            assert_eq!(
                manager.from_subject_with_claims(&subject, issuer, extra),
                Err(Error::InvalidClaim)
            );
        }
    })
    .await;
}

#[test]
fn env_issuer_audience_migration_and_leeway() {
    let cfg = JwtConfig::from_env(
        &[
            ("JWT_ISSUER", "https://example.test"),
            ("JWT_AUDIENCE", "accounts,  mobile"),
            ("JWT_ALLOW_UNBOUND_SUBJECT", "true"),
            ("JWT_LEEWAY", "3600"),
        ]
        .into_iter()
        .collect(),
    )
    .unwrap();
    let core = cfg.core_config().unwrap();
    assert_eq!(cfg.expected_issuer.as_deref(), Some("https://example.test"));
    assert_eq!(core.expected_audiences, ["accounts", "mobile"]);
    assert!(core.allow_unbound_subject);
    assert_eq!(core.leeway, laravel_rust_jwt_auth::MAX_LEEWAY_SECS);
    for value in ["3601", "-1", "invalid"] {
        let env = [("JWT_LEEWAY", value)].into_iter().collect();
        assert!(matches!(JwtConfig::from_env(&env), Err(Error::InvalidConfig)));
    }
}

#[tokio::test]
async fn guard_logs_out_expired_but_refreshable_tokens() {
    let clock = Arc::new(FixedClock::new(NOW));
    let mut config = config();
    config.core.ttl = Some(1);
    let app = app_with_provider(
        JwtAuthServiceProvider::new()
            .with_config(config)
            .with_clock(clock.clone()),
    );
    let first = Token::new(token(&app).await).unwrap();
    let second = Token::new(token(&app).await).unwrap();
    clock.set(NOW + 61);
    app.scope(async || {
        let guard = laravel::resolve::<JwtGuard<Users>>().await.unwrap();
        for (jwt, force) in [(&first, false), (&second, true)] {
            guard
                .logout_request(&request(Some(jwt.as_str())), force)
                .await
                .unwrap();
            assert_eq!(
                guard.refresh(jwt, RefreshOptions::default()).await,
                Err(Error::TokenBlacklisted)
            );
        }
    })
    .await;
}

#[tokio::test]
async fn generation_rotation_and_eviction_fail_closed() {
    let app = setup();
    app.scope(async || {
        let repository = laravel::cache::manager().default_store().unwrap();
        let storage = CacheBlacklistStorage::new(repository.clone());
        let reader = CacheBlacklistStorage::new(repository.clone());
        let key = "jwt:bl:v1:gen";
        storage.init().await.unwrap();
        let first = repository.get::<String>(key).await.unwrap().unwrap();
        let crafted = "anything:gen:with:separators";
        storage
            .put_forever(crafted, BlacklistEntry::Forever)
            .await
            .unwrap();
        assert_eq!(reader.get(crafted).await.unwrap(), Some(BlacklistEntry::Forever));
        let digest = "077ca154cab8de11299014674969c9ece03abacf68360b54c50ffa44a707ca07";
        assert!(
            repository
                .get::<String>(&format!("jwt:bl:v1:{first}:{digest}"))
                .await
                .unwrap()
                .is_some()
        );
        storage.flush().await.unwrap();
        let second = repository.get::<String>(key).await.unwrap().unwrap();
        assert_ne!(first, second);
        assert!(reader.get(crafted).await.unwrap().is_none());
        assert!(repository.forget(key).await.unwrap());
        assert_eq!(reader.get(crafted).await, Err(Error::Storage));
        assert_eq!(storage.get("anything").await, Err(Error::Storage));
        assert!(repository.get::<String>(key).await.unwrap().is_none());
    })
    .await;
}

fn boot_app(store: &str, environment: &str, provider: JwtAuthServiceProvider<Users>) -> Application {
    Application::configure()
        .replace_env(
            [("CACHE_STORE", store), ("APP_ENV", environment)]
                .into_iter()
                .collect(),
        )
        .with_providers(|providers| {
            providers.add(provider.with_config(config()));
        })
        .create()
}

#[tokio::test]
async fn blacklist_boot_rejects_nonretaining_and_unapproved_local_stores() {
    for driver in ["discard", "failover"] {
        let app = boot_app(
            driver,
            "testing",
            JwtAuthServiceProvider::new().allow_process_local_blacklist(),
        );
        let error = app.boot().await.unwrap_err();
        assert!(error.to_string().contains("retaining cache store"), "{error}");
    }
    let app = boot_app("memory", "production", JwtAuthServiceProvider::new());
    let error = app.boot().await.unwrap_err();
    assert!(
        error.to_string().contains("allow_process_local_blacklist"),
        "{error}"
    );
    boot_app(
        "memory",
        "production",
        JwtAuthServiceProvider::new().allow_process_local_blacklist(),
    )
    .boot()
    .await
    .unwrap();
    boot_app("memory", "testing", JwtAuthServiceProvider::new())
        .boot()
        .await
        .unwrap();

    let discard = setup()
        .scope(async || laravel::cache::manager().store("discard").unwrap())
        .await;
    let app = boot_app(
        "memory",
        "production",
        JwtAuthServiceProvider::new().with_cache_store(discard),
    );
    let error = app.boot().await.unwrap_err();
    assert!(error.to_string().contains("retaining cache store"), "{error}");

    let memory = setup()
        .scope(async || laravel::cache::manager().store("memory").unwrap())
        .await;
    let app = boot_app(
        "memory",
        "production",
        JwtAuthServiceProvider::new().with_cache_store(memory),
    );
    let error = app.boot().await.unwrap_err();
    assert!(
        error.to_string().contains("allow_process_local_blacklist"),
        "{error}"
    );

    // Joining worker requiring an existing generation fails closed after generation loss,
    // and existing workers continue to fail closed rather than reopening earlier revocations.
    let shared_store = laravel::Application::configure()
        .create()
        .scope(async || laravel::cache::manager().default_store().unwrap())
        .await;
    let primary = app_with_provider(
        JwtAuthServiceProvider::new()
            .with_config(config())
            .with_cache_store(shared_store.clone())
            .with_clock(Arc::new(FixedClock::new(NOW))),
    );
    primary.boot().await.unwrap();
    let revoked = Token::new(token(&primary).await).unwrap();
    primary
        .scope(async || {
            let manager = laravel::resolve::<JwtManager>().await.unwrap();
            manager.invalidate(&revoked, false).await.unwrap();
            shared_store.flush().await.unwrap();
        })
        .await;

    let joining = app_with_provider(
        JwtAuthServiceProvider::new()
            .with_config(config())
            .with_cache_store(shared_store)
            .with_clock(Arc::new(FixedClock::new(NOW)))
            .require_existing_blacklist_generation(),
    );
    assert!(joining.boot().await.is_err());

    primary
        .scope(async || {
            let manager = laravel::resolve::<JwtManager>().await.unwrap();
            assert_eq!(manager.decode(&revoked).await, Err(Error::Storage));
        })
        .await;
}

#[tokio::test]
async fn two_applications_share_immediate_blacklist_records_across_clocks() {
    let store = setup()
        .scope(async || laravel::cache::manager().default_store().unwrap())
        .await;
    let writer_clock = Arc::new(FixedClock::new(NOW - 10));
    let writer = app_with_provider(
        JwtAuthServiceProvider::new()
            .with_config(config())
            .with_cache_store(store.clone())
            .with_clock(writer_clock.clone()),
    );
    let reader = app_with_provider(
        JwtAuthServiceProvider::new()
            .with_config(config())
            .with_cache_store(store)
            .with_clock(Arc::new(FixedClock::new(NOW - 5))),
    );
    writer.boot().await.unwrap();
    reader.boot().await.unwrap();

    for refresh in [false, true] {
        writer_clock.set(NOW - 10);
        let token = Token::new(token(&writer).await).unwrap();
        assert_eq!(
            reader
                .get("/who")
                .header("Authorization", format!("Bearer {}", token.as_str()))
                .await
                .status(),
            200
        );
        writer_clock.set(NOW);
        writer
            .scope(async || {
                let manager = laravel::resolve::<JwtManager>().await.unwrap();
                if refresh {
                    manager.refresh(&token, RefreshOptions::default()).await.unwrap();
                } else {
                    manager.invalidate(&token, false).await.unwrap();
                }
            })
            .await;
        reader
            .scope(async || {
                let manager = laravel::resolve::<JwtManager>().await.unwrap();
                assert_eq!(manager.decode(&token).await, Err(Error::TokenBlacklisted));
                assert_eq!(
                    manager.refresh(&token, RefreshOptions::default()).await,
                    Err(Error::TokenBlacklisted)
                );
            })
            .await;
    }
}

#[tokio::test]
async fn jwt_middleware_replaces_cached_session_principal() {
    let app = setup();
    for route in ["/cached-auth", "/cached-check", "/cached-renew"] {
        let jwt = token(&app).await;
        let response = app
            .get(route)
            .header("Authorization", format!("Bearer {jwt}"))
            .await;
        assert_eq!(response.status(), 200, "{route}");
        assert_eq!(response.text(), "App\\Models\\User", "{route}");
    }
}

struct FailingStorage {
    fail_read: bool,
}

#[async_trait::async_trait]
impl AsyncBlacklistStorage for FailingStorage {
    async fn add_if_absent(&self, _: &str, _: BlacklistEntry, _: Option<u64>) -> Result<bool, Error> {
        Err(Error::Storage)
    }
    async fn put_forever(&self, _: &str, _: BlacklistEntry) -> Result<(), Error> {
        Err(Error::Storage)
    }
    async fn get(&self, _: &str) -> Result<Option<BlacklistEntry>, Error> {
        if self.fail_read {
            Err(Error::Storage)
        } else {
            Ok(None)
        }
    }
    async fn destroy(&self, _: &str) -> Result<bool, Error> {
        Err(Error::Storage)
    }
    async fn flush(&self) -> Result<(), Error> {
        Err(Error::Storage)
    }
}

#[tokio::test]
async fn jwt_check_clears_stale_claims_and_reports_storage_outages() {
    let app = setup();
    for route in [
        "/stale-claims",
        "/stale-invalid-claims",
        "/web-stale-claims",
        "/web-stale-invalid-claims",
    ] {
        let jwt = token(&app).await;
        let response = app
            .get(route)
            .header("Authorization", format!("Bearer {jwt}"))
            .await;
        assert_eq!(response.status(), 200, "{route}");
        assert_eq!(response.text(), "guest", "{route}");
    }

    // Independent session authentication is preserved when JwtCheck sees no/invalid JWT.
    for header in [None, Some("Bearer aa.bb.cc")] {
        let mut req = app.get("/web-session-preserved");
        if let Some(value) = header {
            req = req.header("Authorization", value);
        }
        let response = req.await;
        assert_eq!(response.status(), 200);
        assert_eq!(response.text(), "session user");
    }

    let app = app_with_provider(
        JwtAuthServiceProvider::new()
            .with_config(config())
            .with_storage(Arc::new(FailingStorage { fail_read: true })),
    );
    let jwt = token(&app).await;
    let response = app
        .get("/optional")
        .header("Authorization", format!("Bearer {jwt}"))
        .await;
    assert_eq!(response.status(), 503);
}

#[tokio::test]
async fn jwt_renewal_fails_before_running_handler_and_omits_headers_on_errors() {
    let app = app_with_provider(
        JwtAuthServiceProvider::new()
            .with_config(config())
            .with_storage(Arc::new(FailingStorage { fail_read: false })),
    );
    let jwt = token(&app).await;
    let response = app
        .post("/effect")
        .header("Authorization", format!("Bearer {jwt}"))
        .await;
    assert_eq!(response.status(), 401);
    app.scope(async || {
        let calls = laravel::resolve::<HandlerCalls>().await.unwrap();
        assert_eq!(calls.0.load(Ordering::Relaxed), 0);
    })
    .await;

    let app = setup();
    for (route, status) in [
        ("/renew-bad", 400),
        ("/renew-failed", 500),
        ("/refresh-bad", 400),
        ("/refresh-failed", 500),
    ] {
        let jwt = token(&app).await;
        let response = app
            .get(route)
            .header("Authorization", format!("Bearer {jwt}"))
            .await;
        assert_eq!(response.status(), status, "{route}");
        assert_eq!(response.header("Authorization"), None, "{route}");
        assert_eq!(response.header("Cache-Control"), None, "{route}");
    }
}

#[tokio::test]
async fn guard_refresh_rejects_same_id_wrong_model_binding() {
    for lock_subject in [true, false] {
        let mut cfg = config();
        cfg.core.lock_subject = lock_subject;
        let clock = Arc::new(FixedClock::new(NOW));
        let app = app_with_provider(
            JwtAuthServiceProvider::new()
                .with_config(cfg.clone())
                .with_clock(clock.clone()),
        );
        app.boot().await.unwrap();

        let other_token = app
            .scope(async || {
                let manager = laravel::resolve::<laravel_rust_jwt_auth::JwtManager>()
                    .await
                    .unwrap();
                let mut claims = Map::new();
                claims.insert("sub".into(), json!("42"));
                claims.insert(
                    "prv".into(),
                    json!(laravel_rust_jwt_auth::core::subject_model_hash(
                        "App\\Models\\OtherAccount"
                    )),
                );
                let payload = manager.make_payload("https://api.example.test", claims).unwrap();
                manager.encode(&payload).unwrap()
            })
            .await;

        let result = app
            .scope(async || {
                let guard = laravel::resolve::<JwtGuard<Users>>().await.unwrap();
                guard.refresh(&other_token, RefreshOptions::default()).await
            })
            .await;
        assert_eq!(result, Err(Error::TokenInvalid), "lock_subject={lock_subject}");

        let still_valid = app
            .scope(async || {
                let manager = laravel::resolve::<laravel_rust_jwt_auth::JwtManager>()
                    .await
                    .unwrap();
                manager.decode(&other_token).await
            })
            .await;
        assert!(
            still_valid.is_ok(),
            "rejected cross-model refresh must not revoke original token"
        );
    }
}
