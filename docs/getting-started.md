# Getting started

Install `laravel-rust-jwt-auth`, generate a signing secret, register the service provider, and protect your first route in Laravel for Rust.

## Prerequisites

- Rust 1.99 or newer (edition 2024).
- A `laravel-rust` 0.3 application with a `UserProvider` and a user type implementing `Authenticatable`.

## Installation

Add the crate to your `Cargo.toml` (before the first crates.io release, install from Git):

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-jwt-auth laravel-rust-jwt-auth
```

Or add the dependency directly:

```toml
[dependencies]
laravel-rust-jwt-auth = { git = "https://github.com/bowerbird-si/laravel-rust-jwt-auth" }
laravel-rust = { version = "0.3", default-features = false }
```

If you only need signing, verification, claims validation, and in-memory blacklisting without Laravel for Rust, add `laravel-rust-jwt-auth-core` instead:

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-jwt-auth laravel-rust-jwt-auth-core
```

## Generate a signing secret

Once `JwtAuthServiceProvider` is registered, generate a 64-character `HS256` secret and write `JWT_SECRET` and `JWT_ALGO=HS256` to `.env`:

```shellscript
cargo run -- jwt:secret
```

Pass `--show` to print a generated key without modifying `.env`.

## Wire up the provider and a protected route

Implement `JwtSubject` on your user type, register `JwtAuthServiceProvider`, and attach `JwtAuthenticate` to protected routes. This matches [`examples/quickstart.rs`](../crates/laravel-rust-jwt-auth/examples/quickstart.rs):

```rust
use laravel::{
    Application,
    auth::{Authenticatable, Authenticated, UserProvider},
    hash::PasswordHash,
};
use laravel_rust_jwt_auth::{
    JwtAuthServiceProvider, JwtAuthenticate, JwtConfig, JwtManager, JwtSubject, RefreshOptions,
    core::generate_secret,
};
use serde_json::{Map, Value};

#[derive(Clone)]
struct Member(u64);

impl Authenticatable for Member {
    type Id = u64;

    fn auth_id(&self) -> u64 {
        self.0
    }
    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }
    fn remember_token(&self) -> Option<&str> {
        None
    }
}

impl JwtSubject for Member {
    fn jwt_identifier(&self) -> String {
        self.0.to_string()
    }
    fn jwt_custom_claims(&self) -> Map<String, Value> {
        Map::new()
    }
    fn jwt_subject_model(&self) -> &'static str {
        "App\\Models\\Member"
    }
}

struct Members;

impl UserProvider for Members {
    type User = Member;

    async fn find(&self, id: &u64) -> laravel::Result<Option<Member>> {
        Ok((*id == 42).then_some(Member(*id)))
    }

    async fn find_for_login(&self, _: &str) -> laravel::Result<Option<Member>> {
        Ok(None)
    }
    async fn update_password(&self, _: &Member, _: &PasswordHash) -> laravel::Result<()> {
        Ok(())
    }
    async fn update_remember_token(&self, _: &Member, _: &str) -> laravel::Result<()> {
        Ok(())
    }
}

async fn profile(Authenticated(member): Authenticated<Member>) -> String {
    member.auth_id().to_string()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut jwt = JwtConfig::default();
    jwt.secret = Some(generate_secret(64)?);

    let app = Application::configure()
        .replace_env([("APP_ENV", "testing")].into_iter().collect())
        .with_providers(|providers| {
            providers.add(JwtAuthServiceProvider::<Members>::new().with_config(jwt));
        })
        .with_services(|services| {
            services.instance(Members);
        })
        .with_routing(|routing, _| {
            routing.routes(|routes| {
                routes
                    .get("/profile", profile)
                    .middleware(JwtAuthenticate::<Members>::new());
            });
        })
        .try_create()?;

    app.boot().await.map_err(std::io::Error::other)?;
    app.scope(async || -> Result<(), Box<dyn std::error::Error>> {
        let jwt = laravel::resolve::<JwtManager>()
            .await
            .map_err(std::io::Error::other)?;
        let token = jwt.from_subject(&Member(42), "https://example.test")?;
        assert!(jwt.check(&token).await);

        let replacement = jwt.refresh(&token, RefreshOptions::default()).await?;
        assert!(jwt.check(&replacement).await);
        assert!(!jwt.check(&token).await);
        Ok(())
    })
    .await
}
```

The example uses a process-local blacklist in testing mode. Configure a shared, retaining cache for deployed applications. See [Configuration](configuration.md#custom-parser-chain-and-cache-store).

## Next steps

- Read [Configuration](configuration.md) to switch to asymmetric keys (`RS256`, `ES256`, `EdDSA`), adjust TTLs, or configure encrypted cookies.
- Read [Guard and middleware](guard-and-middleware.md) for login, logout, refresh, and token extraction details.
- Follow the [Cookbook](cookbook.md) for complete API authentication workflows.
