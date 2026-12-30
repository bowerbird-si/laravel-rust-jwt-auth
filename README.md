# laravel-rust-jwt-auth

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-rust-jwt-auth/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-rust-jwt-auth/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![crates.io](https://img.shields.io/crates/v/laravel-rust-jwt-auth?style=flat&logo=rust&label=crates.io)](https://crates.io/crates/laravel-rust-jwt-auth) [![docs.rs](https://img.shields.io/docsrs/laravel-rust-jwt-auth?style=flat&logo=docsdotrs&label=docs.rs)](https://docs.rs/laravel-rust-jwt-auth) [![PHP parity: full](https://img.shields.io/badge/parity-full%20%C2%B7%20112%20fixtures-brightgreen?style=flat&logo=php)](#php-parity) [![MSRV 1.99](https://img.shields.io/badge/MSRV-1.99-blue?style=flat&logo=rust)](#compatibility) [![Licence: MIT AND BSD-3-Clause](https://img.shields.io/badge/licence-MIT%20AND%20BSD--3--Clause-blue?style=flat)](#status-and-licence) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Rust port of [`php-open-source-saver/jwt-auth`](https://github.com/PHP-Open-Source-Saver/jwt-auth): JWT authentication guard, token signing, refresh, blacklisting, and HTTP parsers.

It aims to produce the same output as the PHP package on Laravel for Rust, and is tested against fixtures
that PHP itself generates.

**Status:** alpha.

## Quick start

```toml
[dependencies]
laravel-rust-jwt-auth = "0.4"
laravel-rust = { version = "0.7", default-features = false }
serde_json = "1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

```rust
//! Issue, verify, and refresh a JWT with Laravel for Rust.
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
    // An ephemeral key keeps this example self-contained. In an app, configure JWT_SECRET.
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

The same program is [`crates/laravel-rust-jwt-auth/examples/quickstart.rs`](https://github.com/bowerbird-si/laravel-rust-jwt-auth/blob/main/crates/laravel-rust-jwt-auth/examples/quickstart.rs);
CI builds and runs it.

## PHP parity

<!-- kit:parity -->
Follows [php-open-source-saver/jwt-auth](https://github.com/PHP-Open-Source-Saver/jwt-auth) 2.10.0 (commit `d0089327dc53`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| full | 63 | 50 | 13 | 0 | 112 | 2026-12-15 |

Fixtures are generated by PHP itself: PHP 8.5, illuminate/auth v13.46.0, illuminate/cache v13.46.0, illuminate/config v13.46.0, illuminate/container v13.46.0, illuminate/events v13.46.0, illuminate/http v13.46.0, illuminate/routing v13.46.0, illuminate/support v13.46.0, lcobucci/jwt 5.7.0, nesbot/carbon 3.15.2, php-open-source-saver/jwt-auth v2.10.0, symfony/http-foundation v8.2.1.

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-rust-jwt-auth/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

## Differences from PHP

- Storage, auth and signing providers use typed Rust services. The legacy Namshi provider
  and PHP-specific Lumen, Octane and `vendor:publish` hooks are omitted.
- An enabled blacklist rejects revoked tokens and returns storage errors to callers.
  Use a shared atomic cache that retains the generation and revocation records.
  Memory requires testing mode or `.allow_process_local_blacklist()`.
- Subject issuance rejects reserved custom claims and strips query strings and
  fragments from the issuer. Subject locking requires a matching `prv` by default.
  `allow_unbound_subject` supports migration of legacy tokens.
- `JWT_ISSUER` and `JWT_AUDIENCE` scope accepted tokens. Leeway is bounded by
  `MAX_LEEWAY_SECS` (3,600 seconds), and refresh preserves the checked audience.
- Configured `leeway` is applied consistently to `exp`, `nbf`, `iat`, and `refresh_ttl`.
- Laravel cache repositories use a 100-year TTL for permanent records. Clearing the blacklist
  switches the JWT cache namespace and preserves other application entries.
- The typed guard and manager replace the stateful token holder and authentication
  wrapper. `once`, `once_using_id`, and `by_id` return users without creating session
  state. Applications handle custom claim validation and authentication events.
- Use `--passphrase-file` or `--ask-passphrase` for encrypted private keys.

See the parity matrix for each upstream behavior and its evidence.

## Installation and configuration

See the [guide](https://github.com/bowerbird-si/laravel-rust-jwt-auth/blob/main/docs/index.md).

## Compatibility

<!-- kit:compatibility -->
| Crate | Framework | Lowest supported | Latest tested | MSRV |
| --- | --- | --- | --- | --- |
| `laravel-rust-jwt-auth` | `laravel-rust` 0.7 | 0.7.0 | 0.7.0 | 1.99 |
| `laravel-rust-jwt-auth-core` | none | — | — | 1.99 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
67 tests · 112 PHP fixtures · 3 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-go-jwt-auth`](https://github.com/bowerbird-si/laravel-go-jwt-auth): the Go version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Based on [php-open-source-saver/jwt-auth](https://github.com/PHP-Open-Source-Saver/jwt-auth) (MIT) and [lcobucci/jwt](https://github.com/lcobucci/jwt) (BSD-3-Clause). Their licence notices are in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: `MIT AND BSD-3-Clause`. See the [MIT licence](LICENSE).

- `laravel-rust-jwt-auth`: `MIT AND BSD-3-Clause`. See [NOTICE](https://github.com/bowerbird-si/laravel-rust-jwt-auth/blob/main/crates/laravel-rust-jwt-auth/NOTICE) and [LICENSES/](https://github.com/bowerbird-si/laravel-rust-jwt-auth/tree/main/crates/laravel-rust-jwt-auth/LICENSES/) for third-party licences.
- `laravel-rust-jwt-auth-core`: `MIT AND BSD-3-Clause`. See [NOTICE](https://github.com/bowerbird-si/laravel-rust-jwt-auth/blob/main/crates/laravel-rust-jwt-auth-core/NOTICE) and [LICENSES/](https://github.com/bowerbird-si/laravel-rust-jwt-auth/tree/main/crates/laravel-rust-jwt-auth-core/LICENSES/) for third-party licences.
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
