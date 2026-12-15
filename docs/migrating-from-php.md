# Migrating from PHP

Map classes, configuration keys, middleware aliases, commands, and exceptions from `php-open-source-saver/jwt-auth` v2.10.0 to `laravel-rust-jwt-auth`.

## Side-by-side example

In PHP (`php-open-source-saver/jwt-auth`):

```php
// config/auth.php: 'guards' => ['api' => ['driver' => 'jwt', 'provider' => 'users']]
$token = auth('api')->attempt(['email' => $email, 'password' => $password]);
$user = auth('api')->user();
$newToken = auth('api')->refresh();
auth('api')->logout(true);
```

In Rust (`laravel-rust-jwt-auth`):

```rust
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
```

## Class and API mapping

| PHP (`PHPOpenSourceSaver\JWTAuth`) | Rust (`laravel-rust-jwt-auth`) | Notes |
| --- | --- | --- |
| `Contracts\JWTSubject` | `JwtSubject` | Adds `jwt_subject_model(&self) -> &'static str` for `prv` locking |
| `JWTGuard` | `JwtGuard<P>` | Implements `laravel::auth::RequestGuard`; immutable per-request builder methods `with_ttl` / `with_claims` |
| `Manager` | `JwtManager` (async) / `core::Manager` (sync) | Stateless across requests; no mutable `refreshFlow` flag |
| `Blacklist` | `AsyncBlacklist` / `core::Blacklist` | Atomic `add_if_absent` prevents grace-window extension |
| `Payload` | `Payload` | Immutable claim map with typed getters and `matches` / `matches_strict` |
| `Token` | `Token` | Validated 3-segment compact JWS with redacted `Debug` |
| `Providers\JWT\Lcobucci` | `JwtSigner` / `JwtVerifier` / `Keyring` | Supports HS256/384/512, RS256/384/512, ES256/384/512, and EdDSA |
| `Providers\Storage\Illuminate` | `CacheBlacklistStorage` | Uses `laravel::cache::Repository` with generation-prefixed keys |
| `Http\Parser\Parser` | `ParserChain` / `LaravelRequestParser` | Same default chain order (headers, query, input, route, cookies) |
| `Http\Middleware\Authenticate` (`jwt.auth`) | `JwtAuthenticate<P>` | Returns 401 with `WWW-Authenticate: jwt-auth` |
| `Http\Middleware\Check` (`jwt.check`) | `JwtCheck<P>` | Optional authentication; guests proceed |
| `Http\Middleware\RefreshToken` (`jwt.refresh`) | `JwtRefreshToken<P>` | Sets `Authorization: Bearer <new>` and `Cache-Control: no-store` |
| `Http\Middleware\AuthenticateAndRenew` (`jwt.renew`) | `JwtAuthenticateAndRenew<P>` | Authenticates and renews before running the handler. Adds renewal headers on responses below 400 |
| `php artisan jwt:secret` | `JwtSecretCommand` (`jwt:secret`) | Supports `--show`, `--always-no`, `--force`, `--env-file` |
| `php artisan jwt:generate-certs` | `JwtGenerateCertsCommand` (`jwt:generate-certs`) | Supports `rsa` (>= 2048 bits), `ec`, and `ed25519` |

## Exception to `Error` mapping

| PHP exception | Rust `Error` variant |
| --- | --- |
| `TokenInvalidException` | `Error::TokenInvalid` |
| `InvalidClaimException` | `Error::InvalidClaim` |
| `TokenExpiredException` | `Error::TokenExpired` |
| `TokenBlacklistedException` | `Error::TokenBlacklisted` |
| `SecretMissingException` | `Error::SecretMissing` |
| `UserNotDefinedException` | `Error::UserNotDefined` |
| `JWTException` | `Error::UnsupportedAlgorithm`, `Error::InvalidKey`, `Error::Signing`, `Error::InvalidConfig`, `Error::BlacklistDisabled`, `Error::Storage`, `Error::UserProvider`, `Error::Randomness` |

## Deliberate differences from PHP

Every diverged row in [`parity.toml`](../parity.toml) is listed here:

1. **Typed services instead of PHP class strings (`config.providers`, `provider.publish_and_lumen`):** Register `JwtAuthServiceProvider<P>` and configure storage, parser chains, or keyrings with typed Rust builders instead of `config/jwt.php` class-name strings, `vendor:publish`, Lumen bindings, or Octane facade clearing.
2. **No legacy Namshi driver (`jwt.namshi_provider`):** Signing and verification use pure-Rust RustCrypto crates matching `Lcobucci` and `lcobucci/jwt` 5.7.0.
3. **Fail-closed revocation (`config.show_black_list_exception`, `manager.decode_blacklist_bypass`):** When `blacklist_enabled` is `true`, public `decode` (including `decode_without_blacklist`) always rejects revoked tokens with `Error::TokenBlacklisted`. Errors are returned to callers.
4. **No Lumen route parser (`parser.lumen_route_params`):** Use `RouteParams` for Laravel for Rust route parameter extraction.
5. **Stateless `once` and `once_using_id` (`guard.once_stateless`):** `JwtGuard::once`, `once_using_id`, and `by_id` return `Ok(Option<User>)` directly without mutating per-guard session state.
6. **Consistent `iat` leeway:** Configured `leeway` is applied consistently to `exp`, `nbf`, `iat`, and `refresh_ttl` during decode and validation.
7. **Cache permanence and flushing (`storage.laravel_cache`):** Permanent revocations use a 100-year TTL on `laravel::cache::Repository`, and `clear()` advances a JWT-only namespace generation key and preserves unrelated application cache entries. Use a retaining, shared cache for workers that serve the same tokens.

8. **Explicit tokens (`jwt.stateful_token_holder`, `jwt.auth_facade`):** Use `JwtGuard<P>` and `JwtManager` for credential lookup, issuance, and validation. Pass a `Token` explicitly. Use `from_subject` to issue and `Payload::get` to look up a claim.
9. **Application events and claim types (`guard.events`, `claims.factory_extend`):** Use typed guard and middleware results to dispatch application events. Validate custom `serde_json::Value` claims in your application.
10. **Reserved claims and subject locking (`claims.custom_and_overwrite`, `claims.subject_lock_prv`):** Reserved issuance keys are rejected in subject and inline claims. The default requires `prv` when subject locking is enabled. Set `JWT_ALLOW_UNBOUND_SUBJECT=true` to accept tokens that omit it during migration.
11. **Passphrase input:** Use `--ask-passphrase` or the Rust-specific `--passphrase-file PATH` (`--passphrase-file -` for stdin) with `jwt:generate-certs`. The PHP CLI `--passphrase` literal argument is omitted.
12. **HTTP headers, body input, and encrypted cookies:** `AuthHeaders` reads HTTP headers in the Laravel adapter (while the core `HttpRequestView` trait also supports alternate server variables). Body token extraction (`InputSource`) reads input already loaded by application middleware (`Request::load_input`). When `decrypt_cookies` is `true`, Laravel for Rust verifies name-bound cookies via `laravel_rust_http::cookie::decrypt_value`.

## Migration traps

- **Tokens carrying `aud`:** By default, a token carrying an `aud` claim requires a matching entry in `JWT_AUDIENCE` (per RFC 7519 §4.1.3), even if the PHP application previously did not validate audiences. Configure `JWT_AUDIENCE` before verifying PHP tokens that include `aud`.
- **Programmatic `Env` and `JWT_TTL=null`:** In `.env` files or process environment variables, `JWT_TTL=null` or `JWT_TTL=` disables expiry as in PHP. When constructing a programmatic `laravel::config::Env` in tests, pass `"none"` because `Env` strips blank and `null` literals.
- **Subject model name (`prv`):** Tokens issued by PHP compute `prv` as `sha1(get_class($user))` (for example `App\Models\User`). Return that exact string from `JwtSubject::jwt_subject_model()` if Rust and PHP services share tokens with `lock_subject = true`.
- **Short secrets and 1024-bit RSA keys:** `HS256`, `HS384`, and `HS512` require at least 32, 48, and 64 bytes respectively, and RSA keys require 2048 to 8192 bits. Rotate shorter keys before migrating.
