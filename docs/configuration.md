# Configuration

Configure `laravel-rust-jwt-auth` through `JWT_*` environment variables or a typed `JwtConfig` value passed to `JwtAuthServiceProvider`.

## Environment variables

`JwtConfig::from_env` reads the PHP-compatible environment variables and the Rust validation settings below.

| Variable | Field | Default | Notes |
| --- | --- | --- | --- |
| `JWT_SECRET` | `secret` | `None` | Shared secret for `HS256` (>= 32 bytes), `HS384` (>= 48 bytes), `HS512` (>= 64 bytes) |
| `JWT_PUBLIC_KEY` | `public_key` | `None` | Inline PEM or `file://path/to/public.pem` for asymmetric algorithms |
| `JWT_PRIVATE_KEY` | `private_key` | `None` | Inline PEM or `file://path/to/private.pem` for asymmetric algorithms |
| `JWT_PASSPHRASE` | `passphrase` | `None` | Passphrase for encrypted PKCS#8 private keys |
| `JWT_ALGO` | `core.algo` | `HS256` | One of `HS256`, `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `ES512`, `EdDSA` |
| `JWT_TTL` | `core.ttl` | `Some(60)` | Access token lifetime in minutes; set to `null`, `none`, or blank for non-expiring tokens |
| `JWT_REFRESH_TTL` | `core.refresh_ttl` | `Some(20160)` | Refresh window in minutes (14 days); set to `null`, `none`, or blank for unlimited refresh |
| `JWT_REFRESH_IAT` | `core.refresh_iat` | `false` | When `true`, refresh updates `iat` to the current time (rolling refresh window) |
| `JWT_LEEWAY` | `core.leeway` | `0` | Clock skew tolerance in seconds, from 0 to `MAX_LEEWAY_SECS` (3,600). Applies to `exp`, `nbf`, `iat`, and `refresh_ttl` |
| `JWT_BLACKLIST_ENABLED` | `core.blacklist_enabled` | `true` | Enables token revocation and invalidation on refresh and logout |
| `JWT_BLACKLIST_GRACE_PERIOD` | `core.blacklist_grace_period` | `0` | Seconds a revoked token remains accepted for concurrent in-flight requests |
| `JWT_LOCK_SUBJECT` | `core.lock_subject` | `true` | Embeds `prv = sha1(model_name)` and requires its match on guard lookup |
| `JWT_ALLOW_UNBOUND_SUBJECT` | `core.allow_unbound_subject` | `false` | Migration option for tokens without `prv` under subject locking |
| `JWT_ISSUER` | `expected_issuer` | `None` | Require an exact issuer match |
| `JWT_AUDIENCE` | `expected_audiences` | `[]` | Comma-separated audiences. Requires an intersection with the token audience |
| `JWT_DECRYPT_COOKIES` | `core.decrypt_cookies` | `false` | Decrypts JWT cookies using Laravel's cookie-name binding and the application encrypter |
| `JWT_COOKIE_KEY_NAME` | `core.cookie_key_name` | `"token"` | Cookie name inspected by the `Cookies` parser |
| `JWT_REQUIRED_CLAIMS` | `core.required_claims` | `iss,iat,exp,nbf,sub,jti` | Comma-separated list of claims required on every decoded payload |
| `JWT_PERSISTENT_CLAIMS` | `core.persistent_claims` | `[]` | Comma-separated custom claim names preserved across refreshes |
| `JWT_CACHE_STORE` | `cache_store` | `None` | Named Laravel cache store for the blacklist (uses the default store when unset) |
| `JWT_KEY_ID` | `key_id` | `None` | Optional protected JWS `kid` header emitted on newly signed tokens |

## Disabling `exp` or `refresh_ttl`

When you set `JWT_TTL=null` (or `JWT_TTL=none` in programmatic `Env` instances), `exp` is omitted from newly issued tokens. Remove `exp` from `JWT_REQUIRED_CLAIMS` as well so decoded tokens pass validation:

```shellscript
JWT_TTL=null
JWT_REQUIRED_CLAIMS=iss,iat,nbf,sub,jti
```

Setting `JWT_REFRESH_TTL=null` removes the upper bound on how long after `iat` a token may be refreshed. Keep `JWT_BLACKLIST_ENABLED=true` whenever you disable `JWT_TTL` or `JWT_REFRESH_TTL`.

## Asymmetric algorithms and key formats

Supported algorithms and key requirements:

| Algorithm | Key type | Minimum strength | Signature format |
| --- | --- | --- | --- |
| `HS256` / `HS384` / `HS512` | Shared secret | 32 / 48 / 64 bytes | HMAC-SHA256 / 384 / 512 |
| `RS256` / `RS384` / `RS512` | RSA PEM (PKCS#8 or PKCS#1) | 2048 to 8192 bits | RSASSA-PKCS1-v1_5 |
| `ES256` / `ES384` / `ES512` | EC PEM (P-256 / P-384 / P-521) | Curve-fixed | IEEE P1363 `R \|\| S` (64 / 96 / 132 bytes) |
| `EdDSA` | Ed25519 PEM or raw 32/64-byte key | 256-bit curve | Ed25519 (64 bytes) |

`JWT_PRIVATE_KEY` and `JWT_PUBLIC_KEY` accept inline PEM strings or `file://` URIs pointing to PEM files on disk. Encrypted PKCS#8 private keys are decrypted using `JWT_PASSPHRASE`.

## Programmatic configuration and limits

Pass a `JwtConfig` directly to `JwtAuthServiceProvider::with_config` when you want to build configuration in code or tune parser limits:

```rust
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
```

Invalid configurations (such as out-of-range leeway, zero size limits, missing secrets, weak keys, or mismatched key types) fail at application boot with `Error::InvalidConfig`, `Error::SecretMissing`, or `Error::InvalidKey`.

## Custom parser chain and cache store

By default, `LaravelRequestParser` inspects incoming requests in the same order as PHP:

1. `AuthHeaders` (`Authorization: Bearer <token>`)
2. `QueryString` (`?token=...`)
3. `InputSource` (form or JSON body field `token` after middleware calls `request.load_input().await?`)
4. `RouteParams` (route parameter `token`)
5. `Cookies` (cookie named by `cookie_key_name`)

Restrict or reorder this chain with `JwtAuthServiceProvider::with_parser_chain` when your API only accepts `Authorization` headers or encrypted cookies. Use a shared, atomic store that retains revocations and the JWT namespace generation for their full lifetime. The automatic Laravel cache setup rejects `discard` and `failover` at boot. It accepts `memory` in `APP_ENV=testing` or with `.allow_process_local_blacklist()`. Choose an explicit cache repository with `with_cache_store` or an `AsyncBlacklistStorage` with `with_storage` if you manage storage yourself. Cache-backed operations need an application scope.

When `JWT_ISSUER` is set, the provider uses it as the guard's issuer. Subject issuance strips query and fragment components, so use a canonical issuer URL. An `aud` claim may be a nonempty string or a nonempty array of nonempty strings. If you configure `JWT_AUDIENCE`, include a matching `aud` in subject or inline custom claims at issuance. A token carrying `aud` requires a configured audience match, and refresh preserves the claim.
