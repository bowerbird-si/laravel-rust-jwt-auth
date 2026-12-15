# Guard and middleware

Authenticate requests with `JwtGuard`, protect routes with the four built-in middlewares, manage token refresh and blacklisting, and generate keys with the console commands.

## `JwtGuard` and Laravel `RequestGuard`

`JwtGuard<P>` implements `laravel::auth::RequestGuard` for any `P: UserProvider` whose `User` implements `JwtSubject`. You can use it directly with the framework's `Authenticate::via` middleware or through the package's `JwtAuthenticate` middleware:

```rust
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
```

`JwtGuard` exposes the same authentication operations as PHP's `JWTGuard`:

- `attempt(login, password)` — looks up the user through `UserProvider::find_for_login`, verifies the password hash in constant time, and returns `Ok(Some(token))` on success.
- `validate(login, password)` — verifies credentials without issuing a token.
- `once(login, password)` / `once_using_id(id)` / `by_id(id)` — verifies credentials or loads a user by ID and returns `Option<User>` without session state.
- `login(user)` / `login_with_claims(user, extra)` / `token_by_id(id)` — issues a signed token for a user.
- `user(request)` / `user_or_fail(request)` / `id(request)` / `payload(request)` — extracts, validates, and resolves the authenticated user or decoded payload from the current request.
- `refresh(token, options)` / `invalidate(token, force_forever)` / `logout(token, force_forever)` / `logout_request(request, force_forever)` — refreshes or revokes tokens.
- `with_ttl(ttl)` / `with_claims(claims)` — returns a derived guard copy with overridden TTL or extra claims for a single call without mutating shared state. Subject and inline custom claims that use `sub`, `prv`, `jti`, `iss`, `iat`, `nbf`, or `exp` return `Error::InvalidClaim`.

When `lock_subject` is enabled (the default), `JwtGuard` embeds `prv = sha1(user.jwt_subject_model())` at issuance and compares it in constant time against `P::User::jwt_subject_model()` on every request. A missing, malformed, or mismatched `prv` returns `Ok(None)`. Set `allow_unbound_subject` for a migration window if you need to accept legacy tokens that omit `prv`. A token with `prv` is checked even when `lock_subject` is disabled.

## Middleware

Four middlewares match PHP's `jwt.auth`, `jwt.check`, `jwt.refresh`, and `jwt.renew` aliases:

| Middleware | PHP alias | Behavior |
| --- | --- | --- |
| `JwtAuthenticate<P>` | `jwt.auth` | Requires a valid token and existing user; attaches `Authenticated<P::User>` and `JwtClaims` to the request; returns `401 Unauthorized` with `WWW-Authenticate: jwt-auth` on failure |
| `JwtCheck<P>` | `jwt.check` | Attaches `Authenticated<P::User>` and `JwtClaims` when a valid token is present; clears JWT claims and proceeds without JWT authentication when the token is absent or invalid; returns 503 for storage errors and 500 for user provider errors |
| `JwtRefreshToken<P>` | `jwt.refresh` | Validates and refreshes the request's token, runs the handler, and attaches `Authorization: Bearer <new_token>` and `Cache-Control: no-store` to responses below 400 |
| `JwtAuthenticateAndRenew<P>` | `jwt.renew` | Installs the JWT user, refreshes the token, then runs the handler. Attaches renewal headers to responses below 400 |

Handlers behind `JwtAuthenticate`, `JwtCheck`, or `JwtAuthenticateAndRenew` can inspect decoded claims from the `JwtClaims` request extension alongside `Authenticated<User>`. JWT authentication replaces any previously cached Laravel session principal for that user type. `JwtAuthenticateAndRenew` is a Laravel middleware group so authentication and refresh run in that order. A refresh failure returns 401 before the handler runs.

## Refresh flow and blacklist grace period

`JwtManager::refresh` accepts `RefreshOptions`:

- `force_forever: bool` — permanently revokes the previous token (bypassing any configured grace period).
- `reset_claims: bool` — when `true`, retains `sub`, `prv`, `aud`, `iat` (unless `refresh_iat` is `true`), `persistent_claims`, and `extra_claims`; when `false`, preserves prior custom claims before applying `extra_claims` and regenerating `jti`, `nbf`, and `exp`.
- `extra_claims: Map<String, Value>` — adds or overrides custom claims on the refreshed token. An attempt to replace `aud` returns `Error::InvalidClaim`.

When `blacklist_enabled` is `true`, revoking a token stores its `jti` in the cache with `add_if_absent` (backed by Laravel `Repository::add`) so concurrent refreshes cannot extend an existing `blacklist_grace_period` deadline. Calling `invalidate(..., true)` or `logout(..., true)` writes a permanent marker that takes effect immediately. Revocation is available while the token is still valid for access or refresh. With zero grace, a second refresh of the same token fails even on a worker whose wall clock is behind.

## Console commands

`JwtAuthServiceProvider` registers two Artisan-style commands:

- `jwt:secret [--show] [--always-no] [--force] [--env-file PATH]` — generates a 64-character CSPRNG secret and writes `JWT_SECRET` and `JWT_ALGO=HS256`.
- `jwt:generate-certs --algo rsa|ec|ed25519 [--bits 2048..8192] [--sha 256|384|512] [--curve prime256v1|secp384r1|secp521r1] [--dir PATH] [--passphrase-file PATH | --ask-passphrase] [--force] [--env-file PATH]` — generates asymmetric PEM keypairs (writing private keys with mode `0600` on Unix) and updates `JWT_ALGO`, `JWT_PRIVATE_KEY`, `JWT_PUBLIC_KEY`, and `JWT_PASSPHRASE`.

Use `--passphrase-file -` to read from stdin. File and stdin input drop trailing CR and LF characters. `--ask-passphrase` prompts without echo. Empty passphrases fail before any key or configuration files are written.
