# Troubleshooting

Diagnose common configuration, key loading, token validation, refresh, blacklist, and cookie errors in `laravel-rust-jwt-auth`.

## Error reference

| Error variant | Typical cause | Fix |
| --- | --- | --- |
| `Error::SecretMissing` | `JWT_ALGO` is `HS256`/`HS384`/`HS512` and `JWT_SECRET` is unset or empty | Run `jwt:secret` or set `JWT_SECRET` to at least 32/48/64 bytes |
| `Error::InvalidKey` | HMAC secret shorter than RFC 7518 minimum, RSA key < 2048 or > 8192 bits, wrong PEM format/passphrase, or wrong curve for `ES256`/`ES384`/`ES512` | Check key length, curve (`P-256`/`P-384`/`P-521`), `JWT_PASSPHRASE`, and `file://` path permissions |
| `Error::UnsupportedAlgorithm` | An application directly parses an unsupported JWS algorithm | Set `JWT_ALGO` to `HS256`, `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `ES512`, or `EdDSA` |
| `Error::InvalidConfig` | Invalid environment values (including an unknown `JWT_ALGO`), leeway outside 0–3,600 seconds, zero size or depth limits, or an empty cookie name | Verify `JWT_*` environment values and `CoreConfig` fields |
| `Error::TokenInvalid` | Malformed token segments, signature mismatch, `alg` mismatch, unknown `kid`, duplicate JSON keys, future `nbf`, invalid issuer or audience, missing required claim, or cookie decryption failure | Confirm client and server share the same algorithm/key, check server clock skew (`JWT_LEEWAY`), and inspect `JWT_REQUIRED_CLAIMS` |
| `Error::InvalidClaim` | A timestamp has the wrong JSON type, `iat` exceeds current time plus leeway, or custom claims attempt to override a protected claim | Check server clocks and use integer Unix timestamps. Remove reserved keys from custom claims |
| `Error::TokenExpired` | `exp + leeway < now` on standard decode, or `iat + refresh_ttl * 60 + leeway < now` on refresh | Refresh within `JWT_REFRESH_TTL` or re-authenticate the user |
| `Error::TokenBlacklisted` | Token `jti` was revoked and its `blacklist_grace_period` has elapsed (or it was revoked forever) | Issue a new token via login |
| `Error::BlacklistDisabled` | `invalidate` called while `JWT_BLACKLIST_ENABLED=false` | Enable `JWT_BLACKLIST_ENABLED=true` if your app revokes tokens |
| `Error::UserNotDefined` | `JwtGuard::user_or_fail` called on a request with no valid user or mismatched `prv` claim | Ensure the token is present, valid, and matches the provider's `jwt_subject_model()` |
| `Error::Storage` | Cache store unreachable, unable to persist writes, or missing its initialized namespace generation | Point `JWT_CACHE_STORE` at a persistent, shared atomic cache driver (such as Redis or database) |
| `Error::UserProvider` | `UserProvider::find` or `find_for_login` returned an error | Check database/repository connectivity |

## Frequent issues

### Tokens from PHP fail verification in Rust

- **Symptom:** `JwtGuard::user` returns `None` or `JwtManager::decode` returns `Error::TokenInvalid` for a token signed by PHP.
- **Cause:** Usually one of three mismatches: different `JWT_ALGO`, missing or mismatched `prv`, or a PHP signing secret shorter than 32/48/64 bytes.
- **Fix:** Confirm both sides use the same algorithm and key material, and make `JwtSubject::jwt_subject_model()` return PHP's exact class name (for example `App\Models\User`). For a legacy token that omits `prv`, use `JWT_ALLOW_UNBOUND_SUBJECT=true` only during migration.

### Concurrent requests fail right after a token refresh

- **Symptom:** Parallel browser or mobile requests carrying the previous token receive `401 Unauthorized` immediately after one request refreshes the token.
- **Cause:** `JWT_BLACKLIST_GRACE_PERIOD` defaults to `0`, so the old token is revoked immediately on refresh.
- **Fix:** Set `JWT_BLACKLIST_GRACE_PERIOD=15` (or another short window in seconds) so in-flight requests succeed while replay after the grace window is rejected.

### `CacheBlacklistStorage` fails with `Error::Storage` on logout

- **Symptom:** `invalidate` or `logout` returns `Error::Storage` in tests or local development.
- **Cause:** The store is unavailable, the generation key was evicted, or the call ran outside `app.scope(...)`.
- **Fix:** Run cache-backed calls inside `app.scope(...)` and use a retaining shared `database` or `redis` store. Retain the namespace generation and records through restarts. Memory is available in testing or with `.allow_process_local_blacklist()`.

### `JWT_TTL=null` still sets a 60-minute expiry in tests

- **Symptom:** Passing `("JWT_TTL", "null")` into an in-memory `laravel::config::Env` still produces `ttl = Some(60)`.
- **Cause:** `laravel::config::Env` normalizes blank and `null` strings to absent keys; the fallback checks process env and `.env`.
- **Fix:** Pass `("JWT_TTL", "none")` in programmatic `Env` builders, or set `config.core.ttl = None` on `JwtConfig`.
