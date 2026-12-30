# Threat model: `laravel-rust-jwt-auth`

This document defines the security boundaries, threats, and mitigations for `laravel-rust-jwt-auth-core` and `laravel-rust-jwt-auth`.

## 1. Scope and trust boundaries

- **Untrusted inputs:**
  - Compact JWS strings received via HTTP `Authorization` headers, query parameters, form/JSON bodies, route parameters, or cookies.
  - JWS protected headers (`alg`, `typ`, `kid`, arbitrary extra fields), JWS payloads (claims JSON), and JWS signatures.
  - Encrypted cookie payloads when `decrypt_cookies` is enabled.
  - Environment-provided configuration values (`JWT_SECRET`, `JWT_PUBLIC_KEY`, `JWT_PRIVATE_KEY`, `JWT_PASSPHRASE`, `JWT_ALGO`, `JWT_TTL`, `JWT_REFRESH_TTL`, `JWT_LEEWAY`, `JWT_ISSUER`, `JWT_AUDIENCE`, `JWT_BLACKLIST_GRACE_PERIOD`).
- **Trusted assets:**
  - Symmetric HMAC secrets (`HS256`, `HS384`, `HS512`) and asymmetric private keys (`RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `ES512`, `EdDSA`).
  - Public verification keys and keyrings (`kid` -> verifying key map).
  - Blacklist storage entries (`jti` -> revocation record with grace deadline or permanent marker).
  - Subject identity binding (`sub` and `prv` model hash) and user lookup through the application's `UserProvider`.

## 2. Threats and mitigations

### T1. Algorithm confusion and `alg: none` bypass
- **Attack:** Attacker sends `{"alg":"none"}` with an empty signature, changes `RS256` to `HS256` and signs with the server's RSA public key PEM, or swaps algorithms within a family (`ES256` vs `ES384`, `HS256` vs `HS384`).
- **Mitigation:**
  - The verifier is constructed with an explicit configured `Algorithm` and a strongly typed `VerifyingKey` bound to that exact algorithm (`Hmac`, `Rsa`, `EcdsaP256`, `EcdsaP384`, `EcdsaP521`, `Ed25519`).
  - `alg: none` (any case) and unknown/missing `alg` headers are rejected unconditionally before signature verification.
  - The token header's `alg` MUST exactly equal the verifier's configured `Algorithm`. The token header never selects the verification algorithm or key type.
  - Asymmetric PEM keys cannot be used with HMAC verifiers, and HMAC secrets cannot be used with asymmetric verifiers.

### T2. Key ID (`kid`) injection and key substitution
- **Attack:** Attacker supplies a malicious `kid` header (path traversal `../../etc/passwd`, SQL/command metacharacters, oversized strings, or an unknown `kid`) to redirect key loading or force fallback to an unintended key.
- **Mitigation:**
  - `kid` is never used as a filesystem path, SQL fragment, or shell argument.
  - When a `KeyResolver` / keyring is configured, `kid` must be a non-empty UTF-8 string bounded in length (<= 256 bytes) containing only printable ASCII without path separators (`/` or `\`) or NUL bytes, looked up by exact match in the in-memory keyring.
  - Unknown or missing `kid` (when keyring resolution is active) fails closed with `Error::TokenInvalid`.
  - Each resolved key carries its own `Algorithm` and must match the token header `alg` and allowed algorithms.

### T3. Weak cryptographic keys and short secrets
- **Attack:** Deployment uses an empty or short HMAC secret (e.g., 16 bytes for HS256) or a 1024-bit RSA key susceptible to brute-force or factorization.
- **Mitigation:**
  - Symmetric HMAC secrets enforce RFC 7518 Section 3.2 minimums: `HS256 >= 32 bytes`, `HS384 >= 48 bytes`, `HS512 >= 64 bytes`.
  - RSA keys enforce a minimum modulus size of `2048` bits (rejecting 1024-bit keys) and a maximum modulus size of `8192` bits to prevent CPU DoS.
  - ECDSA keys enforce exact curve matching (`ES256` -> P-256 / 64-byte IEEE P1363 signature, `ES384` -> P-384 / 96-byte signature, `ES512` -> P-521 / 132-byte signature).
  - `EdDSA` enforces 32-byte Ed25519 keys and 64-byte signatures.
  - `jwt:secret` generates 64 alphanumeric characters from OS CSPRNG (`getrandom`).

### T4. Timing side channels
- **Attack:** Attacker probes HMAC signature verification or `prv` claim checks via response timing.
- **Mitigation:**
  - HMAC verification uses `hmac::Mac::verify_slice` (backed by `subtle::ConstantTimeEq`).
  - `prv` subject-model hash comparison uses `subtle::ConstantTimeEq`.

### T5. Token parsing DoS and JSON ambiguities
- **Attack:** Attacker sends multi-megabyte tokens, deeply nested JSON claims, non-canonical base64url padding/trailing bits, or duplicate JSON keys (`{"sub":"attacker","sub":"victim"}`) to confuse validators or exhaust memory/stack.
- **Mitigation:**
  - Strict maximum token byte length (default 16 KiB, configurable).
  - Strict 3-segment structure check with no whitespace or empty segments (`TokenValidator`).
  - Strict unpadded base64url decoding (`URL_SAFE_NO_PAD`, rejecting non-canonical trailing bits and padding).
  - Duplicate JSON object keys in header and payload are rejected at parse time.
  - JSON nesting depth is bounded (default max depth 32).

### T6. Clock skew, timestamp overflow, and claim bypass
- **Attack:** Attacker supplies extreme `iat`/`nbf`/`exp` values (overflowing `i64` arithmetic with `leeway` or `refresh_ttl`), non-integer types (`exp: "9999999999"`, `exp: true`, `exp: null`), or omits required claims (`sub`, `exp`, `jti`).
- **Mitigation:**
  - All timestamp claims (`iat`, `nbf`, `exp`) must be JSON integers (`i64`); floats, strings, booleans, arrays, and objects are rejected.
  - All time arithmetic (`exp + leeway`, `nbf - leeway`, `iat - leeway`, `iat + refresh_ttl * 60`) uses checked `i64` arithmetic; overflow fails closed as `Error::TokenInvalid` or `Error::TokenExpired`.
  - `leeway` is limited to `MAX_LEEWAY_SECS` (3,600 seconds). Access and refresh both enforce `nbf`. An issuer policy compares `iss` exactly, and an audience claim requires at least one configured audience match. Refresh preserves the checked audience.
  - Every required claim must exist. `sub` accepts a nonempty string or a legacy integer. `jti` must be a nonempty string.
  - Test clock injection is available strictly through explicit test/clock hooks, never via environment variables or request headers.

### T7. Blacklist and refresh races, revocation bypass
- **Attack:** Concurrent refresh or logout requests race to overwrite an earlier revocation's `valid_until` deadline, extending a revoked token's grace period; or a token is reused after logout/refresh; or a misconfigured flag silently ignores blacklist hits.
- **Mitigation:**
  - Blacklist storage uses atomic `add_if_absent` semantics (`put_if_absent` / `Repository::add` in Laravel cache) so an existing entry's `valid_until` is never extended.
  - `add_forever` overwrites any grace entry with a permanent revocation marker so `logout(force_forever: true)` immediately overrides an active grace window.
  - `Manager::refresh` verifies the token is not blacklisted BEFORE issuing the replacement, atomically inserts the old token into the blacklist before returning the new token, and refuses to refresh a token whose `jti` cannot be blacklisted when `blacklist_enabled` is true.
  - Blacklist revocation is always fail-closed when `blacklist_enabled` is true: a revoked token returns `Error::TokenBlacklisted` (never silently accepted).
  - `Manager` is stateless across calls (each call selects `Standard`, `Refresh`, or `Revocation`). Revocation permits an expired token within the refresh window and an access token outside the refresh window.
  - Zero-grace entries deny use independently of worker clocks. Laravel cache keys use `jwt:bl:v1:<generation>:<sha256(jti)>` with a retained versioned generation key. If an initialized storage instance observes a missing generation, it returns `Error::Storage`. Operators must use a shared, atomic store that retains both the generation and revocation records. Automatic cache setup rejects discard and failover drivers and requires an explicit memory opt-in outside testing.

### T8. Cross-model subject impersonation
- **Attack:** An application with two user models (`User` and `Admin`) that share numeric IDs (`id = 1`) accepts a `User` token on an `Admin` guard.
- **Mitigation:**
  - `lock_subject` defaults to `true`, embedding `prv = sha1(model_name)` at issuance.
  - `JwtGuard` verifies `prv` against its provider's model identifier in constant time; unbound tokens and mismatches fail closed (`None` / `401`). `allow_unbound_subject` is a migration option for absent bindings. A present binding is checked even with `lock_subject` disabled. Subject issuance rejects reserved custom claims.

### T9. Secret and token leakage in logs, errors, and memory
- **Attack:** Raw JWTs, HMAC secrets, private key PEMs, or passphrases leak into error strings, `Debug` output, panic messages, or application logs.
- **Mitigation:**
  - `Secret`, `SigningKey`, `Token`, and `JwtConfig` implement custom `Debug` that redacts secret/token values (`[REDACTED]`).
  - Secret byte buffers implement `Zeroize` / `ZeroizeOnDrop`. Certificate generation accepts passphrases through a file, stdin, or a no-echo prompt to keep them out of argv.
  - `Error` variants never embed raw token strings, signatures, secrets, private keys, or passphrases.
  - Library crates enforce `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used)]`.

### T10. Transport exposure (query strings, cookies, route params)
- **Attack:** Tokens passed in URLs (`QueryString`, `RouteParams`) leak into server access logs and `Referer` headers; tokens in unencrypted or non-`HttpOnly` cookies risk XSS/CSRF exposure.
- **Mitigation:**
  - Documented security guidance recommends `Authorization: Bearer` headers or `HttpOnly; Secure; SameSite` encrypted cookies (`decrypt_cookies = true`) and trimming the parser chain when URL/body token sources are not needed.
  - `AuthHeaders` rejects control characters (`\r`, `\n`, NUL) in parsed tokens.
  - `Cookies` fails closed with `Error::TokenInvalid` if ciphertext fails Laravel's decryption or cookie-name binding. Subject issuance strips query and fragment components before signing the issuer.

## 3. Fuzzing plan

Fuzz targets in `fuzz/` exercise these inputs.
1. `fuzz_jwt_decode`: arbitrary byte/string inputs fed to compact JWT parsing, header/payload duplicate-key JSON decoding, and verification with the configured test keys.
2. `fuzz_auth_header`: arbitrary HTTP header strings fed to `AuthHeaders` parsing and token structure validation.
3. `fuzz_payload_validate`: arbitrary bytes fed to the production bounded JSON visitor before `PayloadValidator` and claim comparisons.

Committed seed corpora live under `fuzz/corpus/<target>/`. Seed replay exercises a fixed corpus. Sustained fuzzing uses libFuzzer to generate new inputs. Laravel integration tests cover query, body, route, and cookie extraction, including name-bound cookie decryption.

The provider registers token field names with the framework's old input exclusions. Key, passphrase and dotenv file reads check the opened handle and use nonblocking open on Unix. Writes go through staged regular files.
