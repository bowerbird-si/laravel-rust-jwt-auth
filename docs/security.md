# Security

Review the trust boundaries, cryptographic checks, revocation guarantees, and application responsibilities for `laravel-rust-jwt-auth`.

For vulnerability reporting and supported versions, see [SECURITY.md](../SECURITY.md). The full threat analysis lives in [design/threat-model.md](../design/threat-model.md).

## What the package enforces

- **No algorithm confusion:** Each `JwtVerifier` and `Keyring` entry is bound to an explicit `Algorithm` and matching key type (`Hmac`, `Rsa`, `P256`, `P384`, `P521`, `Ed25519`). `alg: none` (any case), missing `alg`, and header/key algorithm mismatches are rejected before signature verification.
- **Key strength minimums:** `HS256`, `HS384`, and `HS512` require secrets of at least 32, 48, and 64 bytes (RFC 7518 Section 3.2). RSA keys require 2048 to 8192 bits.
- **Safe `kid` handling:** `Keyring` validates `kid` as non-empty printable ASCII up to 256 bytes without `/`, `\`, or NUL bytes, performs exact in-memory lookup, never touches the filesystem, and fails closed on unknown or missing `kid`.
- **Strict parsing and bounded work:** Compact JWS inputs are limited to `max_token_bytes` (default 16 KiB) and `max_json_depth` (default 32), require exact 3-segment structure with unpadded canonical base64url, reject duplicate JSON keys in header and payload, and reject non-integer timestamps or arithmetic overflow.
- **Constant-time comparisons:** HMAC verification uses `hmac::Mac::verify_slice` and `prv` subject-model comparison uses `subtle::ConstantTimeEq`.
- **Fail-closed revocation:** When `blacklist_enabled` is `true`, revoked tokens always fail with `Error::TokenBlacklisted`. Blacklist insertion uses atomic `add_if_absent` (`Repository::add` on Laravel cache) so concurrent refreshes cannot extend an existing `blacklist_grace_period`. `put_forever` verifies persistence so a `discard` cache driver cannot silently drop revocations.
- **Redaction and memory hygiene:** `Secret`, `SigningKey`, `VerifyingKey`, `Token`, and `JwtConfig` redact sensitive values in `Debug` output; `Error` variants never embed raw tokens, signatures, secrets, private keys, or passphrases; secret buffers zeroize on drop.
- **No unsafe code:** Both crates enforce `#![forbid(unsafe_code)]`, deny `clippy::unwrap_used` and `clippy::expect_used` in library code, and ship three `libFuzzer` targets (`fuzz_jwt_decode`, `fuzz_auth_header`, `fuzz_payload_validate`).

## What your application must still do

- **Prefer headers or `HttpOnly; Secure; SameSite` encrypted cookies:** URL query strings (`QueryString`) and route parameters (`RouteParams`) can leak tokens into access logs and `Referer` headers. Restrict `ParserChain` with `JwtAuthServiceProvider::with_parser_chain` when you do not need URL or body token extraction.
- **Use a shared, atomic cache store in multi-node deployments:** Configure `JWT_CACHE_STORE` with a shared backend (such as Redis or database) rather than per-process memory so revocations apply across every server instance.
- **Keep `JWT_TTL` and `JWT_REFRESH_TTL` finite:** Avoid setting `JWT_TTL=null` or `JWT_REFRESH_TTL=null` unless you have an active revocation workflow and monitor blacklist storage capacity.
- **Rate-limit authentication endpoints:** Apply rate limiting to login and token refresh routes to slow credential stuffing and refresh probing.
- **Protect private keys on disk:** Keep PEM files outside the web root with mode `0600` (`jwt:generate-certs` sets `0600` automatically on Unix) and encrypt private keys with a passphrase when stored on disk.
- **Never inject test clocks in production:** `FixedClock` is an explicit API test hook; production applications should use the default `SystemClock`.
