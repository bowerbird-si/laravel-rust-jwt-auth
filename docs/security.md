# Security

Review the trust boundaries, cryptographic checks, revocation guarantees, and application responsibilities for `laravel-rust-jwt-auth`.

For vulnerability reporting and supported versions, see [SECURITY.md](../SECURITY.md). The full threat analysis lives in [design/threat-model.md](../design/threat-model.md).

## What the package enforces

- **No algorithm confusion:** Each `JwtVerifier` and `Keyring` entry is bound to an explicit `Algorithm` and matching key type (`Hmac`, `Rsa`, `P256`, `P384`, `P521`, `Ed25519`). `alg: none` (any case), missing `alg`, and header/key algorithm mismatches are rejected before signature verification.
- **Key strength minimums:** `HS256`, `HS384`, and `HS512` require secrets of at least 32, 48, and 64 bytes (RFC 7518 Section 3.2). RSA keys require 2048 to 8192 bits.
- **Safe `kid` handling:** `Keyring` validates `kid` as non-empty printable ASCII up to 256 bytes without `/`, `\`, or NUL bytes, performs exact in-memory lookup, never touches the filesystem, and fails closed on unknown or missing `kid`.
- **Strict parsing and bounded work:** Compact JWS inputs are limited to `max_token_bytes` (default 16 KiB) and `max_json_depth` (default 32), require exact 3-segment structure with unpadded canonical base64url, reject duplicate JSON keys in header and payload, and reject non-integer timestamps or arithmetic overflow.
- **Constant-time comparisons:** HMAC verification uses `hmac::Mac::verify_slice` and `prv` subject-model comparison uses `subtle::ConstantTimeEq`. Subject locking requires `prv` unless `allow_unbound_subject` is explicitly enabled. Validate `JWT_ISSUER` and `JWT_AUDIENCE` on services that share signing keys or accept tokens from several sources.
- **Fail-closed revocation:** When `blacklist_enabled` is `true`, authentication and refresh check revocation and return storage errors to callers. Zero-grace revocation uses a marker independent of worker clocks. Atomic insertion prevents concurrent zero-grace refreshes and preserves existing grace deadlines. Cache storage fails closed if an initialized instance observes a missing generation key.
- **Redaction and memory hygiene:** `Secret`, `SigningKey`, `VerifyingKey`, `Token`, and `JwtConfig` redact sensitive values in `Debug` output; `Error` variants never embed raw tokens, signatures, secrets, private keys, or passphrases; secret buffers zeroize on drop.
- **No unsafe code:** Both crates enforce `#![forbid(unsafe_code)]`, deny `clippy::unwrap_used` and `clippy::expect_used` in library code.

## What your application must still do

- **Prefer headers or `HttpOnly; Secure; SameSite` encrypted cookies:** URL query strings (`QueryString`) and route parameters (`RouteParams`) can leak tokens into access logs and `Referer` headers. Restrict `ParserChain` with `JwtAuthServiceProvider::with_parser_chain` when you do not need URL or body token extraction.
- **Use a shared, atomic cache store in multi-node deployments:** Configure `JWT_CACHE_STORE` with a shared backend such as Redis or database. Keep both the generation key and revocation records for their full retention period. Cache eviction, destructive flushes, and backends that lose writes can break revocation guarantees. Cache configuration (including explicit repositories registered via `with_cache_store`) rejects discard and failover drivers, and memory requires testing mode or `.allow_process_local_blacklist()`. Secondary workers joining an existing cluster can call `.require_existing_blacklist_generation()` so a lost generation key fails boot instead of creating a new namespace.
- **Keep `JWT_TTL` and `JWT_REFRESH_TTL` finite:** Avoid setting `JWT_TTL=null` or `JWT_REFRESH_TTL=null` unless you have an active revocation workflow and monitor blacklist storage capacity.
- **Rate-limit authentication endpoints:** Apply rate limiting to login and token refresh routes to slow credential stuffing and refresh probing.
- **Protect private keys on disk:** Keep PEM files outside the web root with mode `0600` (`jwt:generate-certs` sets `0600` automatically on Unix) and encrypt private keys with a passphrase when stored on disk. Supply it through `--passphrase-file` or `--ask-passphrase`. Note that `jwt:generate-certs` writes `JWT_PASSPHRASE` in plaintext to the target `.env` file, so restrict `.env` permissions and inject passphrases from a secrets manager in production.
- **Never inject test clocks in production:** `FixedClock` is an explicit API test hook; production applications should use the default `SystemClock`.

## Parser verification

The three fuzz targets exercise compact JWS decoding, authorization-header extraction, and the production JSON claims visitor and validator. Integration tests cover query, body, route, and cookie extraction in Laravel, including cookie-name binding and malformed ciphertext. The committed corpora support seed replay. Sustained fuzzing requires running the targets under libFuzzer for a continuing campaign.

## Form input and files

The provider excludes `token` and the configured parser keys from flashed input. Implement `TokenParser::input_key` when a custom parser reads a form field. Use regular files for PEM keys, dotenv and passphrases. For piped passphrases, pass `--passphrase-file -`.

Renewal completes before the handler runs. With zero grace and shared atomic revocation storage, only the request that wins rotation reaches the handler.
