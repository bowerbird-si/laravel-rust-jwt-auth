# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.2.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).
- Framework 0.4 compatibility: fix: adapt RequestGuard::user impls to &mut Request.

### Migration from 0.1

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-jwt-auth = "0.1"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-jwt-auth = "0.2"
```

If you use only `laravel-rust-jwt-auth-core`, update it to `"0.2"`. The core crate remains independent of Laravel.

## [0.1.0] - 2026-12-15

### Added

- Framework-free `laravel-rust-jwt-auth-core` crate supporting `HS256`/`HS384`/`HS512`, `RS256`/`RS384`/`RS512`, `ES256`/`ES384`/`ES512`, and `EdDSA`, strict JWS/claim validation, RFC 7518 key minimums, encrypted PKCS#8 PEM import/export, atomic blacklist storage, refresh rotation, and HTTP token parsers.
- `laravel-rust-jwt-auth` adapter for `laravel-rust` 0.3 providing `JwtAuthServiceProvider`, `JwtConfig`, `JwtManager`, `JwtGuard`, `CacheBlacklistStorage`, `LaravelRequestParser` (including name-bound encrypted cookies), four authentication/renewal middlewares, and the `jwt:secret` and `jwt:generate-certs` console commands.
- Security hardening across strict subject binding (`prv`), issuer/audience validation, reserved-claim protection, zero-grace concurrent refresh protection, fail-closed revocation on configured retaining stores, and redacted `Debug`/error output.
- PHP 8.5 conformance oracle (112 fixtures matching `php-open-source-saver/jwt-auth` v2.10.0 and `lcobucci/jwt` 5.7.0), security regression tests, three libFuzzer targets, and compile-tested documentation examples.

### Notes

- See [Migrating from PHP](docs/migrating-from-php.md) for intentional security and Rust API differences (including explicit-token APIs, fail-closed blacklist enforcement, strict `prv` and `aud` validation, RFC 7518 secret minimums, and Rust-specific `--passphrase-file` handling).
