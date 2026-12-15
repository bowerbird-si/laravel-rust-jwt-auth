# laravel-rust-jwt-auth

Rust port of [`php-open-source-saver/jwt-auth`](https://github.com/PHP-Open-Source-Saver/jwt-auth): JWT authentication guard, token signing, refresh, blacklisting, and HTTP request parsers for Laravel for Rust.

It supports HS256, HS384, HS512, RS256, RS384, RS512, ES256, ES384, ES512, and EdDSA, verifies claims and subject bindings, stores revocations in the framework cache, and ships a framework-free core crate (`laravel-rust-jwt-auth-core`).

| If you want to... | Read |
| --- | --- |
| Install the package and issue your first token | [Getting started](getting-started.md) |
| Configure algorithms, keys, TTLs, claims, and cookies | [Configuration](configuration.md) |
| Protect routes with the guard, middleware, and commands | [Guard and middleware](guard-and-middleware.md) |
| Follow end-to-end recipes for login, rotation, cookies, and tests | [Cookbook](cookbook.md) |
| Map PHP classes, config keys, and exceptions to Rust | [Migrating from PHP](migrating-from-php.md) |
| Diagnose verification, refresh, key, or cache errors | [Troubleshooting](troubleshooting.md) |
| Review trust boundaries, key minimums, and revocation rules | [Security](security.md) |

See the [README](../README.md#differences-from-php) for the summary of deliberate differences from the PHP package.

Community package, not affiliated with Laravel.
