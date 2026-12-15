//! Rust port of php-open-source-saver/jwt-auth: JWT authentication guard, token signing, refresh, blacklisting, and HTTP parsers.
//!
//! Upstream: <https://github.com/PHP-Open-Source-Saver/jwt-auth>
//!
//! ```
//! assert_eq!(laravel_rust_jwt_auth::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_jwt_auth::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
