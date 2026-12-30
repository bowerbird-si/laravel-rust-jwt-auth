//! Laravel for Rust adapter for php-open-source-saver/jwt-auth.
//!
//! Register [JwtAuthServiceProvider] to configure JWT authentication for the application.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod commands;
mod config;
mod files;
mod guard;
mod http_parser;
mod manager;
mod middleware;
mod provider;
mod storage;

pub use laravel_rust_jwt_auth_core as core;

pub use crate::core::{
    Algorithm, AuthHeaders, BlacklistEntry, Clock, Cookies, CoreConfig, Error, FixedClock, InputSource,
    JwtSigner, JwtSubject, JwtVerifier, KeyResolver, Keyring, MAX_LEEWAY_SECS, ParserChain, Payload,
    QueryString, RefreshOptions, RouteParams, Secret, SigningKey, SystemClock, Token, TokenParser,
    TokenSource, VerifyingKey,
};
pub use commands::{JwtGenerateCertsCommand, JwtSecretCommand};
pub use config::JwtConfig;
pub use guard::{JwtClaims, JwtGuard};
pub use http_parser::LaravelRequestParser;
pub use manager::JwtManager;
pub use middleware::{JwtAuthenticate, JwtAuthenticateAndRenew, JwtCheck, JwtRefreshToken};
pub use provider::JwtAuthServiceProvider;
pub use storage::{AsyncBlacklist, AsyncBlacklistStorage, AsyncInMemoryStorage, CacheBlacklistStorage};

/// Returns the adapter crate's version.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
