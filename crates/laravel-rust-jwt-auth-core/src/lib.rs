//! Framework-free JWT authentication primitives for php-open-source-saver/jwt-auth.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod blacklist;
mod claims;
mod clock;
mod config;
mod crypto;
mod error;
mod json;
mod jwt;
mod keygen;
mod keys;
mod manager;
mod parser;
mod payload;
mod storage;
mod token;
mod validator;

pub use blacklist::{Blacklist, blacklist_record};
pub use claims::{
    ClaimFactory, PayloadFactory, subject_claims, subject_model_hash, validate_custom_claims,
    verify_subject_model, verify_subject_model_with_config,
};
pub use clock::{Clock, FixedClock, SystemClock};
pub use config::{CoreConfig, MAX_LEEWAY_SECS};
pub use crypto::{JwtSigner, JwtVerifier};
pub use error::Error;
pub use jwt::{Jwt, JwtSubject};
pub use keygen::{
    EcCurve, GeneratedKeyPair, generate_ec_keypair, generate_ed25519_keypair, generate_rsa_keypair,
    generate_secret,
};
pub use keys::{Algorithm, KeyResolver, Keyring, Secret, SigningKey, VerifyingKey};
pub use manager::{Manager, RefreshOptions, make_refresh_payload};
pub use parser::{
    AuthHeaders, CookieDecryptor, Cookies, InputSource, ParserChain, QueryString, RouteParams, TokenParser,
    TokenSource,
};
pub use payload::Payload;
pub use storage::{BlacklistEntry, BlacklistStorage, InMemoryStorage};
pub use token::{Token, TokenValidator};
pub use validator::{DecodeMode, PayloadValidator};
