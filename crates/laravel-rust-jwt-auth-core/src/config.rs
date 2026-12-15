use std::fmt;

use crate::Algorithm;

pub(crate) const DEFAULT_MAX_TOKEN_BYTES: usize = 16_384;
pub(crate) const DEFAULT_MAX_JSON_DEPTH: usize = 32;

/// Maximum configured JWT timestamp leeway, in seconds (one hour).
pub const MAX_LEEWAY_SECS: i64 = 3_600;

/// Framework-free settings from PHP's `config/jwt.php`.
///
/// Start with `CoreConfig::default()` and assign any settings you need to change.
#[derive(Clone)]
#[non_exhaustive]
pub struct CoreConfig {
    /// PHP `ttl`, in minutes. `None` omits factory-generated expiration.
    pub ttl: Option<u64>,
    /// PHP `refresh_ttl`, in minutes. `None` allows refresh indefinitely.
    pub refresh_ttl: Option<u64>,
    /// PHP `refresh_iat`. Reset issuance time when refreshing.
    pub refresh_iat: bool,
    /// PHP `algo`. The only accepted algorithm.
    pub algo: Algorithm,
    /// PHP `required_claims`. Claim names that must be present.
    pub required_claims: Vec<String>,
    /// PHP `persistent_claims`. Custom claims to carry across a reset.
    pub persistent_claims: Vec<String>,
    /// PHP `lock_subject`. Bind tokens to the issuing subject model.
    pub lock_subject: bool,
    /// Allow legacy tokens without a model binding when subject locking is enabled.
    pub allow_unbound_subject: bool,
    /// Require this exact issuer on received tokens.
    pub expected_issuer: Option<String>,
    /// Accept a token audience only if at least one entry matches this list.
    pub expected_audiences: Vec<String>,
    /// PHP `leeway`, in seconds.
    pub leeway: i64,
    /// PHP `blacklist_enabled`. Enable revocation lookup and recording.
    pub blacklist_enabled: bool,
    /// PHP `blacklist_grace_period`, in seconds.
    pub blacklist_grace_period: u64,
    /// PHP `decrypt_cookies`. Require a cookie decryption callback.
    pub decrypt_cookies: bool,
    /// PHP `cookie_key_name`. Name of the JWT cookie.
    pub cookie_key_name: String,
    /// Maximum compact JWS length, including separators.
    pub max_token_bytes: usize,
    /// Maximum JSON container nesting, counting the root object. The JSON decoder also has
    /// its own recursion ceiling.
    pub max_json_depth: usize,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            ttl: Some(60),
            refresh_ttl: Some(20_160),
            refresh_iat: false,
            algo: Algorithm::HS256,
            required_claims: ["iss", "iat", "exp", "nbf", "sub", "jti"]
                .map(str::to_owned)
                .into(),
            persistent_claims: Vec::new(),
            lock_subject: true,
            allow_unbound_subject: false,
            expected_issuer: None,
            expected_audiences: Vec::new(),
            leeway: 0,
            blacklist_enabled: true,
            blacklist_grace_period: 0,
            decrypt_cookies: false,
            cookie_key_name: "token".into(),
            max_token_bytes: DEFAULT_MAX_TOKEN_BYTES,
            max_json_depth: DEFAULT_MAX_JSON_DEPTH,
        }
    }
}

impl fmt::Debug for CoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreConfig")
            .field("algo", &self.algo)
            .finish_non_exhaustive()
    }
}
