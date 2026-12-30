use std::{borrow::Cow, fmt, path::Path};

use laravel::config::Env;
use laravel_rust_core::config::dotenv;
use zeroize::Zeroizing;

use crate::{Algorithm, CoreConfig, Error, MAX_LEEWAY_SECS, Secret, SigningKey, VerifyingKey};

/// Laravel's typed section for PHP's `config/jwt.php`.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct JwtConfig {
    /// PHP `secret`, read from `JWT_SECRET`.
    pub secret: Option<Secret>,
    /// PHP `keys.public`, as inline PEM or a `file://` path.
    pub public_key: Option<String>,
    /// PHP `keys.private`, as inline PEM or a `file://` path.
    pub private_key: Option<Zeroizing<String>>,
    /// PHP `keys.passphrase`, used for encrypted private PEM.
    pub passphrase: Option<Zeroizing<String>>,
    /// JWT validation, issuance, blacklist and cookie settings from PHP's config.
    pub core: CoreConfig,
    /// Expected exact issuer from `JWT_ISSUER`, overriding the core setting when provided.
    pub expected_issuer: Option<String>,
    /// Accepted audiences from `JWT_AUDIENCE`, overriding the core list when nonempty.
    pub expected_audiences: Vec<String>,
    /// Named Laravel cache store for PHP's Illuminate storage provider.
    pub cache_store: Option<String>,
    /// Optional protected JWS key ID.
    pub key_id: Option<String>,
}

impl fmt::Debug for JwtConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtConfig")
            .field("core", &self.core)
            .field("credentials", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl JwtConfig {
    /// PHP's configuration key. Resolve the section with `Section<JwtConfig>`.
    pub const KEY: &'static str = "jwt";

    /// Reads PHP-compatible `JWT_*` environment settings.
    ///
    /// For nullable TTLs, explicit blank and null settings are recovered from the
    /// process environment or the working directory's `.env` file. Laravel's
    /// `Env` normalizes them away. When injecting an `Env` programmatically, use
    /// `none` for an unlimited TTL.
    pub fn from_env(env: &Env) -> Result<Self, Error> {
        let claims = |key| {
            env.get::<String>(key).map(|value| {
                value
                    .split(',')
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
        };
        let mut core = CoreConfig::default();
        core.algo = read(env, "JWT_ALGO")?.unwrap_or(Algorithm::HS256);
        core.ttl = nullable_minutes(env, "JWT_TTL", 60)?;
        core.refresh_ttl = nullable_minutes(env, "JWT_REFRESH_TTL", 20_160)?;
        core.refresh_iat = boolean(env, "JWT_REFRESH_IAT", false)?;
        core.leeway = read(env, "JWT_LEEWAY")?.unwrap_or_default();
        core.blacklist_enabled = boolean(env, "JWT_BLACKLIST_ENABLED", true)?;
        core.blacklist_grace_period = read(env, "JWT_BLACKLIST_GRACE_PERIOD")?.unwrap_or_default();
        core.lock_subject = boolean(env, "JWT_LOCK_SUBJECT", true)?;
        core.allow_unbound_subject = boolean(env, "JWT_ALLOW_UNBOUND_SUBJECT", false)?;
        core.decrypt_cookies = boolean(env, "JWT_DECRYPT_COOKIES", false)?;
        if let Some(name) = env.get("JWT_COOKIE_KEY_NAME") {
            core.cookie_key_name = name;
        }
        if let Some(required) = claims("JWT_REQUIRED_CLAIMS") {
            core.required_claims = required;
        }
        core.persistent_claims = claims("JWT_PERSISTENT_CLAIMS").unwrap_or_default();
        let config = Self {
            secret: env
                .get::<String>("JWT_SECRET")
                .filter(|s| !s.is_empty())
                .map(String::into_bytes)
                .map(Secret::new),
            public_key: env.get("JWT_PUBLIC_KEY"),
            private_key: env.get("JWT_PRIVATE_KEY").map(Zeroizing::new),
            passphrase: env.get("JWT_PASSPHRASE").map(Zeroizing::new),
            expected_issuer: env.get("JWT_ISSUER"),
            expected_audiences: claims("JWT_AUDIENCE").unwrap_or_default(),
            core,
            cache_store: env.get::<String>("JWT_CACHE_STORE").filter(|s| !s.is_empty()),
            key_id: env.get::<String>("JWT_KEY_ID").filter(|s| !s.is_empty()),
        };
        config.core_config()?;
        Ok(config)
    }

    /// Builds the settings used by PHP's `Manager` and `PayloadValidator`.
    pub fn core_config(&self) -> Result<CoreConfig, Error> {
        let mut core = self.core.clone();
        if self.expected_issuer.is_some() {
            core.expected_issuer.clone_from(&self.expected_issuer);
        }
        if !self.expected_audiences.is_empty() {
            core.expected_audiences.clone_from(&self.expected_audiences);
        }
        validate_core(&core)?;
        Ok(core)
    }

    /// Loads the key for PHP's JWT signing provider.
    pub fn signing_key(&self) -> Result<SigningKey, Error> {
        if self.core.algo.is_asymmetric() {
            let source = self.private_key.as_deref().ok_or(Error::InvalidKey)?;
            let owned;
            let pem = if let Some(path) = source.strip_prefix("file://") {
                owned = Zeroizing::new(crate::files::read_regular(path).map_err(|_| Error::InvalidKey)?);
                owned.as_str()
            } else {
                source.as_str()
            };
            SigningKey::from_pem(
                self.core.algo,
                pem,
                self.passphrase.as_deref().map(String::as_str),
            )
        } else {
            SigningKey::from_secret(self.core.algo, self.secret.clone().ok_or(Error::SecretMissing)?)
        }
    }

    /// Loads the key for PHP's JWT verification provider.
    pub fn verifying_key(&self) -> Result<VerifyingKey, Error> {
        if self.core.algo.is_asymmetric() {
            let source = self.public_key.as_deref().ok_or(Error::InvalidKey)?;
            let pem = match source.strip_prefix("file://") {
                Some(path) => Cow::Owned(crate::files::read_regular(path).map_err(|_| Error::InvalidKey)?),
                None => Cow::Borrowed(source),
            };
            VerifyingKey::from_pem(self.core.algo, &pem)
        } else {
            VerifyingKey::from_secret(self.core.algo, self.secret.clone().ok_or(Error::SecretMissing)?)
        }
    }
}

pub(crate) fn validate_core(config: &CoreConfig) -> Result<(), Error> {
    if !(0..=MAX_LEEWAY_SECS).contains(&config.leeway)
        || config.max_token_bytes == 0
        || config.max_json_depth == 0
        || config.cookie_key_name.is_empty()
        || i64::try_from(config.blacklist_grace_period).is_err()
        || config
            .ttl
            .into_iter()
            .chain(config.refresh_ttl)
            .any(|ttl| ttl > i64::MAX as u64 / 60)
    {
        return Err(Error::InvalidConfig);
    }
    Ok(())
}

fn read<T: std::str::FromStr>(env: &Env, key: &str) -> Result<Option<T>, Error> {
    env.get::<String>(key)
        .map(|s| s.trim().parse().map_err(|_| Error::InvalidConfig))
        .transpose()
}

fn boolean(env: &Env, key: &str, default: bool) -> Result<bool, Error> {
    match env
        .get::<String>(key)
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None => Ok(default),
        Some("true" | "(true)" | "1" | "yes" | "on") => Ok(true),
        Some("false" | "(false)" | "0" | "no" | "off") => Ok(false),
        _ => Err(Error::InvalidConfig),
    }
}

fn nullable_minutes(env: &Env, key: &str, default: u64) -> Result<Option<u64>, Error> {
    let Some(value) = env.get::<String>(key) else {
        // Laravel 0.3 maps explicit null and empty to a missing value. Check the
        // normal runtime sources without replacing nonempty values in the supplied Env.
        let explicit = match std::env::var(key) {
            Ok(raw) => is_null_ttl(&raw),
            Err(_) => dotenv::read(Path::new(".env"))
                .ok()
                .flatten()
                .is_some_and(|vars| dotenv::value(&vars, key).is_some_and(is_null_ttl)),
        };
        return Ok((!explicit).then_some(default));
    };
    if is_null_ttl(&value) {
        Ok(None)
    } else {
        value.trim().parse().map(Some).map_err(|_| Error::InvalidConfig)
    }
}

fn is_null_ttl(raw: &str) -> bool {
    let value = raw.trim();
    let value = ['"', '\'']
        .into_iter()
        .find_map(|quote| value.strip_prefix(quote)?.strip_suffix(quote))
        .unwrap_or(value)
        .trim();
    ["", "none", "null", "(null)", "empty", "(empty)"]
        .into_iter()
        .any(|alias| value.eq_ignore_ascii_case(alias))
}
