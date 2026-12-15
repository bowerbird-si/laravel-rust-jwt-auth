use serde_json::{Map, Value};
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;

use crate::{
    Clock, CoreConfig, Error, JwtSubject, Payload, keygen::alphanumeric, validator::minutes_to_seconds,
};

/// Default JWT claims, corresponding to PHP `Claims\Factory`.
#[derive(Clone, Copy, Debug)]
pub struct ClaimFactory {
    ttl: Option<u64>,
}

impl ClaimFactory {
    /// Sets PHP `ttl` in minutes. `None` omits the expiration claim.
    pub const fn new(ttl: Option<u64>) -> Self {
        Self { ttl }
    }

    /// Builds default claims, like PHP `Claims\Factory`.
    pub fn make(&self, issuer: &str, clock: &dyn Clock) -> Result<Map<String, Value>, Error> {
        let now = clock.now_unix();
        let mut claims = Map::new();
        claims.insert("iss".into(), issuer.into());
        claims.insert("iat".into(), now.into());
        claims.insert("nbf".into(), now.into());
        if let Some(ttl) = self.ttl {
            let exp = now
                .checked_add(minutes_to_seconds(ttl)?)
                .ok_or(Error::InvalidClaim)?;
            claims.insert("exp".into(), exp.into());
        }
        claims.insert("jti".into(), alphanumeric(16)?.into());
        Ok(claims)
    }
}

impl Default for ClaimFactory {
    fn default() -> Self {
        Self::new(Some(60))
    }
}

/// Assembles immutable payloads, corresponding to PHP's payload `Factory`.
#[derive(Clone, Copy, Debug, Default)]
pub struct PayloadFactory(ClaimFactory);

impl PayloadFactory {
    /// Sets PHP `Factory::setTTL` in minutes. `None` omits the default expiration.
    pub const fn new(ttl: Option<u64>) -> Self {
        Self(ClaimFactory::new(ttl))
    }

    /// Builds a payload, applying custom claims over defaults like PHP `Factory::make`.
    pub fn make(
        &self,
        issuer: &str,
        clock: &dyn Clock,
        custom: Map<String, Value>,
    ) -> Result<Payload, Error> {
        let mut claims = self.0.make(issuer, clock)?;
        claims.extend(custom);
        Ok(Payload::new(claims))
    }
}

/// Computes the lowercase SHA-1 model hash from PHP `JWT::hashSubjectModel`.
pub fn subject_model_hash(model_name: &str) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut hash = String::with_capacity(40);
    for byte in Sha1::digest(model_name.as_bytes()) {
        hash.push(char::from(HEX[usize::from(byte >> 4)]));
        hash.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    hash
}

/// Checks model binding like PHP `JWT::checkSubjectModel`, requiring a matching `prv`.
pub fn verify_subject_model(payload: &Payload, model_name: &str) -> bool {
    payload
        .prv()
        .is_some_and(|value| bool::from(value.as_bytes().ct_eq(subject_model_hash(model_name).as_bytes())))
}

/// Checks a model hash using the configured PHP `lock_subject` and migration policy.
///
/// ```
/// use laravel_rust_jwt_auth_core::{CoreConfig, Payload, verify_subject_model_with_config};
///
/// let mut config = CoreConfig::default();
/// let legacy = Payload::new([("sub".into(), "42".into())].into_iter().collect());
/// assert!(!verify_subject_model_with_config(&legacy, "Member", &config));
/// config.allow_unbound_subject = true;
/// assert!(verify_subject_model_with_config(&legacy, "Member", &config));
/// ```
pub fn verify_subject_model_with_config(payload: &Payload, model_name: &str, config: &CoreConfig) -> bool {
    if payload.has_key("prv") {
        verify_subject_model(payload, model_name)
    } else {
        !config.lock_subject || config.allow_unbound_subject
    }
}

pub(crate) fn reserved(claim: &str) -> bool {
    matches!(claim, "iss" | "iat" | "exp" | "nbf" | "sub" | "jti" | "prv")
}

/// Rejects registered issuance keys in PHP `JWT::customClaims`.
///
/// ```
/// use laravel_rust_jwt_auth_core::{Error, validate_custom_claims};
///
/// let claims = [("jti".into(), "custom-id".into())].into_iter().collect();
/// assert_eq!(validate_custom_claims(&claims), Err(Error::InvalidClaim));
/// ```
pub fn validate_custom_claims(claims: &Map<String, Value>) -> Result<(), Error> {
    if claims.keys().any(|name| reserved(name)) {
        return Err(Error::InvalidClaim);
    }
    Ok(())
}

/// Assembles subject and inline claims for PHP `JWT::fromSubject`.
///
/// ```
/// use laravel_rust_jwt_auth_core::{CoreConfig, Error, JwtSubject, subject_claims};
/// use serde_json::{Map, Value};
///
/// fn claims(subject: &dyn JwtSubject) -> Result<Map<String, Value>, Error> {
///     let inline = [("role".into(), "member".into())].into_iter().collect();
///     subject_claims(subject, &CoreConfig::default(), inline)
/// }
/// ```
pub fn subject_claims(
    subject: &dyn JwtSubject,
    config: &CoreConfig,
    inline: Map<String, Value>,
) -> Result<Map<String, Value>, Error> {
    let mut claims = subject.jwt_custom_claims();
    validate_custom_claims(&claims)?;
    validate_custom_claims(&inline)?;
    claims.extend(inline);
    claims.insert("sub".into(), subject.jwt_identifier().into());
    if config.lock_subject {
        claims.insert(
            "prv".into(),
            subject_model_hash(subject.jwt_subject_model()).into(),
        );
    }
    Ok(claims)
}
