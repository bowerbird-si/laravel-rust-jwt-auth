use serde_json::{Map, Value};
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;

use crate::{Clock, Error, Payload, keygen::alphanumeric, validator::minutes_to_seconds};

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

/// Checks model binding like PHP `JWT::checkSubjectModel`. An absent `prv` is accepted.
pub fn verify_subject_model(payload: &Payload, model_name: &str) -> bool {
    if !payload.has_key("prv") {
        return true;
    }
    payload
        .prv()
        .is_some_and(|value| bool::from(value.as_bytes().ct_eq(subject_model_hash(model_name).as_bytes())))
}
