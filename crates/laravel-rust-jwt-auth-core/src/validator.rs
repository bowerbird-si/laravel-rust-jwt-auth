use crate::{Clock, CoreConfig, Error, Payload};

/// PHP `PayloadValidator` validation flow, selected independently per call.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeMode {
    /// Check expiration for normal authentication.
    #[default]
    Standard,
    /// Check the refresh window in place of normal expiration.
    Refresh,
}

/// Time and claim validation corresponding to PHP `PayloadValidator`.
pub struct PayloadValidator<'a> {
    config: &'a CoreConfig,
    clock: &'a dyn Clock,
}

impl<'a> PayloadValidator<'a> {
    /// Creates a PHP-style `PayloadValidator` with an explicit clock.
    pub fn new(config: &'a CoreConfig, clock: &'a dyn Clock) -> Self {
        Self { config, clock }
    }

    /// Checks the claim structure and timestamps, like PHP `PayloadValidator::check`.
    pub fn validate(&self, payload: &Payload, mode: DecodeMode) -> Result<(), Error> {
        if self
            .config
            .required_claims
            .iter()
            .any(|name| !payload.has_key(name))
        {
            return Err(Error::TokenInvalid);
        }

        let now = self.clock.now_unix();
        let leeway = self.config.leeway;
        if leeway < 0 {
            return Err(Error::InvalidConfig);
        }

        let exp = timestamp(payload, "exp")?
            .map(|value| value.checked_add(leeway).ok_or(Error::TokenInvalid))
            .transpose()?;
        let nbf = timestamp(payload, "nbf")?
            .map(|value| value.checked_sub(leeway).ok_or(Error::TokenInvalid))
            .transpose()?;
        let iat = timestamp(payload, "iat")?;

        if mode == DecodeMode::Standard && exp.is_some_and(|value| value < now) {
            return Err(Error::TokenExpired);
        }
        if nbf.is_some_and(|value| value > now) {
            return Err(Error::TokenInvalid);
        }
        if let Some(value) = iat
            && value.checked_sub(leeway).ok_or(Error::TokenInvalid)? > now
        {
            return Err(Error::InvalidClaim);
        }
        if let (DecodeMode::Refresh, Some(ttl)) = (mode, self.config.refresh_ttl) {
            let iat = iat.ok_or(Error::TokenInvalid)?;
            let deadline = iat
                .checked_add(minutes_to_seconds(ttl)?)
                .and_then(|value| value.checked_add(leeway))
                .ok_or(Error::TokenInvalid)?;
            if deadline < now {
                return Err(Error::TokenExpired);
            }
        }

        Ok(())
    }
}

pub(crate) fn timestamp(payload: &Payload, key: &str) -> Result<Option<i64>, Error> {
    payload
        .get(key)
        .map(|value| value.as_i64().ok_or(Error::InvalidClaim))
        .transpose()
}

pub(crate) fn minutes_to_seconds(minutes: u64) -> Result<i64, Error> {
    i64::try_from(minutes)
        .ok()
        .and_then(|value| value.checked_mul(60))
        .ok_or(Error::InvalidConfig)
}
