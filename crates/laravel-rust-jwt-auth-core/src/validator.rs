use serde_json::Value;

use crate::{Clock, CoreConfig, Error, MAX_LEEWAY_SECS, Payload};

/// PHP `PayloadValidator` validation flow, selected independently per call.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeMode {
    /// Check expiration for normal authentication.
    #[default]
    Standard,
    /// Check the refresh window in place of normal expiration.
    Refresh,
    /// Allow invalidation while access or refresh is still possible.
    Revocation,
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
        if !(0..=MAX_LEEWAY_SECS).contains(&leeway) {
            return Err(Error::InvalidConfig);
        }

        if payload.sub().is_some_and(|sub| {
            !matches!(sub, Value::String(value) if !value.is_empty()) && !sub.is_i64() && !sub.is_u64()
        }) || ((payload.has_key("jti") || mode == DecodeMode::Revocation)
            && payload.jti().is_none_or(str::is_empty))
            || (payload.has_key("prv") && payload.prv().is_none_or(str::is_empty))
            || (mode != DecodeMode::Revocation
                && self.config.lock_subject
                && !self.config.allow_unbound_subject
                && payload.prv().is_none_or(str::is_empty))
        {
            return Err(Error::TokenInvalid);
        }

        if let Some(expected) = &self.config.expected_issuer
            && payload.iss() != Some(expected.as_str())
        {
            return Err(Error::TokenInvalid);
        }
        let audiences = &self.config.expected_audiences;
        let matches = |entry: &str| !entry.is_empty() && audiences.iter().any(|expected| expected == entry);
        let valid_audience = match payload.aud() {
            None => audiences.is_empty(),
            Some(Value::String(entry)) => matches(entry),
            Some(Value::Array(entries)) => {
                entries
                    .iter()
                    .all(|entry| entry.as_str().is_some_and(|value| !value.is_empty()))
                    && entries.iter().filter_map(Value::as_str).any(matches)
            }
            _ => false,
        };
        if !valid_audience {
            return Err(Error::TokenInvalid);
        }

        let exp = timestamp(payload, "exp")?
            .map(|value| value.checked_add(leeway).ok_or(Error::TokenInvalid))
            .transpose()?;
        let nbf = timestamp(payload, "nbf")?
            .map(|value| value.checked_sub(leeway).ok_or(Error::TokenInvalid))
            .transpose()?;
        let iat = timestamp(payload, "iat")?;

        let exp_past = exp.is_some_and(|value| value < now);
        if mode == DecodeMode::Standard && exp_past {
            return Err(Error::TokenExpired);
        }
        if mode != DecodeMode::Revocation && nbf.is_some_and(|value| value > now) {
            return Err(Error::TokenInvalid);
        }
        if let Some(value) = iat
            && value.checked_sub(leeway).ok_or(Error::TokenInvalid)? > now
        {
            return Err(Error::InvalidClaim);
        }
        let check_refresh = mode == DecodeMode::Refresh || (mode == DecodeMode::Revocation && exp_past);
        if let (true, Some(ttl)) = (check_refresh, self.config.refresh_ttl) {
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
