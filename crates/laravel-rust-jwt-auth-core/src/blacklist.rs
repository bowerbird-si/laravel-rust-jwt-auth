use std::sync::Arc;

use crate::{
    BlacklistEntry, BlacklistStorage, Clock, CoreConfig, Error, Payload,
    validator::{minutes_to_seconds, timestamp},
};

/// Revokes tokens by claim value, corresponding to PHP `Blacklist`.
pub struct Blacklist {
    storage: Arc<dyn BlacklistStorage>,
    clock: Arc<dyn Clock>,
    key: String,
    grace_period: u64,
    refresh_ttl: Option<u64>,
    leeway: i64,
}

impl Blacklist {
    /// Constructs a PHP-style blacklist with the configured grace and refresh windows.
    pub fn new(storage: Arc<dyn BlacklistStorage>, clock: Arc<dyn Clock>, config: &CoreConfig) -> Self {
        Self {
            storage,
            clock,
            key: "jti".into(),
            grace_period: config.blacklist_grace_period,
            refresh_ttl: config.refresh_ttl,
            leeway: config.leeway,
        }
    }

    /// Selects the lookup claim, like PHP `Blacklist::setKey`.
    pub fn with_key(mut self, claim: impl Into<String>) -> Self {
        self.key = claim.into();
        self
    }

    /// Revokes a token, like PHP `Blacklist::add`. An existing record keeps its deadline.
    pub fn add(&self, payload: &Payload) -> Result<bool, Error> {
        if !payload.has_key("exp") {
            return self.add_forever(payload);
        }
        let key = self.key(payload)?;
        if self.storage.get(key)?.is_none() {
            let (entry, ttl) = self.record(payload)?;
            self.storage.add_if_absent(key, entry, ttl)?;
        }
        Ok(true)
    }

    /// Immediately and permanently revokes a token, like PHP `Blacklist::addForever`.
    pub fn add_forever(&self, payload: &Payload) -> Result<bool, Error> {
        self.storage
            .put_forever(self.key(payload)?, BlacklistEntry::Forever)?;
        Ok(true)
    }

    /// Checks the grace deadline, like PHP `Blacklist::has`.
    pub fn has(&self, payload: &Payload) -> Result<bool, Error> {
        let entry = self.storage.get(self.key(payload)?)?;
        Ok(entry.is_some_and(|entry| self.is_revoked(entry)))
    }

    /// Removes a single revocation, like PHP `Blacklist::remove`.
    pub fn remove(&self, payload: &Payload) -> Result<bool, Error> {
        self.storage.destroy(self.key(payload)?)
    }

    /// Clears this blacklist, like PHP `Blacklist::clear`.
    pub fn clear(&self) -> Result<(), Error> {
        self.storage.flush()
    }

    pub(crate) fn revoke_for_refresh(&self, payload: &Payload, force_forever: bool) -> Result<(), Error> {
        let key = self.key(payload)?;
        if force_forever {
            // Claim the token immediately before upgrading retention. An existing
            // entry belongs to a different refresh or invalidation.
            if !self.storage.add_if_absent(key, BlacklistEntry::Revoked, None)? {
                return Err(Error::TokenBlacklisted);
            }
            return self.storage.put_forever(key, BlacklistEntry::Forever);
        }
        let (entry, ttl) = self.record(payload)?;
        if self.storage.add_if_absent(key, entry, ttl)? {
            return Ok(());
        }
        if self.grace_period != 0
            && self
                .storage
                .get(key)?
                .is_some_and(|existing| !self.is_revoked(existing))
        {
            return Ok(());
        }
        Err(Error::TokenBlacklisted)
    }

    fn key<'a>(&self, payload: &'a Payload) -> Result<&'a str, Error> {
        payload
            .get(&self.key)
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or(Error::TokenInvalid)
    }

    fn is_revoked(&self, entry: BlacklistEntry) -> bool {
        match entry {
            BlacklistEntry::Revoked | BlacklistEntry::Forever => true,
            BlacklistEntry::GraceUntil(deadline) => deadline <= self.clock.now_unix(),
        }
    }

    fn record(&self, payload: &Payload) -> Result<(BlacklistEntry, Option<u64>), Error> {
        blacklist_record(
            payload,
            self.clock.now_unix(),
            self.grace_period,
            self.refresh_ttl,
            self.leeway,
        )
    }
}

/// Computes the PHP `Blacklist` grace deadline and cache retention in seconds.
/// A missing retention means the backend should keep the entry indefinitely.
pub fn blacklist_record(
    payload: &Payload,
    now: i64,
    grace_period: u64,
    refresh_ttl: Option<u64>,
    leeway: i64,
) -> Result<(BlacklistEntry, Option<u64>), Error> {
    let Some(exp) = timestamp(payload, "exp")? else {
        return Ok((BlacklistEntry::Forever, None));
    };
    let entry = if grace_period == 0 {
        BlacklistEntry::Revoked
    } else {
        let grace = i64::try_from(grace_period).map_err(|_| Error::InvalidConfig)?;
        BlacklistEntry::GraceUntil(now.checked_add(grace).ok_or(Error::InvalidConfig)?)
    };
    let Some(refresh_ttl) = refresh_ttl else {
        return Ok((entry, None));
    };
    let iat = timestamp(payload, "iat")?.ok_or(Error::TokenInvalid)?;
    let refresh_until = iat
        .checked_add(minutes_to_seconds(refresh_ttl)?)
        .ok_or(Error::TokenInvalid)?;
    // Retain the revocation through both the token's leeway and up to one
    // configured leeway of inter-worker clock lag (plus 60 seconds matching PHP).
    let retention = exp
        .max(refresh_until)
        .checked_add(leeway)
        .and_then(|end| end.checked_add(leeway))
        .and_then(|end| end.checked_add(60))
        .and_then(|end| end.checked_sub(now))
        .ok_or(Error::TokenInvalid)?;
    // PHP rounds the remaining cache lifetime to the nearest minute. Keep the
    // entry beyond the grace period even if it exceeds the token's lifetime.
    let rounded = (retention.max(60) as u64 + 30) / 60 * 60;
    let ttl = rounded.max(grace_period.checked_add(1).ok_or(Error::InvalidConfig)?);
    Ok((entry, Some(ttl)))
}
