use std::sync::Arc;

use serde_json::{Map, Value};

use crate::{
    Blacklist, BlacklistStorage, Clock, CoreConfig, DecodeMode, Error, FixedClock, JwtSigner, JwtVerifier,
    MAX_LEEWAY_SECS, Payload, PayloadFactory, PayloadValidator, Token, claims::reserved,
    validator::minutes_to_seconds,
};

/// Per-call options corresponding to PHP `Manager::refresh` and `customClaims`.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct RefreshOptions {
    /// PHP `forceForever`: bypass the blacklist grace period and keep the record indefinitely.
    pub force_forever: bool,
    /// PHP `resetClaims`: retain only designated custom claims.
    pub reset_claims: bool,
    /// PHP `customClaims`: merge these claims into the refreshed payload.
    pub extra_claims: Map<String, Value>,
}

impl std::fmt::Debug for RefreshOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshOptions")
            .field("force_forever", &self.force_forever)
            .field("reset_claims", &self.reset_claims)
            .finish_non_exhaustive()
    }
}

/// Stateless counterpart of PHP's JWT `Manager`.
pub struct Manager {
    config: CoreConfig,
    signer: JwtSigner,
    verifier: JwtVerifier,
    blacklist: Blacklist,
    clock: Arc<dyn Clock>,
}

impl Manager {
    /// Configures a PHP-style manager. Both cryptographic providers must match `config.algo`.
    pub fn new(
        config: CoreConfig,
        signer: JwtSigner,
        verifier: JwtVerifier,
        storage: Arc<dyn BlacklistStorage>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, Error> {
        if config.algo != signer.algorithm() || config.algo != verifier.algorithm() {
            return Err(Error::InvalidKey);
        }
        if !(0..=MAX_LEEWAY_SECS).contains(&config.leeway)
            || config.max_token_bytes == 0
            || config.max_json_depth == 0
        {
            return Err(Error::InvalidConfig);
        }
        for ttl in config.ttl.into_iter().chain(config.refresh_ttl) {
            minutes_to_seconds(ttl)?;
        }
        let signer = signer.with_limits(config.max_token_bytes, config.max_json_depth);
        let verifier = verifier.with_limits(config.max_token_bytes, config.max_json_depth);
        let blacklist = Blacklist::new(storage, clock.clone(), &config);
        Ok(Self {
            config,
            signer,
            verifier,
            blacklist,
            clock,
        })
    }

    /// Returns the PHP-style configuration in use.
    pub fn config(&self) -> &CoreConfig {
        &self.config
    }

    /// Returns the PHP-style blacklist for administrative operations.
    pub fn blacklist(&self) -> &Blacklist {
        &self.blacklist
    }

    /// Signs a payload, like PHP `Manager::encode`.
    pub fn encode(&self, payload: &Payload) -> Result<Token, Error> {
        self.signer.encode(payload)
    }

    /// Verifies and validates a token for normal use, like PHP `Manager::decode`.
    ///
    /// The PHP `checkBlacklist` argument is accepted for API parity. The configured
    /// blacklist policy is enforced on every public decode.
    pub fn decode(&self, token: &Token, _check_blacklist: bool) -> Result<Payload, Error> {
        let payload = self.verified(token, DecodeMode::Standard)?;
        self.check_blacklist(&payload)?;
        Ok(payload)
    }

    /// Verifies using PHP's refresh-window validation and checks revocation.
    pub fn decode_for_refresh(&self, token: &Token) -> Result<Payload, Error> {
        let payload = self.verified(token, DecodeMode::Refresh)?;
        self.check_blacklist(&payload)?;
        Ok(payload)
    }

    /// Issues a replacement token and revokes the old one, like PHP `Manager::refresh`.
    pub fn refresh(&self, token: &Token, options: RefreshOptions) -> Result<Token, Error> {
        let old = self.decode_for_refresh(token)?;
        let force_forever = options.force_forever;
        let payload = make_refresh_payload(&self.config, self.clock.now_unix(), &old, options)?;
        let replacement = self.encode(&payload)?;
        if self.config.blacklist_enabled {
            self.blacklist.revoke_for_refresh(&old, force_forever)?;
        }
        Ok(replacement)
    }

    /// Revokes a verified token, like PHP `Manager::invalidate`.
    pub fn invalidate(&self, token: &Token, force_forever: bool) -> Result<bool, Error> {
        if !self.config.blacklist_enabled {
            return Err(Error::BlacklistDisabled);
        }
        let payload = self.verified(token, DecodeMode::Revocation)?;
        if force_forever {
            self.blacklist.add_forever(&payload)
        } else {
            self.blacklist.add(&payload)
        }
    }

    pub(crate) fn issue(&self, issuer: &str, custom: Map<String, Value>) -> Result<Token, Error> {
        let clock = FixedClock::new(self.clock.now_unix());
        let issuer = issuer.split(['?', '#']).next().unwrap_or_default();
        let payload = PayloadFactory::new(self.config.ttl).make(issuer, &clock, custom)?;
        PayloadValidator::new(&self.config, &clock).validate(&payload, DecodeMode::Standard)?;
        self.encode(&payload)
    }

    fn verified(&self, token: &Token, mode: DecodeMode) -> Result<Payload, Error> {
        let payload = self.verifier.verify(token.as_str())?;
        PayloadValidator::new(&self.config, self.clock.as_ref()).validate(&payload, mode)?;
        Ok(payload)
    }

    fn check_blacklist(&self, payload: &Payload) -> Result<(), Error> {
        if self.config.blacklist_enabled && self.blacklist.has(payload)? {
            return Err(Error::TokenBlacklisted);
        }
        Ok(())
    }
}

/// Builds the replacement claims for PHP `Manager::refresh` from an already verified payload.
pub fn make_refresh_payload(
    config: &CoreConfig,
    now: i64,
    old: &Payload,
    options: RefreshOptions,
) -> Result<Payload, Error> {
    if config.lock_subject && !config.allow_unbound_subject && old.prv().is_none_or(str::is_empty) {
        return Err(Error::TokenInvalid);
    }
    if options
        .extra_claims
        .get("aud")
        .is_some_and(|aud| old.aud() != Some(aud))
    {
        return Err(Error::InvalidClaim);
    }
    let clock = FixedClock::new(now);
    let issuer = old.iss().unwrap_or_default();
    let generated = PayloadFactory::new(config.ttl).make(issuer, &clock, Map::new())?;
    let mut claims = generated.claims().clone();

    for (name, value) in old.claims() {
        if !reserved(name)
            && name != "aud"
            && (!options.reset_claims || config.persistent_claims.contains(name))
        {
            claims.insert(name.clone(), value.clone());
        }
    }
    for (name, value) in options.extra_claims {
        if !reserved(&name) && name != "aud" {
            claims.insert(name, value);
        }
    }
    let subject = old
        .sub()
        .filter(|value| !value.is_null())
        .ok_or(Error::TokenInvalid)?;
    claims.insert("sub".into(), subject.clone());
    if let Some(model) = old.get("prv") {
        claims.insert("prv".into(), model.clone());
    }
    if let Some(audience) = old.aud() {
        claims.insert("aud".into(), audience.clone());
    }
    if !config.refresh_iat {
        claims.insert("iat".into(), old.iat().ok_or(Error::TokenInvalid)?.into());
    }

    let payload = Payload::new(claims);
    PayloadValidator::new(config, &clock).validate(&payload, DecodeMode::Standard)?;
    Ok(payload)
}
