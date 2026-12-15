use std::sync::Arc;

use serde_json::{Map, Value};

use crate::{
    AsyncBlacklist, AsyncBlacklistStorage, Clock, CoreConfig, Error, FixedClock, JwtSigner, JwtSubject,
    JwtVerifier, Payload, RefreshOptions, Token,
    config::validate_core,
    core::{
        DecodeMode, PayloadFactory, PayloadValidator, make_refresh_payload, subject_model_hash,
        verify_subject_model,
    },
};

/// Stateless async counterpart of PHP's `Manager` and `JWT` services.
#[derive(Clone)]
#[non_exhaustive]
pub struct JwtManager {
    config: Arc<CoreConfig>,
    signer: Arc<JwtSigner>,
    verifier: Arc<JwtVerifier>,
    blacklist: Arc<AsyncBlacklist>,
    clock: Arc<dyn Clock>,
}

impl JwtManager {
    /// Constructs the PHP-style manager with explicit crypto providers and async storage.
    pub fn new(
        config: CoreConfig,
        signer: JwtSigner,
        verifier: JwtVerifier,
        storage: Arc<dyn AsyncBlacklistStorage>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, Error> {
        validate_core(&config)?;
        if config.algo != signer.algorithm() || config.algo != verifier.algorithm() {
            return Err(Error::InvalidKey);
        }
        let signer = signer.with_limits(config.max_token_bytes, config.max_json_depth);
        let verifier = verifier.with_limits(config.max_token_bytes, config.max_json_depth);
        let blacklist = AsyncBlacklist::new(storage, clock.clone(), &config);
        Ok(Self {
            config: Arc::new(config),
            signer: Arc::new(signer),
            verifier: Arc::new(verifier),
            blacklist: Arc::new(blacklist),
            clock,
        })
    }

    /// Returns the configured PHP-style blacklist.
    pub fn blacklist(&self) -> &AsyncBlacklist {
        &self.blacklist
    }

    /// Signs a payload, like PHP `Manager::encode`.
    pub fn encode(&self, payload: &Payload) -> Result<Token, Error> {
        self.signer.encode(payload)
    }

    /// Validates claims and revocation, like PHP `Manager::decode`.
    pub async fn decode(&self, token: &Token) -> Result<Payload, Error> {
        self.decode_mode(token, DecodeMode::Standard).await
    }

    /// Compatibility entry point for PHP `Manager::decode(token, false)`.
    /// An enabled blacklist is enforced for every public decode.
    pub async fn decode_without_blacklist(&self, token: &Token) -> Result<Payload, Error> {
        self.decode(token).await
    }

    /// Issues a replacement and records the old token, like PHP `Manager::refresh`.
    pub async fn refresh(&self, token: &Token, options: RefreshOptions) -> Result<Token, Error> {
        let old = self.decode_mode(token, DecodeMode::Refresh).await?;
        let force_forever = options.force_forever;
        let payload = make_refresh_payload(&self.config, self.clock.now_unix(), &old, options)?;
        let replacement = self.encode(&payload)?;
        if self.config.blacklist_enabled {
            self.blacklist.revoke_for_refresh(&old, force_forever).await?;
        }
        Ok(replacement)
    }

    /// Revokes an authenticated token, like PHP `Manager::invalidate`.
    pub async fn invalidate(&self, token: &Token, force_forever: bool) -> Result<(), Error> {
        if !self.config.blacklist_enabled {
            return Err(Error::BlacklistDisabled);
        }
        let payload = self.verified(token, DecodeMode::Standard)?;
        if force_forever {
            self.blacklist.add_forever(&payload).await?;
        } else {
            self.blacklist.add(&payload).await?;
        }
        Ok(())
    }

    /// Issues a token for the subject, like PHP `JWT::fromSubject`.
    pub fn from_subject(&self, subject: &dyn JwtSubject, issuer: &str) -> Result<Token, Error> {
        self.from_subject_with_claims(subject, issuer, Map::new())
    }

    /// Issues a token with inline claims, like PHP `JWT::claims()->fromSubject`.
    pub fn from_subject_with_claims(
        &self,
        subject: &dyn JwtSubject,
        issuer: &str,
        inline: Map<String, Value>,
    ) -> Result<Token, Error> {
        let mut claims = Map::new();
        claims.insert("sub".into(), subject.jwt_identifier().into());
        if self.config.lock_subject {
            claims.insert(
                "prv".into(),
                subject_model_hash(subject.jwt_subject_model()).into(),
            );
        }
        claims.extend(subject.jwt_custom_claims());
        claims.extend(inline);
        self.encode(&self.make_payload(issuer, claims)?)
    }

    /// Builds validated claims, like PHP `Factory::make`.
    pub fn make_payload(&self, issuer: &str, claims: Map<String, Value>) -> Result<Payload, Error> {
        let clock = FixedClock::new(self.clock.now_unix());
        let payload = PayloadFactory::new(self.ttl()).make(issuer, &clock, claims)?;
        PayloadValidator::new(&self.config, &clock).validate(&payload, DecodeMode::Standard)?;
        Ok(payload)
    }

    /// Checks the token, like PHP `JWT::check`.
    pub async fn check(&self, token: &Token) -> bool {
        self.check_or_fail(token).await.is_ok()
    }

    /// Returns valid claims, like PHP `JWT::checkOrFail`.
    pub async fn check_or_fail(&self, token: &Token) -> Result<Payload, Error> {
        self.decode(token).await
    }

    /// Checks the model binding in constant time, like PHP `JWT::checkSubjectModel`.
    pub fn check_subject_model(&self, payload: &Payload, model_name: &str) -> bool {
        !self.config.lock_subject || verify_subject_model(payload, model_name)
    }

    /// Returns PHP `Factory::getTTL`, in minutes.
    pub fn ttl(&self) -> Option<u64> {
        self.config.ttl
    }

    /// Returns an independent issuance policy, like PHP `Factory::setTTL`.
    pub fn with_ttl(&self, ttl: Option<u64>) -> Result<Self, Error> {
        let mut manager = self.clone();
        Arc::make_mut(&mut manager.config).ttl = ttl;
        validate_core(&manager.config)?;
        Ok(manager)
    }

    async fn decode_mode(&self, token: &Token, mode: DecodeMode) -> Result<Payload, Error> {
        let payload = self.verified(token, mode)?;
        if self.config.blacklist_enabled && self.blacklist.has(&payload).await? {
            return Err(Error::TokenBlacklisted);
        }
        Ok(payload)
    }

    fn verified(&self, token: &Token, mode: DecodeMode) -> Result<Payload, Error> {
        let payload = self.verifier.verify(token.as_str())?;
        PayloadValidator::new(&self.config, self.clock.as_ref()).validate(&payload, mode)?;
        Ok(payload)
    }
}
