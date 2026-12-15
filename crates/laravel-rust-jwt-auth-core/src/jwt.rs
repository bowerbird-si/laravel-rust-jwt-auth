use std::sync::Arc;

use serde_json::{Map, Value};

use crate::{Error, Manager, Payload, RefreshOptions, Token, subject_model_hash, verify_subject_model};

/// A subject that can issue tokens, corresponding to PHP `Contracts\JWTSubject`.
pub trait JwtSubject {
    /// Returns the subject identifier, like PHP `getJWTIdentifier`.
    fn jwt_identifier(&self) -> String;

    /// Returns subject-specific custom claims, like PHP `getJWTCustomClaims`.
    fn jwt_custom_claims(&self) -> Map<String, Value>;

    /// Returns the class identifier used by PHP `JWT::hashSubjectModel`.
    fn jwt_subject_model(&self) -> &'static str;
}

/// High-level JWT service corresponding to PHP's `JWT`.
pub struct Jwt {
    manager: Arc<Manager>,
}

impl Jwt {
    /// Creates a stateless PHP-style JWT service with a shared manager.
    pub fn new(manager: Arc<Manager>) -> Self {
        Self { manager }
    }

    /// Issues a token for a subject, like PHP `JWT::fromSubject`.
    pub fn from_subject(&self, subject: &dyn JwtSubject, issuer: &str) -> Result<Token, Error> {
        self.from_subject_with_claims(subject, issuer, Map::new())
    }

    /// Issues a token with inline claims overriding subject claims, like PHP `JWT::claims()->fromSubject`.
    pub fn from_subject_with_claims(
        &self,
        subject: &dyn JwtSubject,
        issuer: &str,
        inline_claims: Map<String, Value>,
    ) -> Result<Token, Error> {
        let mut claims = Map::new();
        claims.insert("sub".into(), subject.jwt_identifier().into());
        if self.manager.config().lock_subject {
            claims.insert(
                "prv".into(),
                subject_model_hash(subject.jwt_subject_model()).into(),
            );
        }
        claims.extend(subject.jwt_custom_claims());
        claims.extend(inline_claims);
        self.manager.issue(issuer, claims)
    }

    /// Reports whether a token is valid, like PHP `JWT::check`.
    pub fn check(&self, token: &Token) -> bool {
        self.check_or_fail(token).is_ok()
    }

    /// Returns the authenticated claims or an error, like PHP `JWT::checkOrFail`.
    pub fn check_or_fail(&self, token: &Token) -> Result<Payload, Error> {
        self.manager.decode(token, true)
    }

    /// Returns the authenticated claims, like PHP `JWT::getPayload`.
    pub fn payload(&self, token: &Token) -> Result<Payload, Error> {
        self.check_or_fail(token)
    }

    /// Refreshes the given token, like PHP `JWT::refresh`.
    pub fn refresh(&self, token: &Token, options: RefreshOptions) -> Result<Token, Error> {
        self.manager.refresh(token, options)
    }

    /// Invalidates the given token, like PHP `JWT::invalidate`.
    pub fn invalidate(&self, token: &Token, force_forever: bool) -> Result<bool, Error> {
        self.manager.invalidate(token, force_forever)
    }

    /// Checks an authenticated payload's model binding, like PHP `JWT::checkSubjectModel`.
    pub fn check_subject_model(&self, payload: &Payload, model_name: &str) -> bool {
        verify_subject_model(payload, model_name)
    }
}
