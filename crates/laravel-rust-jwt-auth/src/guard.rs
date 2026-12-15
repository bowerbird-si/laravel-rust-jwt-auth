use std::sync::Arc;

use laravel::{
    auth::{Authenticatable, RequestGuard, UserProvider},
    http::Request,
};
use serde_json::{Map, Value};

use crate::{Error, JwtManager, JwtSubject, LaravelRequestParser, Payload, RefreshOptions, Token};

/// Verified PHP `JWTGuard::payload` claims stored by JWT middleware.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct JwtClaims(pub Payload);

type UserId<P> = <<P as UserProvider>::User as Authenticatable>::Id;

/// Stateless Laravel request guard corresponding to PHP's `JWTGuard`.
#[non_exhaustive]
pub struct JwtGuard<P: UserProvider> {
    provider: Arc<P>,
    manager: JwtManager,
    parser: Arc<LaravelRequestParser>,
    issuer: Arc<str>,
    claims: Map<String, Value>,
}

impl<P: UserProvider> Clone for JwtGuard<P> {
    fn clone(&self) -> Self {
        Self {
            provider: self.provider.clone(),
            manager: self.manager.clone(),
            parser: self.parser.clone(),
            issuer: self.issuer.clone(),
            claims: self.claims.clone(),
        }
    }
}

impl<P: UserProvider> JwtGuard<P> {
    /// Constructs a PHP-style JWT guard for a Laravel user provider.
    pub fn new(
        provider: Arc<P>,
        manager: JwtManager,
        parser: Arc<LaravelRequestParser>,
        issuer: impl Into<Arc<str>>,
    ) -> Self {
        Self {
            provider,
            manager,
            parser,
            issuer: issuer.into(),
            claims: Map::new(),
        }
    }

    /// Verifies credentials without authenticating a request, like PHP `JWTGuard::validate`.
    pub async fn validate(&self, login: &str, password: &str) -> Result<bool, Error> {
        Ok(self.once(login, password).await?.is_some())
    }

    /// Returns the matching user without issuing a token, like PHP `JWTGuard::once`.
    pub async fn once(&self, login: &str, password: &str) -> Result<Option<P::User>, Error> {
        let user = self
            .provider
            .find_for_login(login)
            .await
            .map_err(|_| Error::UserProvider)?;
        let hash = user.as_ref().and_then(Authenticatable::auth_password);
        let valid = laravel_rust_core::hash::check_login(password, hash).await && hash.is_some();
        Ok(user.filter(|_| valid))
    }

    /// Looks up a user without issuing a token, like PHP `JWTGuard::onceUsingId`.
    pub async fn once_using_id(&self, id: &UserId<P>) -> Result<Option<P::User>, Error> {
        self.by_id(id).await
    }

    /// Looks up a user, like PHP `JWTGuard::byId`.
    pub async fn by_id(&self, id: &UserId<P>) -> Result<Option<P::User>, Error> {
        self.provider.find(id).await.map_err(|_| Error::UserProvider)
    }

    /// Revokes the supplied token, like PHP `JWTGuard::logout`.
    pub async fn logout(&self, token: &Token, force_forever: bool) -> Result<(), Error> {
        self.invalidate(token, force_forever).await
    }

    /// Revokes the request token, like PHP `JWTGuard::logout` with its current token.
    pub async fn logout_request(&self, request: &Request, force_forever: bool) -> Result<(), Error> {
        self.logout(&self.token(request)?, force_forever).await
    }

    /// Revokes the token, like PHP `JWTGuard::invalidate`.
    pub async fn invalidate(&self, token: &Token, force_forever: bool) -> Result<(), Error> {
        self.manager.invalidate(token, force_forever).await
    }

    /// Returns verified claims, like PHP `JWTGuard::payload`.
    pub async fn payload(&self, request: &Request) -> Result<Payload, Error> {
        self.manager.decode(&self.token(request)?).await
    }

    /// Returns the token lifetime, like PHP `JWTGuard::getTTL`.
    pub fn ttl(&self) -> Option<u64> {
        self.manager.ttl()
    }

    /// Sets the issuance lifetime on this guard value, like PHP `JWTGuard::setTTL`.
    pub fn with_ttl(&self, ttl: Option<u64>) -> Result<Self, Error> {
        let mut guard = self.clone();
        guard.manager = self.manager.with_ttl(ttl)?;
        Ok(guard)
    }

    /// Sets default inline claims, like PHP `JWTGuard::claims`.
    pub fn with_claims(&self, claims: Map<String, Value>) -> Result<Self, Error> {
        crate::core::validate_custom_claims(&claims)?;
        let mut guard = self.clone();
        guard.claims.extend(claims);
        Ok(guard)
    }

    pub(crate) fn token(&self, request: &Request) -> Result<Token, Error> {
        self.parser.parse_token(request)?.ok_or(Error::TokenInvalid)
    }
}

impl<P: UserProvider> JwtGuard<P>
where
    P::User: JwtSubject,
{
    /// Resolves the token's authenticated user, like PHP `JWTGuard::user`.
    pub async fn user(&self, request: &Request) -> laravel::Result<Option<P::User>> {
        match self.authenticate(request).await {
            Ok((_, _, user)) => Ok(Some(user)),
            Err(Error::UserProvider | Error::Storage) => {
                Err(laravel::Error::msg("JWT authentication service unavailable"))
            }
            Err(_) => Ok(None),
        }
    }

    /// Requires a user, like PHP `JWTGuard::userOrFail`.
    pub async fn user_or_fail(&self, request: &Request) -> Result<P::User, Error> {
        match self.authenticate(request).await {
            Ok((_, _, user)) => Ok(user),
            Err(error @ (Error::UserProvider | Error::Storage)) => Err(error),
            Err(_) => Err(Error::UserNotDefined),
        }
    }

    /// Returns the authenticated user's ID, like PHP `JWTGuard::id`.
    pub async fn id(&self, request: &Request) -> laravel::Result<Option<String>> {
        self.user(request)
            .await?
            .map(|user| laravel_rust_http::auth::id_string(&user.auth_id()))
            .transpose()
    }

    /// Verifies credentials and issues a token, like PHP `JWTGuard::attempt`.
    pub async fn attempt(&self, login: &str, password: &str) -> Result<Option<String>, Error> {
        match self.once(login, password).await? {
            Some(user) => self.login(&user).await.map(Some),
            None => Ok(None),
        }
    }

    /// Issues a token, like PHP `JWTGuard::login`.
    pub async fn login(&self, user: &P::User) -> Result<String, Error> {
        self.login_with_claims(user, Map::new()).await
    }

    /// Issues a token with inline claims, like PHP `JWTGuard::claims()->login`.
    pub async fn login_with_claims(
        &self,
        user: &P::User,
        inline: Map<String, Value>,
    ) -> Result<String, Error> {
        let mut claims = self.claims.clone();
        claims.extend(inline);
        self.manager
            .from_subject_with_claims(user, &self.issuer, claims)
            .map(|token| token.as_str().to_owned())
    }

    /// Issues a token by identifier, like PHP `JWTGuard::tokenById`.
    pub async fn token_by_id(&self, id: &UserId<P>) -> Result<Option<String>, Error> {
        match self.by_id(id).await? {
            Some(user) => self.login(&user).await.map(Some),
            None => Ok(None),
        }
    }

    /// Rotates the token after verifying its subject binding, like PHP `JWTGuard::refresh`.
    pub async fn refresh(&self, token: &Token, mut options: RefreshOptions) -> Result<Token, Error> {
        let payload = self.manager.decode_for_refresh(token).await?;
        self.verify_subject_for_payload(&payload).await?;
        let mut claims = self.claims.clone();
        claims.extend(options.extra_claims);
        options.extra_claims = claims;
        self.manager.refresh(token, options).await
    }

    pub(crate) async fn authenticate(&self, request: &Request) -> Result<(Token, Payload, P::User), Error> {
        let token = self.token(request)?;
        let payload = self.manager.decode(&token).await?;
        let user = self.verify_subject_for_payload(&payload).await?;
        Ok((token, payload, user))
    }

    async fn verify_subject_for_payload(&self, payload: &Payload) -> Result<P::User, Error> {
        let subject = payload
            .sub()
            .filter(|value| !value.is_null())
            .ok_or(Error::TokenInvalid)?;
        let id = match serde_json::from_value(subject.clone()) {
            Ok(id) => id,
            Err(_) => serde_json::from_str(subject.as_str().ok_or(Error::TokenInvalid)?)
                .map_err(|_| Error::TokenInvalid)?,
        };
        let user = self.by_id(&id).await?.ok_or(Error::UserNotDefined)?;
        if !self
            .manager
            .check_subject_model(payload, user.jwt_subject_model())
        {
            return Err(Error::TokenInvalid);
        }
        Ok(user)
    }
}

impl<P: UserProvider> RequestGuard for JwtGuard<P>
where
    P::User: JwtSubject,
{
    type User = P::User;

    async fn user(&self, request: &mut Request) -> laravel::Result<Option<P::User>> {
        JwtGuard::user(self, request).await
    }
}
