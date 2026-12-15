use std::marker::PhantomData;

use laravel::{
    auth::{Authenticatable, Authenticate, RequestGuard, UserProvider},
    axum::http::{HeaderValue, StatusCode, header},
    container::Registrar,
    http::{IntoMiddleware, Middleware, MiddlewareGroup, Next, Request, Response},
};
use laravel_rust_http::auth::{AuthCache, RequestUser};

use crate::{Error, JwtClaims, JwtGuard, JwtSubject, Payload, RefreshOptions, Token};

fn unauthorized() -> Response {
    let mut response = Response::new("Unauthorized").with_status(StatusCode::UNAUTHORIZED);
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("jwt-auth"));
    response
}

fn attach_token(mut response: Response, token: &Token) -> Response {
    if response.status().as_u16() >= 400 {
        return response;
    }
    let Ok(mut value) = HeaderValue::from_str(&format!("Bearer {}", token.as_str())) else {
        return response;
    };
    value.set_sensitive(true);
    response.headers_mut().insert(header::AUTHORIZATION, value);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[derive(Clone)]
struct VerifiedUser<U>(U);

#[derive(Clone)]
struct JwtInstalledUser;

struct VerifiedGuard<U>(PhantomData<fn() -> U>);

impl<U: Authenticatable> RequestGuard for VerifiedGuard<U> {
    type User = U;

    async fn user(&self, request: &mut Request) -> laravel::Result<Option<U>> {
        Ok(request
            .extension::<VerifiedUser<U>>()
            .map(|principal| principal.0.clone()))
    }
}

pub(crate) fn register_principal_guard<P: UserProvider>(app: &mut Registrar) {
    app.singleton::<VerifiedGuard<P::User>, _, _>(|_| async { Ok(VerifiedGuard(PhantomData)) });
}

async fn install_principal<U: Authenticatable>(
    mut request: Request,
    user: U,
    payload: Payload,
    next: Next,
) -> laravel::Result<Response> {
    request.extensions_mut().remove::<RequestUser<U>>();
    request.extensions_mut().remove::<JwtClaims>();
    request.extensions_mut().insert(VerifiedUser(user));
    request.extensions_mut().insert(JwtInstalledUser);
    request.extensions_mut().insert(JwtClaims(payload));
    // Laravel forgets the cached session Auth<U> before installing RequestUser<U>.
    Authenticate::via::<VerifiedGuard<U>>()
        .handle(request, next)
        .await
}

macro_rules! middleware {
    ($name:ident, $doc:literal, |$guard:ident, $request:ident, $next:ident| $body:block) => {
        #[doc = $doc]
        #[non_exhaustive]
        pub struct $name<P>(PhantomData<fn() -> P>);

        impl<P> $name<P> {
            /// Constructs the PHP-style middleware using the application's JWT guard.
            pub const fn new() -> Self {
                Self(PhantomData)
            }
        }

        impl<P> Default for $name<P> {
            fn default() -> Self {
                Self::new()
            }
        }

        impl<P: UserProvider> Middleware for $name<P>
        where
            P::User: JwtSubject,
        {
            #[allow(unused_mut)]
            async fn handle(&self, mut $request: Request, $next: Next) -> laravel::Result<Response> {
                let $guard = laravel::container::resolve::<JwtGuard<P>>().await?;
                $body
            }
        }
    };
}

middleware!(
    JwtAuthenticate,
    "Requires a user, like PHP `jwt.auth`.",
    |guard, request, next| {
        let Ok((_, payload, user)) = guard.authenticate(&request).await else {
            return Ok(unauthorized());
        };
        install_principal(request, user, payload, next).await
    }
);

middleware!(
    JwtCheck,
    "Authenticates opportunistically, like PHP `jwt.check`.",
    |guard, request, next| {
        request.extensions_mut().remove::<JwtClaims>();
        if request.extensions_mut().remove::<JwtInstalledUser>().is_some() {
            request.extensions_mut().remove::<RequestUser<P::User>>();
            request.extensions_mut().remove::<VerifiedUser<P::User>>();
            request.extensions_mut().insert(AuthCache::default());
        }
        match guard.authenticate(&request).await {
            Ok((_, payload, user)) => install_principal(request, user, payload, next).await,
            Err(Error::Storage) => Ok(Response::new("Service Unavailable").with_status(503)),
            Err(Error::UserProvider) => Ok(Response::new("Internal Server Error").with_status(500)),
            Err(_) => Ok(next.run(request).await),
        }
    }
);

middleware!(
    JwtRefreshToken,
    "Rotates a refreshable token, like PHP `jwt.refresh`.",
    |guard, request, next| {
        let Ok(token) = guard.token(&request) else {
            return Ok(unauthorized());
        };
        let Ok(replacement) = guard.refresh(&token, RefreshOptions::default()).await else {
            return Ok(unauthorized());
        };
        Ok(attach_token(next.run(request).await, &replacement))
    }
);

#[derive(Clone)]
struct PendingRenewal(Token);

struct AuthenticateForRenewal<P>(PhantomData<fn() -> P>);

impl<P: UserProvider> Middleware for AuthenticateForRenewal<P>
where
    P::User: JwtSubject,
{
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let guard = laravel::container::resolve::<JwtGuard<P>>().await?;
        let Ok((token, payload, user)) = guard.authenticate(&request).await else {
            return Ok(unauthorized());
        };
        request.extensions_mut().insert(PendingRenewal(token));
        install_principal(request, user, payload, next).await
    }
}

struct RenewAuthenticated<P>(PhantomData<fn() -> P>);

impl<P: UserProvider> Middleware for RenewAuthenticated<P>
where
    P::User: JwtSubject,
{
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let Some(PendingRenewal(token)) = request.extensions_mut().remove::<PendingRenewal>() else {
            return Ok(unauthorized());
        };
        request.extensions_mut().remove::<VerifiedUser<P::User>>();
        let guard = laravel::container::resolve::<JwtGuard<P>>().await?;
        let Ok(replacement) = guard.refresh(&token, RefreshOptions::default()).await else {
            return Ok(unauthorized());
        };
        Ok(attach_token(next.run(request).await, &replacement))
    }
}

/// Authenticates and renews, like PHP `jwt.renew`.
#[non_exhaustive]
pub struct JwtAuthenticateAndRenew<P>(PhantomData<fn() -> P>);

impl<P> JwtAuthenticateAndRenew<P> {
    /// Constructs the PHP-style middleware group using the application's JWT guard.
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<P> Default for JwtAuthenticateAndRenew<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: UserProvider> IntoMiddleware for JwtAuthenticateAndRenew<P>
where
    P::User: JwtSubject,
{
    fn into_group(self) -> MiddlewareGroup {
        MiddlewareGroup::new()
            .with(AuthenticateForRenewal::<P>(PhantomData))
            .with(RenewAuthenticated::<P>(PhantomData))
    }
}
