use std::marker::PhantomData;

use laravel::{
    auth::UserProvider,
    axum::http::{HeaderValue, StatusCode, header},
    http::{Middleware, Next, Request, Response},
};

use crate::{JwtClaims, JwtGuard, JwtSubject, Payload, RefreshOptions, Token};
use laravel_rust_http::auth::RequestUser;

fn unauthorized() -> Response {
    let mut response = Response::new("Unauthorized").with_status(StatusCode::UNAUTHORIZED);
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("jwt-auth"));
    response
}

fn attach_token(mut response: Response, token: &Token) -> Response {
    let Ok(mut value) = HeaderValue::from_str(&format!("Bearer {}", token.as_str())) else {
        return unauthorized();
    };
    value.set_sensitive(true);
    response.headers_mut().insert(header::AUTHORIZATION, value);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn authenticate_request<P: UserProvider>(request: &mut Request, user: P::User, payload: Payload) {
    RequestUser::insert(request.extensions_mut(), user);
    request.extensions_mut().insert(JwtClaims(payload));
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
        authenticate_request::<P>(&mut request, user, payload);
        Ok(next.run(request).await)
    }
);

middleware!(
    JwtCheck,
    "Authenticates opportunistically, like PHP `jwt.check`.",
    |guard, request, next| {
        if let Ok((_, payload, user)) = guard.authenticate(&request).await {
            authenticate_request::<P>(&mut request, user, payload);
        }
        Ok(next.run(request).await)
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

middleware!(
    JwtAuthenticateAndRenew,
    "Authenticates and renews, like PHP `jwt.renew`.",
    |guard, request, next| {
        let Ok((token, payload, user)) = guard.authenticate(&request).await else {
            return Ok(unauthorized());
        };
        authenticate_request::<P>(&mut request, user, payload);
        let response = next.run(request).await;
        match guard.refresh(&token, RefreshOptions::default()).await {
            Ok(replacement) => Ok(attach_token(response, &replacement)),
            Err(_) => Ok(unauthorized()),
        }
    }
);
