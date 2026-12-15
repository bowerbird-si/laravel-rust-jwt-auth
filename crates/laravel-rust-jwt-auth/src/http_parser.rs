use std::{
    cell::{Cell, OnceCell},
    collections::HashMap,
    sync::Arc,
};

use laravel::http::Request;
use serde_json::Value;

use crate::{CoreConfig, Error, ParserChain, Token, core::TokenSource};

/// Adapts Laravel's request to the PHP `Http\Parser\Parser` chain.
#[non_exhaustive]
pub struct LaravelRequestParser {
    config: CoreConfig,
    custom: Option<Arc<ParserChain>>,
}

impl LaravelRequestParser {
    /// Uses PHP's header, query, input, route and cookie order.
    pub fn new(config: CoreConfig) -> Self {
        Self { config, custom: None }
    }

    /// Replaces the parser order, like PHP `Parser::setChain`.
    pub fn with_parser_chain(self, chain: ParserChain) -> Self {
        self.with_shared_chain(Arc::new(chain))
    }

    pub(crate) fn with_shared_chain(mut self, chain: Arc<ParserChain>) -> Self {
        self.custom = Some(chain);
        self
    }

    /// Extracts the first candidate from the Laravel request, like PHP `Parser::parseToken`.
    ///
    /// Call Laravel's `Request::load_input` first in middleware that accepts form or JSON tokens.
    /// Enable JWT cookie decryption on routes that receive the encrypted cookie directly.
    pub fn parse_token(&self, request: &Request) -> Result<Option<Token>, Error> {
        let source = RequestSource {
            request,
            decrypt_cookies: self.config.decrypt_cookies,
            invalid_cookie: Cell::new(false),
            query: OnceCell::new(),
            body: OnceCell::new(),
            cookies: OnceCell::new(),
        };
        let result = if let Some(chain) = &self.custom {
            chain.parse_token(&source)
        } else {
            // RequestSource applies the Laravel decrypter lazily when the chain reads a cookie.
            let mut config = self.config.clone();
            config.decrypt_cookies = false;
            ParserChain::new(&config, None)?.parse_token(&source)
        };
        if source.invalid_cookie.get() {
            Err(Error::TokenInvalid)
        } else {
            result
        }
    }

    /// Reports whether a token is present, like PHP `Parser::hasToken`.
    pub fn has_token(&self, request: &Request) -> Result<bool, Error> {
        self.parse_token(request).map(|token| token.is_some())
    }
}

struct RequestSource<'a> {
    request: &'a Request,
    decrypt_cookies: bool,
    invalid_cookie: Cell<bool>,
    query: OnceCell<HashMap<String, String>>,
    body: OnceCell<HashMap<String, Value>>,
    cookies: OnceCell<HashMap<String, CookieValue>>,
}

struct CookieValue {
    raw: String,
    decrypted: OnceCell<Option<String>>,
}

impl RequestSource<'_> {
    fn body(&self) -> Option<HashMap<String, Value>> {
        let bytes = self.request.content()?;
        let media = self
            .request
            .header("content-type")?
            .split(';')
            .next()?
            .trim()
            .to_ascii_lowercase();
        if media == "application/x-www-form-urlencoded" {
            Some(
                form_urlencoded::parse(bytes)
                    .into_owned()
                    .map(|(key, value)| (key, Value::String(value)))
                    .collect(),
            )
        } else if media == "application/json" || media.ends_with("+json") {
            serde_json::from_slice(bytes).ok()
        } else {
            None
        }
    }

    fn cookies(&self) -> HashMap<String, CookieValue> {
        let mut cookies = HashMap::new();
        for cookie in laravel_rust_core::cookie::parse(self.request.headers()) {
            cookies
                .entry(cookie.name().to_owned())
                .or_insert_with(|| CookieValue {
                    raw: cookie.value().to_owned(),
                    decrypted: OnceCell::new(),
                });
        }
        cookies
    }
}

impl TokenSource for RequestSource<'_> {
    fn header(&self, name: &str) -> Option<&str> {
        self.request.header(name)
    }

    fn query_param(&self, name: &str) -> Option<&str> {
        self.query
            .get_or_init(|| {
                self.request.uri().query().map_or_else(HashMap::new, |query| {
                    form_urlencoded::parse(query.as_bytes()).into_owned().collect()
                })
            })
            .get(name)
            .map(String::as_str)
    }

    fn input_param(&self, name: &str) -> Option<&str> {
        self.body
            .get_or_init(|| self.body().unwrap_or_default())
            .get(name)
            .and_then(Value::as_str)
    }

    fn route_param(&self, name: &str) -> Option<&str> {
        self.request.route(name)
    }

    fn cookie(&self, name: &str) -> Option<&str> {
        let cookie = self.cookies.get_or_init(|| self.cookies()).get(name)?;
        if !self.decrypt_cookies {
            return Some(&cookie.raw);
        }
        let decoded = cookie.decrypted.get_or_init(|| {
            laravel_rust_http::cookie::decrypt_value(name, &cookie.raw, self.request.encrypter().ok()?)
        });
        if decoded.is_none() {
            self.invalid_cookie.set(true);
        }
        decoded.as_deref()
    }
}
