use std::{borrow::Cow, sync::Arc};

use crate::{CoreConfig, Error, Token, config::DEFAULT_MAX_TOKEN_BYTES};

/// Framework-free view of the inputs PHP's parsers read from `Illuminate\Http\Request`.
pub trait TokenSource {
    /// Returns a request header. Implementations must match names case-insensitively.
    fn header(&self, _name: &str) -> Option<&str> {
        None
    }

    /// Returns a PHP-style server variable.
    fn server_var(&self, _name: &str) -> Option<&str> {
        None
    }

    /// Returns a URL query parameter, corresponding to PHP `Request::query`.
    fn query_param(&self, _name: &str) -> Option<&str> {
        None
    }

    /// Returns an input parameter, corresponding to PHP `Request::input`.
    fn input_param(&self, _name: &str) -> Option<&str> {
        None
    }

    /// Returns a route parameter, corresponding to PHP `Request::route`.
    fn route_param(&self, _name: &str) -> Option<&str> {
        None
    }

    /// Returns a cookie, corresponding to PHP `Request::cookie`.
    fn cookie(&self, _name: &str) -> Option<&str> {
        None
    }
}

/// Candidate extraction corresponding to PHP `Contracts\Http\Parser`.
pub trait TokenParser: Send + Sync {
    /// Names the PHP parser input to omit from old form data, for example `Some("access")`.
    fn input_key(&self) -> Option<&str> {
        None
    }

    /// Extracts a candidate, like PHP `Parser::parse`. The chain validates its structure.
    fn parse<'a>(&self, request: &'a dyn TokenSource) -> Result<Option<Cow<'a, str>>, Error>;
}

/// Header extraction corresponding to PHP `Http\Parser\AuthHeaders`.
pub struct AuthHeaders {
    name: String,
    prefix: String,
}

impl AuthHeaders {
    /// Sets the header and scheme, like PHP `setHeaderName` and `setHeaderPrefix`.
    pub fn new(name: impl Into<String>, prefix: impl Into<String>) -> Self {
        Self {
            name: name.into().to_ascii_lowercase(),
            prefix: prefix.into(),
        }
    }
}

impl Default for AuthHeaders {
    fn default() -> Self {
        Self::new("authorization", "bearer")
    }
}

impl TokenParser for AuthHeaders {
    fn parse<'a>(&self, request: &'a dyn TokenSource) -> Result<Option<Cow<'a, str>>, Error> {
        let header = request
            .header(&self.name)
            .filter(|value| !value.is_empty())
            .or_else(|| {
                request
                    .server_var("HTTP_AUTHORIZATION")
                    .filter(|value| !value.is_empty())
            })
            .or_else(|| request.server_var("REDIRECT_HTTP_AUTHORIZATION"));
        let Some(header) = header else {
            return Ok(None);
        };
        if header.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
            return Err(Error::TokenInvalid);
        }

        for candidate in header.rsplit(',') {
            let candidate = candidate.trim_ascii();
            if let Some((scheme, value)) = candidate.split_once([' ', '\t'])
                && scheme.eq_ignore_ascii_case(&self.prefix)
            {
                return Ok(Some(value.trim_ascii().into()));
            }
        }
        Ok(None)
    }
}

macro_rules! named_parser {
    ($name:ident, $getter:ident, $doc:literal) => {
        #[doc = $doc]
        pub struct $name(String);

        impl $name {
            /// Selects the token parameter name, like PHP `KeyTrait::setKey`.
            pub fn new(key: impl Into<String>) -> Self {
                Self(key.into())
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new("token")
            }
        }

        impl TokenParser for $name {
            fn input_key(&self) -> Option<&str> {
                Some(&self.0)
            }

            fn parse<'a>(&self, request: &'a dyn TokenSource) -> Result<Option<Cow<'a, str>>, Error> {
                Ok(request.$getter(&self.0).map(Cow::Borrowed))
            }
        }
    };
}

named_parser!(
    QueryString,
    query_param,
    "Query extraction corresponding to PHP `Http\\Parser\\QueryString`."
);
named_parser!(
    InputSource,
    input_param,
    "Input extraction corresponding to PHP `Http\\Parser\\InputSource`."
);
named_parser!(
    RouteParams,
    route_param,
    "Route extraction corresponding to PHP `Http\\Parser\\RouteParams`."
);

/// Decrypts a cookie as PHP's `Crypt::decrypt` does for the cookie parser.
pub type CookieDecryptor = dyn Fn(&str) -> Result<String, Error> + Send + Sync;

/// Cookie extraction corresponding to PHP `Http\Parser\Cookies`.
pub struct Cookies {
    key: String,
    decrypt: Option<Arc<CookieDecryptor>>,
}

impl Cookies {
    /// Selects a plaintext cookie, like PHP `Cookies(false)->setKey(...)`.
    pub fn new(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            decrypt: None,
        }
    }

    /// Requires successful decryption, like PHP `Cookies(true)`.
    pub fn with_decryptor(mut self, callback: Arc<CookieDecryptor>) -> Self {
        self.decrypt = Some(callback);
        self
    }
}

impl Default for Cookies {
    fn default() -> Self {
        Self::new("token")
    }
}

impl TokenParser for Cookies {
    fn parse<'a>(&self, request: &'a dyn TokenSource) -> Result<Option<Cow<'a, str>>, Error> {
        let Some(cookie) = request.cookie(&self.key) else {
            return Ok(None);
        };
        match &self.decrypt {
            Some(decrypt) => decrypt(cookie)
                .map(|value| Some(Cow::Owned(value)))
                .map_err(|_| Error::TokenInvalid),
            None => Ok(Some(Cow::Borrowed(cookie))),
        }
    }
}

/// Ordered parser chain corresponding to PHP `Http\Parser\Parser`.
///
/// For deployments that only accept Authorization headers, replace the chain with
/// `vec![Box::new(AuthHeaders::default())]`. Tokens in URL parameters may appear in access logs.
pub struct ParserChain {
    chain: Vec<Box<dyn TokenParser>>,
    max_token_bytes: usize,
}

impl ParserChain {
    /// Lists PHP parser keys for Laravel's old input exclusions, as in `chain.input_keys()`.
    pub fn input_keys(&self) -> impl Iterator<Item = &str> {
        self.chain.iter().filter_map(|parser| parser.input_key())
    }

    /// Creates the PHP-configured parser order with the designated cookie name and decryption policy.
    pub fn new(config: &CoreConfig, decryptor: Option<Arc<CookieDecryptor>>) -> Result<Self, Error> {
        let mut cookies = Cookies::new(&config.cookie_key_name);
        if config.decrypt_cookies {
            cookies = cookies.with_decryptor(decryptor.ok_or(Error::InvalidConfig)?);
        }
        Ok(Self::with_cookies(cookies, config.max_token_bytes))
    }

    fn with_cookies(cookies: Cookies, max_token_bytes: usize) -> Self {
        Self {
            chain: vec![
                Box::new(AuthHeaders::default()),
                Box::new(QueryString::default()),
                Box::new(InputSource::default()),
                Box::new(RouteParams::default()),
                Box::new(cookies),
            ],
            max_token_bytes,
        }
    }

    /// Reports whether a structurally valid candidate was found, like PHP `Parser::hasToken`.
    pub fn has_token(&self, request: &dyn TokenSource) -> Result<bool, Error> {
        self.parse_token(request).map(|token| token.is_some())
    }

    /// Returns the first nonempty candidate, like PHP `Parser::parseToken`.
    pub fn parse_token(&self, request: &dyn TokenSource) -> Result<Option<Token>, Error> {
        for parser in &self.chain {
            if let Some(candidate) = parser.parse(request)?
                && !candidate.is_empty()
            {
                return Token::with_limit(candidate, self.max_token_bytes).map(Some);
            }
        }
        Ok(None)
    }

    /// Replaces the parser order, like PHP `Parser::setChain`.
    pub fn set_chain(&mut self, chain: Vec<Box<dyn TokenParser>>) {
        self.chain = chain;
    }

    /// Appends a parser, like PHP `Parser::addParser`.
    pub fn add_parser(&mut self, parser: impl TokenParser + 'static) {
        self.chain.push(Box::new(parser));
    }
}

impl Default for ParserChain {
    fn default() -> Self {
        Self::with_cookies(Cookies::default(), DEFAULT_MAX_TOKEN_BYTES)
    }
}

#[cfg(test)]
mod input_tests {
    use super::*;
    #[test]
    fn custom_input_keys() {
        let mut chain = ParserChain::default();
        chain.set_chain(vec![
            Box::new(InputSource::new("access")),
            Box::new(QueryString::new("auth")),
        ]);
        assert_eq!(chain.input_keys().collect::<Vec<_>>(), ["access", "auth"]);
    }
}
