use std::{borrow::Cow, fmt};

use zeroize::ZeroizeOnDrop;

use crate::{Error, config::DEFAULT_MAX_TOKEN_BYTES};

/// Compact JWS corresponding to PHP `Token`.
#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct Token(String);

impl Token {
    /// Constructs a PHP-style `Token` with the default 16 KiB limit.
    ///
    /// ```
    /// use laravel_rust_jwt_auth_core::Token;
    /// assert!(Token::new("one.two.three").is_ok());
    /// ```
    pub fn new<'a>(value: impl Into<Cow<'a, str>>) -> Result<Self, Error> {
        Self::with_limit(value, DEFAULT_MAX_TOKEN_BYTES)
    }

    /// Constructs a PHP-style `Token` with an explicit size limit.
    pub fn with_limit<'a>(value: impl Into<Cow<'a, str>>, max_bytes: usize) -> Result<Self, Error> {
        let value = value.into();
        TokenValidator::new(max_bytes).validate(&value)?;
        Ok(Self(value.into_owned()))
    }

    /// Returns the compact value, like PHP `Token::get`.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token([REDACTED])")
    }
}

/// Compact-token structure validator corresponding to PHP `TokenValidator`.
#[derive(Clone, Copy, Debug)]
pub struct TokenValidator(usize);

impl TokenValidator {
    /// Sets the maximum token length in bytes for PHP-style structural validation.
    pub const fn new(max_bytes: usize) -> Self {
        Self(max_bytes)
    }

    /// Checks size, segment count and characters, like PHP `TokenValidator::check`.
    pub fn validate(&self, token: &str) -> Result<(), Error> {
        self.segments(token).map(|_| ())
    }

    pub(crate) fn segments<'a>(&self, token: &'a str) -> Result<[&'a str; 3], Error> {
        if token.len() > self.0 {
            return Err(Error::TokenInvalid);
        }

        let mut segments = token.split('.');
        let mut parts = [""; 3];
        for part in &mut parts {
            *part = segments.next().ok_or(Error::TokenInvalid)?;
            if part.is_empty()
                || !part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            {
                return Err(Error::TokenInvalid);
            }
        }

        if segments.next().is_some() {
            return Err(Error::TokenInvalid);
        }

        Ok(parts)
    }
}
