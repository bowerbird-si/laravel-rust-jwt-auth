use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Serialize;
use serde_json::Value;

use crate::{
    Algorithm, Error, KeyResolver, Payload, SigningKey, Token, TokenValidator, VerifyingKey,
    config::{DEFAULT_MAX_JSON_DEPTH, DEFAULT_MAX_TOKEN_BYTES},
    json,
    keys::validate_kid,
};

/// Compact JWS signing corresponding to PHP's `Providers\JWT\Lcobucci::encode`.
pub struct JwtSigner {
    key: SigningKey,
    kid: Option<String>,
    max_token_bytes: usize,
    max_json_depth: usize,
}

impl JwtSigner {
    /// Creates a PHP-style JWS signer using the default token limits.
    pub fn new(key: SigningKey) -> Self {
        Self {
            key,
            kid: None,
            max_token_bytes: DEFAULT_MAX_TOKEN_BYTES,
            max_json_depth: DEFAULT_MAX_JSON_DEPTH,
        }
    }

    /// Sets the protected key ID for use with a `KeyResolver`.
    pub fn with_key_id(mut self, kid: impl Into<String>) -> Result<Self, Error> {
        let kid = kid.into();
        validate_kid(&kid).map_err(|_| Error::InvalidKey)?;
        self.kid = Some(kid);
        Ok(self)
    }

    /// Returns the PHP `algo` setting bound to the signing key.
    pub fn algorithm(&self) -> Algorithm {
        self.key.algorithm()
    }

    /// Sets the same token limits used by the verifier.
    pub fn with_limits(mut self, max_token_bytes: usize, max_json_depth: usize) -> Self {
        self.max_token_bytes = max_token_bytes;
        self.max_json_depth = max_json_depth;
        self
    }

    /// Signs an immutable payload, like PHP `Providers\JWT\Lcobucci::encode`.
    pub fn encode(&self, payload: &Payload) -> Result<Token, Error> {
        #[derive(Serialize)]
        struct Header<'a> {
            typ: &'static str,
            alg: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            kid: Option<&'a str>,
        }

        let header = serde_json::to_vec(&Header {
            typ: "JWT",
            alg: self.algorithm().as_str(),
            kid: self.kid.as_deref(),
        })
        .map_err(|_| Error::Signing)?;
        let payload = payload.to_json()?;
        if payload.len() > self.max_token_bytes {
            return Err(Error::TokenInvalid);
        }
        json::object(payload.as_bytes(), self.max_json_depth)?;

        let mut token = URL_SAFE_NO_PAD.encode(header);
        token.push('.');
        URL_SAFE_NO_PAD.encode_string(payload, &mut token);
        let signature = self.key.sign(token.as_bytes())?;
        token.push('.');
        URL_SAFE_NO_PAD.encode_string(signature, &mut token);
        Token::with_limit(token, self.max_token_bytes)
    }
}

/// Compact JWS verification corresponding to PHP's `Providers\JWT\Lcobucci::decode`.
pub struct JwtVerifier {
    algorithm: Algorithm,
    keys: VerificationKeys,
    max_token_bytes: usize,
    max_json_depth: usize,
}

enum VerificationKeys {
    Single(Box<VerifyingKey>),
    Resolver(Arc<dyn KeyResolver>),
}

impl JwtVerifier {
    /// Creates a PHP-style verifier bound to one key and its algorithm.
    pub fn new(key: VerifyingKey) -> Self {
        Self::with_keys(key.algorithm(), VerificationKeys::Single(Box::new(key)))
    }

    /// Verifies only the configured algorithm and resolves keys by exact protected `kid`.
    pub fn with_resolver(algorithm: Algorithm, resolver: Arc<dyn KeyResolver>) -> Self {
        Self::with_keys(algorithm, VerificationKeys::Resolver(resolver))
    }

    fn with_keys(algorithm: Algorithm, keys: VerificationKeys) -> Self {
        Self {
            algorithm,
            keys,
            max_token_bytes: DEFAULT_MAX_TOKEN_BYTES,
            max_json_depth: DEFAULT_MAX_JSON_DEPTH,
        }
    }

    /// Returns the configured PHP `algo` setting.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Sets the compact token byte limit and JSON nesting limit.
    pub fn with_limits(mut self, max_token_bytes: usize, max_json_depth: usize) -> Self {
        self.max_token_bytes = max_token_bytes;
        self.max_json_depth = max_json_depth;
        self
    }

    /// Authenticates a compact JWS and returns its claims, like PHP `Lcobucci::decode`.
    ///
    /// Run `PayloadValidator` or use `Manager::decode` to enforce claim and revocation policy.
    pub fn verify(&self, token: &str) -> Result<Payload, Error> {
        let [header_segment, payload_segment, signature_segment] =
            TokenValidator::new(self.max_token_bytes).segments(token)?;
        let header = json::object(&decode_segment(header_segment)?, self.max_json_depth)?;
        if header.get("alg").and_then(Value::as_str) != Some(self.algorithm.as_str())
            || header.contains_key("crit")
            || header.get("b64").is_some_and(|value| value != &Value::Bool(true))
        {
            return Err(Error::TokenInvalid);
        }

        let kid = header
            .get("kid")
            .map(|value| {
                let kid = value.as_str().ok_or(Error::TokenInvalid)?;
                validate_kid(kid)?;
                Ok(kid)
            })
            .transpose()?;
        let key = match &self.keys {
            VerificationKeys::Single(key) => key,
            VerificationKeys::Resolver(resolver) => resolver
                .resolve(kid.ok_or(Error::TokenInvalid)?)
                .ok_or(Error::TokenInvalid)?,
        };
        if key.algorithm() != self.algorithm {
            return Err(Error::TokenInvalid);
        }
        let payload = decode_segment(payload_segment)?;
        let signature = decode_segment(signature_segment)?;
        let signing_input = &token.as_bytes()[..header_segment.len() + 1 + payload_segment.len()];
        key.verify(signing_input, &signature)?;
        Ok(Payload::new(json::object(&payload, self.max_json_depth)?))
    }
}

fn decode_segment(segment: &str) -> Result<Vec<u8>, Error> {
    URL_SAFE_NO_PAD.decode(segment).map_err(|_| Error::TokenInvalid)
}
