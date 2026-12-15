use std::fmt;

use serde_json::{Map, Value};

use crate::Error;

/// Immutable claims corresponding to PHP `Payload`.
///
/// Use `PayloadValidator` or `Manager` when consuming claims from a token.
#[derive(Clone, PartialEq, Eq)]
pub struct Payload(Map<String, Value>);

impl fmt::Debug for Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Payload")
            .field("claim_count", &self.0.len())
            .finish_non_exhaustive()
    }
}

impl Payload {
    /// Wraps claims as in PHP `Payload`. Validation is a separate operation.
    pub fn new(claims: Map<String, Value>) -> Self {
        Self(claims)
    }

    /// Returns the immutable claims, like PHP `Payload::toArray`.
    pub fn claims(&self) -> &Map<String, Value> {
        &self.0
    }

    /// Looks up a claim, like PHP `Payload::get`.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(name)
    }

    /// Checks claim presence, like PHP `Payload::hasKey`.
    pub fn has_key(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    /// Returns the subject (`sub`) claim, like PHP `Payload::get('sub')`.
    pub fn sub(&self) -> Option<&Value> {
        self.get("sub")
    }

    /// Parses a JSON object with the JWS decoder's nesting and duplicate-key checks.
    ///
    /// ```
    /// use laravel_rust_jwt_auth_core::Payload;
    ///
    /// let claims = Payload::from_json_bytes(br#"{"sub":"42"}"#, 32)?;
    /// assert_eq!(claims.sub_str(), Some("42"));
    /// # Ok::<(), laravel_rust_jwt_auth_core::Error>(())
    /// ```
    pub fn from_json_bytes(bytes: &[u8], max_depth: usize) -> Result<Self, Error> {
        crate::json::object(bytes, max_depth).map(Self)
    }

    /// Returns a string subject, like PHP `Payload::get('sub')` for string IDs.
    pub fn sub_str(&self) -> Option<&str> {
        self.sub().and_then(Value::as_str)
    }

    /// Returns the string issuer (`iss`) claim, like PHP `Payload::get('iss')`.
    pub fn iss(&self) -> Option<&str> {
        self.get("iss").and_then(Value::as_str)
    }

    /// Returns the integer issued-at (`iat`) claim, like PHP `Payload::get('iat')`.
    pub fn iat(&self) -> Option<i64> {
        self.get("iat").and_then(Value::as_i64)
    }

    /// Returns the integer not-before (`nbf`) claim, like PHP `Payload::get('nbf')`.
    pub fn nbf(&self) -> Option<i64> {
        self.get("nbf").and_then(Value::as_i64)
    }

    /// Returns the integer expiration (`exp`) claim, like PHP `Payload::get('exp')`.
    pub fn exp(&self) -> Option<i64> {
        self.get("exp").and_then(Value::as_i64)
    }

    /// Returns the string token ID (`jti`) claim, like PHP `Payload::get('jti')`.
    pub fn jti(&self) -> Option<&str> {
        self.get("jti").and_then(Value::as_str)
    }

    /// Returns the string subject model hash (`prv`), like PHP `Payload::get('prv')`.
    pub fn prv(&self) -> Option<&str> {
        self.get("prv").and_then(Value::as_str)
    }

    /// Returns the audience (`aud`) claim, like PHP `Payload::get('aud')`.
    pub fn aud(&self) -> Option<&Value> {
        self.get("aud")
    }

    /// Compares the given claims with PHP scalar coercion, like `Payload::matches`.
    pub fn matches(&self, claims: &Map<String, Value>) -> bool {
        !claims.is_empty()
            && claims
                .iter()
                .all(|(name, value)| self.get(name).is_some_and(|actual| loose_equal(actual, value)))
    }

    /// Compares the given claims by type and value, like PHP `Payload::matchesStrict`.
    pub fn matches_strict(&self, claims: &Map<String, Value>) -> bool {
        !claims.is_empty() && claims.iter().all(|(name, value)| self.get(name) == Some(value))
    }

    /// Serializes the claims, like PHP `Payload::toJson`.
    pub fn to_json(&self) -> Result<String, Error> {
        serde_json::to_string(&self.0).map_err(|_| Error::InvalidClaim)
    }
}

fn loose_equal(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Bool(value), other) | (other, Value::Bool(value)) => *value == truthy(other),
        (Value::Null, Value::String(value)) | (Value::String(value), Value::Null) => value.is_empty(),
        (Value::Null, other) | (other, Value::Null) => !truthy(other),
        (Value::Number(number), Value::String(string)) | (Value::String(string), Value::Number(number)) => {
            numeric_equal(&number.to_string(), string) == Some(true)
        }
        (Value::Number(left), Value::Number(right)) => {
            numeric_equal(&left.to_string(), &right.to_string()) == Some(true)
        }
        (Value::String(left), Value::String(right)) => numeric_equal(left, right).unwrap_or(left == right),
        _ => left == right,
    }
}

fn numeric_equal(left: &str, right: &str) -> Option<bool> {
    let (left, right) = (left.trim_ascii(), right.trim_ascii());
    if let (Ok(left), Ok(right)) = (left.parse::<i128>(), right.parse::<i128>()) {
        return Some(left == right);
    }
    let valid = |value: &str| {
        value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'+' | b'-' | b'.' | b'e' | b'E'))
    };
    if !valid(left) || !valid(right) {
        return None;
    }
    Some(left.parse::<f64>().ok()? == right.parse::<f64>().ok()?)
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64() != Some(0.0),
        Value::String(value) => !value.is_empty() && value != "0",
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
    }
}
