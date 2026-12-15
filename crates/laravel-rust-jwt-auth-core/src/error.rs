/// Errors corresponding to jwt-auth exceptions. Messages contain no input values.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// PHP `TokenInvalidException`: the token could not be parsed, authenticated or validated.
    #[error("invalid token")]
    TokenInvalid,
    /// PHP `InvalidClaimException`: a claim has an invalid value.
    #[error("invalid claim")]
    InvalidClaim,
    /// PHP `TokenExpiredException`: the token expired for the requested operation.
    #[error("token expired")]
    TokenExpired,
    /// PHP `TokenBlacklistedException`: the token was revoked.
    #[error("token blacklisted")]
    TokenBlacklisted,
    /// PHP `SecretMissingException`: no shared secret was configured.
    #[error("signing secret missing")]
    SecretMissing,
    /// PHP `JWTException`: an algorithm is unsupported.
    #[error("unsupported signing algorithm")]
    UnsupportedAlgorithm,
    /// PHP `JWTException`: the key is malformed or incompatible with the algorithm.
    #[error("invalid key")]
    InvalidKey,
    /// PHP `JWTException`: token signing failed.
    #[error("token signing failed")]
    Signing,
    /// PHP `JWTException`: the operating system could not supply randomness.
    #[error("secure randomness unavailable")]
    Randomness,
    /// PHP `JWTException`: invalid configuration.
    #[error("invalid JWT configuration")]
    InvalidConfig,
    /// PHP `JWTException`: invalidation requires the blacklist.
    #[error("blacklist disabled")]
    BlacklistDisabled,
    /// PHP `UserNotDefinedException`: the request has no authenticated user.
    #[error("authenticated user missing")]
    UserNotDefined,
    /// The authentication provider could not look up a user.
    #[error("user lookup failed")]
    UserProvider,
    /// The blacklist storage operation failed.
    #[error("blacklist storage operation failed")]
    Storage,
}
