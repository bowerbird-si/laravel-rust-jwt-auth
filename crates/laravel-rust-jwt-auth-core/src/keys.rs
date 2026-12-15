use std::{collections::HashMap, fmt, str::FromStr};

use getrandom::SysRng;
use hmac::{Hmac, KeyInit, Mac};
use pkcs8::{DecodePrivateKey, DecodePublicKey, SecretDocument};
use rsa::{
    Pkcs1v15Sign, PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey,
    pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey},
    signature::{Signer, Verifier},
    traits::PublicKeyParts,
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Error;

macro_rules! hmac_sign {
    ($digest:ty, $secret:expr, $message:expr) => {{
        let mut mac = Hmac::<$digest>::new_from_slice($secret.as_bytes()).map_err(|_| Error::InvalidKey)?;
        mac.update($message);
        Ok(mac.finalize().into_bytes().to_vec())
    }};
}

macro_rules! hmac_verify {
    ($digest:ty, $secret:expr, $message:expr, $signature:expr) => {{
        let mut mac = Hmac::<$digest>::new_from_slice($secret.as_bytes()).map_err(|_| Error::InvalidKey)?;
        mac.update($message);
        mac.verify_slice($signature).map_err(|_| Error::TokenInvalid)
    }};
}

macro_rules! ec_sign {
    ($curve:ident, $key:expr, $message:expr) => {{
        let signature: $curve::ecdsa::Signature = $key.try_sign($message).map_err(|_| Error::Signing)?;
        Ok(signature.to_bytes().to_vec())
    }};
}

macro_rules! ec_verify {
    ($curve:ident, $key:expr, $message:expr, $signature:expr) => {{
        let signature = $curve::ecdsa::Signature::from_slice($signature).map_err(|_| Error::TokenInvalid)?;
        $key.verify($message, &signature).map_err(|_| Error::TokenInvalid)
    }};
}

/// JWS algorithms corresponding to PHP's `config('jwt.algo')`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// PHP `HS256`, HMAC with SHA-256.
    #[default]
    HS256,
    /// PHP `HS384`, HMAC with SHA-384.
    HS384,
    /// PHP `HS512`, HMAC with SHA-512.
    HS512,
    /// PHP `RS256`, RSA PKCS#1 v1.5 with SHA-256.
    RS256,
    /// PHP `RS384`, RSA PKCS#1 v1.5 with SHA-384.
    RS384,
    /// PHP `RS512`, RSA PKCS#1 v1.5 with SHA-512.
    RS512,
    /// PHP `ES256`, P-256 with SHA-256.
    ES256,
    /// PHP `ES384`, P-384 with SHA-384.
    ES384,
    /// PHP `ES512`, P-521 with SHA-512.
    ES512,
    /// PHP `EdDSA`, using Ed25519 keys.
    EdDSA,
}

impl Algorithm {
    /// Returns the exact PHP `algo` setting and protected header name.
    ///
    /// ```
    /// use laravel_rust_jwt_auth_core::Algorithm;
    /// assert_eq!(Algorithm::EdDSA.as_str(), "EdDSA");
    /// ```
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HS256 => "HS256",
            Self::HS384 => "HS384",
            Self::HS512 => "HS512",
            Self::RS256 => "RS256",
            Self::RS384 => "RS384",
            Self::RS512 => "RS512",
            Self::ES256 => "ES256",
            Self::ES384 => "ES384",
            Self::ES512 => "ES512",
            Self::EdDSA => "EdDSA",
        }
    }

    /// Reports whether PHP expects public and private keys for this algorithm.
    pub const fn is_asymmetric(self) -> bool {
        self.min_secret_bytes() == 0
    }

    /// Returns the minimum HMAC secret length, or zero for asymmetric algorithms.
    pub const fn min_secret_bytes(self) -> usize {
        match self {
            Self::HS256 => 32,
            Self::HS384 => 48,
            Self::HS512 => 64,
            _ => 0,
        }
    }
}

impl FromStr for Algorithm {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Error> {
        match value {
            "HS256" => Ok(Self::HS256),
            "HS384" => Ok(Self::HS384),
            "HS512" => Ok(Self::HS512),
            "RS256" => Ok(Self::RS256),
            "RS384" => Ok(Self::RS384),
            "RS512" => Ok(Self::RS512),
            "ES256" => Ok(Self::ES256),
            "ES384" => Ok(Self::ES384),
            "ES512" => Ok(Self::ES512),
            "EdDSA" => Ok(Self::EdDSA),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }
}

/// Zeroizing byte buffer for the PHP `secret` setting.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// Takes ownership of bytes for PHP's `JWT_SECRET`. The chosen algorithm checks their length.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// Explicitly exposes the PHP `JWT_SECRET` bytes for cryptographic use.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

/// Signing material bound to one algorithm, corresponding to PHP's provider secret or private key.
pub struct SigningKey {
    algorithm: Algorithm,
    material: SigningMaterial,
}

enum SigningMaterial {
    Hmac(Secret),
    Rsa(Box<RsaPrivateKey>),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(p521::ecdsa::SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
}

// Each variant owns an underlying key that zeroizes on drop.
impl ZeroizeOnDrop for SigningKey {}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKey([REDACTED])")
    }
}

impl SigningKey {
    /// Configures the PHP shared secret for a supported HMAC algorithm.
    pub fn from_secret(algorithm: Algorithm, secret: Secret) -> Result<Self, Error> {
        validate_secret(algorithm, &secret)?;
        Ok(Self {
            algorithm,
            material: SigningMaterial::Hmac(secret),
        })
    }

    /// Loads the PHP `keys.private` PEM and optional `keys.passphrase`.
    ///
    /// Accepts PKCS#8 (optionally encrypted), PKCS#1 RSA and SEC1 EC.
    pub fn from_pem(algorithm: Algorithm, pem: &str, passphrase: Option<&str>) -> Result<Self, Error> {
        if !algorithm.is_asymmetric() {
            return Err(Error::InvalidKey);
        }
        let (label, document) = SecretDocument::from_pem(pem.trim()).map_err(|_| Error::InvalidKey)?;
        let document = if label == "ENCRYPTED PRIVATE KEY" {
            let password = passphrase.ok_or(Error::InvalidKey)?;
            let info = pkcs8::EncryptedPrivateKeyInfoRef::try_from(document.as_bytes())
                .map_err(|_| Error::InvalidKey)?;
            info.decrypt(password).map_err(|_| Error::InvalidKey)?
        } else {
            document
        };
        let der = document.as_bytes();
        let pkcs8 = matches!(label, "PRIVATE KEY" | "ENCRYPTED PRIVATE KEY");

        let material = match algorithm {
            Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 => {
                let key = if pkcs8 {
                    RsaPrivateKey::from_pkcs8_der(der).map_err(|_| Error::InvalidKey)?
                } else if label == "RSA PRIVATE KEY" {
                    RsaPrivateKey::from_pkcs1_der(der).map_err(|_| Error::InvalidKey)?
                } else {
                    return Err(Error::InvalidKey);
                };
                validate_rsa_bits(key.n().bit_width() as usize)?;
                SigningMaterial::Rsa(Box::new(key))
            }
            Algorithm::ES256 if pkcs8 => SigningMaterial::P256(
                p256::ecdsa::SigningKey::from_pkcs8_der(der).map_err(|_| Error::InvalidKey)?,
            ),
            Algorithm::ES384 if pkcs8 => SigningMaterial::P384(
                p384::ecdsa::SigningKey::from_pkcs8_der(der).map_err(|_| Error::InvalidKey)?,
            ),
            Algorithm::ES512 if pkcs8 => SigningMaterial::P521(
                p521::ecdsa::SigningKey::from_pkcs8_der(der).map_err(|_| Error::InvalidKey)?,
            ),
            Algorithm::ES256 if label == "EC PRIVATE KEY" => SigningMaterial::P256(
                p256::SecretKey::from_sec1_der(der)
                    .map_err(|_| Error::InvalidKey)?
                    .into(),
            ),
            Algorithm::ES384 if label == "EC PRIVATE KEY" => SigningMaterial::P384(
                p384::SecretKey::from_sec1_der(der)
                    .map_err(|_| Error::InvalidKey)?
                    .into(),
            ),
            Algorithm::ES512 if label == "EC PRIVATE KEY" => SigningMaterial::P521(
                p521::SecretKey::from_sec1_der(der)
                    .map_err(|_| Error::InvalidKey)?
                    .into(),
            ),
            Algorithm::EdDSA if pkcs8 => SigningMaterial::Ed25519(
                ed25519_dalek::SigningKey::from_pkcs8_der(der).map_err(|_| Error::InvalidKey)?,
            ),
            _ => return Err(Error::InvalidKey),
        };
        Ok(Self { algorithm, material })
    }

    /// Loads a 32-byte Ed25519 seed or the 64-byte libsodium keypair used by PHP's EdDSA provider.
    pub fn from_ed25519_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let key = if let Ok(seed) = <&[u8; 32]>::try_from(bytes) {
            ed25519_dalek::SigningKey::from_bytes(seed)
        } else {
            let keypair = <&[u8; 64]>::try_from(bytes).map_err(|_| Error::InvalidKey)?;
            ed25519_dalek::SigningKey::from_keypair_bytes(keypair).map_err(|_| Error::InvalidKey)?
        };
        Ok(Self {
            algorithm: Algorithm::EdDSA,
            material: SigningMaterial::Ed25519(key),
        })
    }

    /// Returns the bound PHP `algo` setting.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Derives the matching PHP provider verification key.
    pub fn verifying_key(&self) -> VerifyingKey {
        let material = match &self.material {
            SigningMaterial::Hmac(secret) => VerifyingMaterial::Hmac(secret.clone()),
            SigningMaterial::Rsa(key) => VerifyingMaterial::Rsa(key.to_public_key()),
            SigningMaterial::P256(key) => VerifyingMaterial::P256(*key.verifying_key()),
            SigningMaterial::P384(key) => VerifyingMaterial::P384(*key.verifying_key()),
            SigningMaterial::P521(key) => VerifyingMaterial::P521(*key.verifying_key()),
            SigningMaterial::Ed25519(key) => VerifyingMaterial::Ed25519(key.verifying_key()),
        };
        VerifyingKey {
            algorithm: self.algorithm,
            material,
        }
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        match &self.material {
            SigningMaterial::Hmac(secret) => match self.algorithm {
                Algorithm::HS256 => hmac_sign!(Sha256, secret, message),
                Algorithm::HS384 => hmac_sign!(Sha384, secret, message),
                Algorithm::HS512 => hmac_sign!(Sha512, secret, message),
                _ => Err(Error::InvalidKey),
            },
            SigningMaterial::Rsa(key) => {
                let (scheme, digest) = rsa_digest(self.algorithm, message)?;
                key.sign_with_rng(&mut SysRng, scheme, &digest)
                    .map_err(|_| Error::Signing)
            }
            SigningMaterial::P256(key) => ec_sign!(p256, key, message),
            SigningMaterial::P384(key) => ec_sign!(p384, key, message),
            SigningMaterial::P521(key) => ec_sign!(p521, key, message),
            SigningMaterial::Ed25519(key) => key
                .try_sign(message)
                .map(|signature| signature.to_bytes().to_vec())
                .map_err(|_| Error::Signing),
        }
    }
}

/// Verification material bound to one algorithm, corresponding to PHP's provider secret or public key.
pub struct VerifyingKey {
    algorithm: Algorithm,
    material: VerifyingMaterial,
}

enum VerifyingMaterial {
    Hmac(Secret),
    Rsa(RsaPublicKey),
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    P521(p521::ecdsa::VerifyingKey),
    Ed25519(ed25519_dalek::VerifyingKey),
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifyingKey([REDACTED])")
    }
}

impl VerifyingKey {
    /// Configures the PHP shared secret for a supported HMAC algorithm.
    pub fn from_secret(algorithm: Algorithm, secret: Secret) -> Result<Self, Error> {
        validate_secret(algorithm, &secret)?;
        Ok(Self {
            algorithm,
            material: VerifyingMaterial::Hmac(secret),
        })
    }

    /// Loads the PHP `keys.public` PEM as SPKI or PKCS#1 RSA.
    pub fn from_pem(algorithm: Algorithm, pem: &str) -> Result<Self, Error> {
        let pem = pem.trim();
        let material = match algorithm {
            Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 => {
                let key = if pem.starts_with("-----BEGIN RSA PUBLIC KEY-----") {
                    RsaPublicKey::from_pkcs1_pem(pem).map_err(|_| Error::InvalidKey)?
                } else {
                    RsaPublicKey::from_public_key_pem(pem).map_err(|_| Error::InvalidKey)?
                };
                validate_rsa_bits(key.n().bit_width() as usize)?;
                VerifyingMaterial::Rsa(key)
            }
            Algorithm::ES256 => VerifyingMaterial::P256(
                p256::ecdsa::VerifyingKey::from_public_key_pem(pem).map_err(|_| Error::InvalidKey)?,
            ),
            Algorithm::ES384 => VerifyingMaterial::P384(
                p384::ecdsa::VerifyingKey::from_public_key_pem(pem).map_err(|_| Error::InvalidKey)?,
            ),
            Algorithm::ES512 => VerifyingMaterial::P521(
                p521::ecdsa::VerifyingKey::from_public_key_pem(pem).map_err(|_| Error::InvalidKey)?,
            ),
            Algorithm::EdDSA => {
                let key =
                    ed25519_dalek::VerifyingKey::from_public_key_pem(pem).map_err(|_| Error::InvalidKey)?;
                return Self::from_ed25519_key(key);
            }
            _ => return Err(Error::InvalidKey),
        };
        Ok(Self { algorithm, material })
    }

    /// Loads the 32-byte Ed25519 public key used by PHP's EdDSA provider.
    pub fn from_ed25519_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let bytes = <&[u8; 32]>::try_from(bytes).map_err(|_| Error::InvalidKey)?;
        Self::from_ed25519_key(ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(|_| Error::InvalidKey)?)
    }

    fn from_ed25519_key(key: ed25519_dalek::VerifyingKey) -> Result<Self, Error> {
        if key.is_weak() {
            return Err(Error::InvalidKey);
        }
        Ok(Self {
            algorithm: Algorithm::EdDSA,
            material: VerifyingMaterial::Ed25519(key),
        })
    }

    /// Returns the bound PHP `algo` setting.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        match &self.material {
            VerifyingMaterial::Hmac(secret) => match self.algorithm {
                Algorithm::HS256 => hmac_verify!(Sha256, secret, message, signature),
                Algorithm::HS384 => hmac_verify!(Sha384, secret, message, signature),
                Algorithm::HS512 => hmac_verify!(Sha512, secret, message, signature),
                _ => Err(Error::TokenInvalid),
            },
            VerifyingMaterial::Rsa(key) => {
                if signature.len() != key.size() {
                    return Err(Error::TokenInvalid);
                }
                let (scheme, digest) = rsa_digest(self.algorithm, message)?;
                key.verify(scheme, &digest, signature)
                    .map_err(|_| Error::TokenInvalid)
            }
            VerifyingMaterial::P256(key) => ec_verify!(p256, key, message, signature),
            VerifyingMaterial::P384(key) => ec_verify!(p384, key, message, signature),
            VerifyingMaterial::P521(key) => ec_verify!(p521, key, message, signature),
            VerifyingMaterial::Ed25519(key) => {
                let signature =
                    ed25519_dalek::Signature::from_slice(signature).map_err(|_| Error::TokenInvalid)?;
                key.verify_strict(message, &signature)
                    .map_err(|_| Error::TokenInvalid)
            }
        }
    }
}

fn validate_secret(algorithm: Algorithm, secret: &Secret) -> Result<(), Error> {
    if algorithm.is_asymmetric() {
        return Err(Error::InvalidKey);
    }
    let bytes = secret.as_bytes();
    if bytes.is_empty() {
        return Err(Error::SecretMissing);
    }
    if bytes.len() < algorithm.min_secret_bytes() || bytes.trim_ascii_start().starts_with(b"-----BEGIN ") {
        return Err(Error::InvalidKey);
    }
    Ok(())
}

pub(crate) fn validate_rsa_bits(bits: usize) -> Result<(), Error> {
    if !(2048..=8192).contains(&bits) {
        return Err(Error::InvalidKey);
    }
    Ok(())
}

fn rsa_digest(algorithm: Algorithm, message: &[u8]) -> Result<(Pkcs1v15Sign, Vec<u8>), Error> {
    match algorithm {
        Algorithm::RS256 => Ok((Pkcs1v15Sign::new::<Sha256>(), Sha256::digest(message).to_vec())),
        Algorithm::RS384 => Ok((Pkcs1v15Sign::new::<Sha384>(), Sha384::digest(message).to_vec())),
        Algorithm::RS512 => Ok((Pkcs1v15Sign::new::<Sha512>(), Sha512::digest(message).to_vec())),
        _ => Err(Error::InvalidKey),
    }
}

/// Resolves configured PHP-style provider keys by an exact protected `kid`.
///
/// Look up only preconfigured key IDs. Implementations must not use the ID to build a
/// file path, query, command, or remote URL.
pub trait KeyResolver: Send + Sync {
    /// Looks up a preconfigured key by its validated identifier.
    fn resolve(&self, kid: &str) -> Option<&VerifyingKey>;
}

/// In-memory key resolver for applications rotating PHP-style provider keys.
#[derive(Default)]
pub struct Keyring(HashMap<String, VerifyingKey>);

impl Keyring {
    /// Creates an empty rotation keyring.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a key for a valid ID and returns any previous key with the same ID.
    pub fn insert(
        &mut self,
        kid: impl Into<String>,
        key: VerifyingKey,
    ) -> Result<Option<VerifyingKey>, Error> {
        let kid = kid.into();
        validate_kid(&kid).map_err(|_| Error::InvalidKey)?;
        Ok(self.0.insert(kid, key))
    }
}

impl KeyResolver for Keyring {
    fn resolve(&self, kid: &str) -> Option<&VerifyingKey> {
        self.0.get(kid)
    }
}

pub(crate) fn validate_kid(kid: &str) -> Result<(), Error> {
    if kid.is_empty()
        || kid.len() > 256
        || !kid
            .bytes()
            .all(|byte| matches!(byte, b' '..=b'~') && !matches!(byte, b'/' | b'\\'))
    {
        return Err(Error::TokenInvalid);
    }
    Ok(())
}
