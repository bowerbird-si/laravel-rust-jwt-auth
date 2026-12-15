use std::fmt;

use getrandom::SysRng;
use p256::elliptic_curve::Generate;
use pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{Error, Secret, keys::validate_rsa_bits};

/// Curves for the EC key generation command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EcCurve {
    /// P-256, used by PHP `ES256`.
    P256,
    /// P-384, used by PHP `ES384`.
    P384,
    /// P-521, used by PHP `ES512`.
    P521,
}

/// A self-zeroizing PKCS#8 private PEM and its SPKI public PEM.
#[derive(ZeroizeOnDrop)]
pub struct GeneratedKeyPair {
    private: Zeroizing<String>,
    #[zeroize(skip)]
    public: String,
}

impl GeneratedKeyPair {
    /// Explicitly exposes the PEM value for PHP `keys.private`.
    pub fn private_pem(&self) -> &str {
        &self.private
    }

    /// Returns the PEM value for PHP `keys.public`.
    pub fn public_pem(&self) -> &str {
        &self.public
    }
}

impl fmt::Debug for GeneratedKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GeneratedKeyPair([REDACTED])")
    }
}

/// Generates an alphanumeric secret with the OS CSPRNG, like PHP `jwt:secret`.
///
/// Pass 64 for the PHP command's default length. The minimum length is 32.
///
/// ```
/// use laravel_rust_jwt_auth_core::generate_secret;
/// assert_eq!(generate_secret(64)?.as_bytes().len(), 64);
/// # Ok::<(), laravel_rust_jwt_auth_core::Error>(())
/// ```
pub fn generate_secret(len: usize) -> Result<Secret, Error> {
    if len < 32 {
        return Err(Error::InvalidKey);
    }
    Ok(Secret::new(random_ascii(len)?))
}

pub(crate) fn alphanumeric(len: usize) -> Result<String, Error> {
    String::from_utf8(random_ascii(len)?).map_err(|_| Error::Randomness)
}

fn random_ascii(len: usize) -> Result<Vec<u8>, Error> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut result = Zeroizing::new(Vec::new());
    result.try_reserve_exact(len).map_err(|_| Error::InvalidKey)?;
    let mut random = Zeroizing::new([0u8; 64]);
    while result.len() < len {
        getrandom::fill(random.as_mut()).map_err(|_| Error::Randomness)?;
        // 248 is the largest multiple of 62 below 256.
        for byte in random
            .iter()
            .copied()
            .filter(|byte| *byte < 248)
            .take(len - result.len())
        {
            result.push(ALPHABET[usize::from(byte) % ALPHABET.len()]);
        }
    }
    Ok(std::mem::take(&mut *result))
}

/// Generates a 2048–8192-bit RSA keypair for the PHP provider's `keys` settings.
pub fn generate_rsa_keypair(bits: usize, passphrase: Option<&str>) -> Result<GeneratedKeyPair, Error> {
    validate_rsa_bits(bits)?;
    let key = rsa::PrivateKey::new(&mut SysRng, bits).map_err(|_| Error::Signing)?;
    encode_pair(&key, &key.to_public_key(), passphrase)
}

/// Generates an EC keypair for the PHP provider's `keys` settings.
pub fn generate_ec_keypair(curve: EcCurve, passphrase: Option<&str>) -> Result<GeneratedKeyPair, Error> {
    match curve {
        EcCurve::P256 => {
            let key = p256::SecretKey::try_generate_from_rng(&mut SysRng).map_err(|_| Error::Randomness)?;
            encode_pair(&key, &key.public_key(), passphrase)
        }
        EcCurve::P384 => {
            let key = p384::SecretKey::try_generate_from_rng(&mut SysRng).map_err(|_| Error::Randomness)?;
            encode_pair(&key, &key.public_key(), passphrase)
        }
        EcCurve::P521 => {
            let key = p521::SecretKey::try_generate_from_rng(&mut SysRng).map_err(|_| Error::Randomness)?;
            encode_pair(&key, &key.public_key(), passphrase)
        }
    }
}

/// Generates an Ed25519 keypair for PHP's EdDSA provider.
pub fn generate_ed25519_keypair(passphrase: Option<&str>) -> Result<GeneratedKeyPair, Error> {
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(seed.as_mut()).map_err(|_| Error::Randomness)?;
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    encode_pair(&key, &key.verifying_key(), passphrase)
}

fn encode_pair(
    private: &impl EncodePrivateKey,
    public: &impl EncodePublicKey,
    passphrase: Option<&str>,
) -> Result<GeneratedKeyPair, Error> {
    let private = match passphrase {
        Some(passphrase) => private.to_pkcs8_encrypted_pem(passphrase, LineEnding::LF),
        None => private.to_pkcs8_pem(LineEnding::LF),
    }
    .map_err(|_| Error::Signing)?;
    let public = public
        .to_public_key_pem(LineEnding::LF)
        .map_err(|_| Error::Signing)?;
    Ok(GeneratedKeyPair { private, public })
}
