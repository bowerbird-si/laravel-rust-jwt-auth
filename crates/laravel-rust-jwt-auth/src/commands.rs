use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use clap::{Parser, ValueEnum};
use laravel::console::{Command, Console};
use laravel_rust_core::config::dotenv;
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::{
    Algorithm, Error, Secret,
    core::{EcCurve, generate_ec_keypair, generate_ed25519_keypair, generate_rsa_keypair, generate_secret},
};

/// Generates a symmetric signing key, like PHP's `jwt:secret`.
#[derive(Parser)]
#[command(name = "jwt:secret")]
#[non_exhaustive]
pub struct JwtSecretCommand {
    #[arg(long, short)]
    show: bool,
    #[arg(long)]
    always_no: bool,
    #[arg(long, short)]
    force: bool,
    #[arg(long, default_value = ".env")]
    env_file: PathBuf,
}

impl Command for JwtSecretCommand {
    async fn handle(self, console: &mut Console) -> laravel::Result<u8> {
        if self.show {
            let secret = generate_secret(64).map_err(jwt_error)?;
            console.line(secret_text(&secret)?);
            return Ok(0);
        }
        if self.always_no && !self.force {
            return Ok(0);
        }
        let path = self.env_file.clone();
        let original = blocking(move || read_env(&path)).await?;
        let already_set = has_assignment(&original, &["JWT_SECRET"])?;
        if already_set
            && !self.force
            && !console
                .confirm("Replace the existing JWT secret?")
                .default(false)
                .await?
        {
            return Ok(0);
        }
        blocking(move || {
            let secret = generate_secret(64).map_err(jwt_error)?;
            let updated = update_env(
                &original,
                &[("JWT_SECRET", secret_text(&secret)?), ("JWT_ALGO", "HS256")],
            )?;
            write_env(&self.env_file, &original, &updated)
        })
        .await?;
        console.info("JWT secret updated.");
        Ok(0)
    }
}

/// Generates signing and verification PEM files, like PHP's `jwt:generate-certs`.
#[derive(Parser)]
#[command(name = "jwt:generate-certs")]
#[non_exhaustive]
pub struct JwtGenerateCertsCommand {
    #[arg(long, value_enum)]
    algo: KeyKind,
    #[arg(long, default_value_t = 4096, value_parser = clap::value_parser!(u32).range(2048..=8192))]
    bits: u32,
    #[arg(long, value_enum, default_value = "256")]
    sha: Sha,
    #[arg(long, value_enum, default_value = "prime256v1")]
    curve: Curve,
    #[arg(long, default_value = "storage/certs")]
    dir: PathBuf,
    #[arg(long)]
    force: bool,
    #[arg(long, value_name = "PATH", conflicts_with = "ask_passphrase")]
    passphrase_file: Option<PathBuf>,
    #[arg(long)]
    ask_passphrase: bool,
    #[arg(long, default_value = ".env")]
    env_file: PathBuf,
}

#[derive(Clone, Copy, ValueEnum)]
enum KeyKind {
    Rsa,
    Ec,
    Ed25519,
}

#[derive(Clone, Copy, ValueEnum)]
enum Sha {
    #[value(name = "256")]
    Sha256,
    #[value(name = "384")]
    Sha384,
    #[value(name = "512")]
    Sha512,
}

#[derive(Clone, Copy, ValueEnum)]
enum Curve {
    #[value(name = "prime256v1")]
    P256,
    #[value(name = "secp384r1")]
    P384,
    #[value(name = "secp521r1")]
    P521,
}

impl Command for JwtGenerateCertsCommand {
    async fn handle(self, console: &mut Console) -> laravel::Result<u8> {
        let passphrase = if self.ask_passphrase {
            Some(Zeroizing::new(console.password("Passphrase").await?))
        } else if let Some(path) = self.passphrase_file.clone() {
            Some(blocking(move || read_passphrase(&path)).await?)
        } else {
            None
        };
        if passphrase.as_ref().is_some_and(|value| value.is_empty()) {
            return Err(laravel::Error::msg("JWT key passphrase must not be empty."));
        }
        blocking(move || self.generate(passphrase)).await?;
        console.info("JWT key pair written and configured.");
        Ok(0)
    }
}

impl JwtGenerateCertsCommand {
    fn generate(self, passphrase: Option<Zeroizing<String>>) -> laravel::Result<()> {
        let original = read_env(&self.env_file)?;
        if !self.force
            && (has_assignment(&original, &["JWT_PRIVATE_KEY", "JWT_PUBLIC_KEY"])?
                || self.dir.join("private.pem").exists()
                || self.dir.join("public.pem").exists())
        {
            return Err(laravel::Error::msg(
                "JWT keys already exist. Pass --force to replace them.",
            ));
        }
        let pass = passphrase.as_deref().map(String::as_str);
        let (algorithm, pair) = match self.algo {
            KeyKind::Rsa => {
                let algorithm = match self.sha {
                    Sha::Sha256 => Algorithm::RS256,
                    Sha::Sha384 => Algorithm::RS384,
                    Sha::Sha512 => Algorithm::RS512,
                };
                (algorithm, generate_rsa_keypair(self.bits as usize, pass))
            }
            KeyKind::Ec => {
                let (algorithm, curve) = match self.curve {
                    Curve::P256 => (Algorithm::ES256, EcCurve::P256),
                    Curve::P384 => (Algorithm::ES384, EcCurve::P384),
                    Curve::P521 => (Algorithm::ES512, EcCurve::P521),
                };
                (algorithm, generate_ec_keypair(curve, pass))
            }
            KeyKind::Ed25519 => (Algorithm::EdDSA, generate_ed25519_keypair(pass)),
        };
        let pair = pair.map_err(jwt_error)?;
        fs::create_dir_all(&self.dir).map_err(|_| file_error())?;
        let dir = self.dir.canonicalize().map_err(|_| file_error())?;
        // Stage a complete pair. Switching the env file commits the pair as a unit.
        let staged = tempfile::Builder::new()
            .prefix("jwt-")
            .tempdir_in(dir)
            .map_err(|_| file_error())?;
        let private = staged.path().join("private.pem");
        let public = staged.path().join("public.pem");
        persist(&private, pair.private_pem().as_bytes(), false)?;
        persist(&public, pair.public_pem().as_bytes(), false)?;
        let private = file_reference(&private)?;
        let public = file_reference(&public)?;
        let updated = update_env(
            &original,
            &[
                ("JWT_ALGO", algorithm.as_str()),
                ("JWT_PRIVATE_KEY", &private),
                ("JWT_PUBLIC_KEY", &public),
                ("JWT_PASSPHRASE", pass.unwrap_or_default()),
            ],
        )?;
        write_env(&self.env_file, &original, &updated)?;
        let _ = staged.keep();
        Ok(())
    }
}

fn read_passphrase(path: &Path) -> laravel::Result<Zeroizing<String>> {
    let mut value = Zeroizing::new(String::new());
    let read = if path == Path::new("-") {
        io::stdin().lock().read_to_string(&mut value)
    } else {
        let mut file = crate::files::open_regular(path)
            .map_err(|_| laravel::Error::msg("JWT passphrase file could not be opened."))?;
        file.read_to_string(&mut value)
    };
    read.map_err(|_| laravel::Error::msg("JWT passphrase could not be read as UTF-8."))?;
    let length = value.trim_end_matches(['\r', '\n']).len();
    value.truncate(length);
    Ok(value)
}

async fn blocking<T: Send + 'static>(
    operation: impl FnOnce() -> laravel::Result<T> + Send + 'static,
) -> laravel::Result<T> {
    tokio::task::spawn_blocking(operation)
        .await
        .map_err(|_| file_error())?
}

fn secret_text(secret: &Secret) -> laravel::Result<&str> {
    std::str::from_utf8(secret.as_bytes()).map_err(|_| jwt_error(Error::Randomness))
}

fn file_reference(path: &Path) -> laravel::Result<String> {
    let path = path.to_str().ok_or_else(file_error)?;
    Ok(format!("file://{path}"))
}

fn read_env(path: &Path) -> laravel::Result<Zeroizing<String>> {
    match crate::files::read_regular(path) {
        Ok(contents) => Ok(Zeroizing::new(contents)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Zeroizing::new(String::new())),
        Err(_) => Err(file_error()),
    }
}

fn has_assignment(contents: &str, keys: &[&str]) -> laravel::Result<bool> {
    let parsed = dotenv::parse(contents).map_err(|_| file_error())?;
    Ok(keys
        .iter()
        .any(|key| dotenv::value(&parsed, key).is_some_and(|value| !value.is_empty())))
}

fn update_env(contents: &str, updates: &[(&str, &str)]) -> laravel::Result<Zeroizing<String>> {
    let mut result = Zeroizing::new(String::new());
    let mut lines = contents
        .strip_prefix('\u{feff}')
        .unwrap_or(contents)
        .split_inclusive('\n');
    while let Some(line) = lines.next() {
        let updated = line.split_once('=').is_some_and(|(key, _)| {
            let assignment = format!("{key}=");
            updates.iter().any(|(key, _)| dotenv::assigns(&assignment, key))
        });
        if updated {
            let mut assignment = Zeroizing::new(line.to_owned());
            while dotenv::parse(&assignment).is_err() {
                assignment.push_str(lines.next().ok_or_else(file_error)?);
            }
        } else {
            result.push_str(line);
        }
    }
    if !result.is_empty() && !result.ends_with('\n') {
        result.push('\n');
    }
    for (key, value) in updates {
        result.push_str(key);
        result.push_str("=\"");
        for ch in value.chars() {
            if matches!(ch, '\\' | '"' | '$') {
                result.push('\\');
            }
            result.push(ch);
        }
        result.push_str("\"\n");
    }
    let parsed = dotenv::parse(&result).map_err(|_| file_error())?;
    if updates
        .iter()
        .all(|(key, value)| dotenv::value(&parsed, key) == Some(*value))
    {
        Ok(result)
    } else {
        Err(file_error())
    }
}

fn write_env(path: &Path, original: &str, updated: &str) -> laravel::Result<()> {
    if *read_env(path)? != original {
        return Err(laravel::Error::msg(
            "The environment file changed during JWT key generation.",
        ));
    }
    persist(path, updated.as_bytes(), true)
}

fn persist(path: &Path, bytes: &[u8], overwrite: bool) -> laravel::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut staged = NamedTempFile::new_in(parent).map_err(|_| file_error())?;
    staged
        .write_all(bytes)
        .and_then(|()| staged.as_file().sync_all())
        .map_err(|_| file_error())?;
    if overwrite {
        staged.persist(path)
    } else {
        staged.persist_noclobber(path)
    }
    .map_err(|_| file_error())?;
    Ok(())
}

fn file_error() -> laravel::Error {
    laravel::Error::msg("JWT key operation could not update the files.")
}

fn jwt_error(error: Error) -> laravel::Error {
    laravel::Error::msg(error.to_string())
}
