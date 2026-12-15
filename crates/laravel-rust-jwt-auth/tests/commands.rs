//! Laravel console command coverage with synthetic keys.
#![allow(clippy::unwrap_used)]

use std::{fs, path::Path};

use laravel::{Application, config::Env, testing::MakesConsoleRequests};
use laravel_rust_core::config::dotenv;
use laravel_rust_jwt_auth::{
    Algorithm, JwtConfig, JwtGenerateCertsCommand, JwtSecretCommand, JwtSigner, JwtVerifier, Payload,
};
use serde_json::Map;

fn app() -> Application {
    Application::configure()
        .replace_env(Env::default())
        .with_commands(|commands, _| {
            commands
                .add::<JwtSecretCommand>()
                .add::<JwtGenerateCertsCommand>();
        })
        .create()
}

#[tokio::test]
async fn jwt_secret_show_and_write() {
    let dir = tempfile::tempdir().unwrap();
    let env = dir.path().join(".env");
    let path = env.to_str().unwrap();
    let app = app();
    let show = app.command_args(["jwt:secret", "-s", "--env-file", path]).await;
    show.assert_exit_code(0);
    assert_eq!(show.output().trim().len(), 64);
    assert!(
        show.output()
            .trim()
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric())
    );
    assert!(!env.exists());

    fs::write(
        &env,
        "# local settings\nAPP_NAME=example\nJWT_SECRET=\nJWT_ALGO=EdDSA\n",
    )
    .unwrap();
    app.command_args(["jwt:secret", "--env-file", path])
        .await
        .assert_exit_code(0);
    let first = fs::read_to_string(&env).unwrap();
    let vars = dotenv::parse(&first).unwrap();
    assert_eq!(dotenv::value(&vars, "JWT_SECRET").unwrap().len(), 64);
    assert_eq!(dotenv::value(&vars, "JWT_ALGO"), Some("HS256"));
    assert!(first.contains("# local settings\nAPP_NAME=example\n"));
    app.command_args(["jwt:secret", "--always-no", "--env-file", path])
        .await
        .assert_exit_code(0);
    assert!(fs::read_to_string(&env).unwrap() == first);

    let result = app.command_args(["jwt:secret", "-f", "--env-file", path]).await;
    result.assert_exit_code(0);
    let updated = dotenv::read(&env).unwrap().unwrap();
    let secret = dotenv::value(&updated, "JWT_SECRET").unwrap();
    assert!(dotenv::value(&vars, "JWT_SECRET") != Some(secret));
    assert!(!result.output().contains(secret));
}

async fn generate(algorithm: &str, args: &[&str], expected: Algorithm, passphrase: Option<&str>) {
    let dir = tempfile::tempdir().unwrap();
    let env = dir.path().join(".env");
    let certs = dir.path().join("certs");
    let app = app();
    let mut command = vec![
        "jwt:generate-certs",
        "--algo",
        algorithm,
        "--dir",
        certs.to_str().unwrap(),
        "--env-file",
        env.to_str().unwrap(),
    ];
    command.extend(args);
    let passphrase_file = dir.path().join("passphrase");
    if let Some(passphrase) = passphrase {
        fs::write(&passphrase_file, format!("{passphrase}\r\n")).unwrap();
        command.extend(["--passphrase-file", passphrase_file.to_str().unwrap()]);
    }
    app.command_args(command.clone()).await.assert_exit_code(0);
    let original = fs::read_to_string(&env).unwrap();
    let vars = dotenv::parse(&original).unwrap();
    let private = dotenv::value(&vars, "JWT_PRIVATE_KEY").unwrap();
    let private = Path::new(private.strip_prefix("file://").unwrap());
    assert!(private.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(private.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
    let config = JwtConfig::from_env(&vars.clone().into_iter().collect()).unwrap();
    assert_eq!(config.core.algo, expected);
    let signer = JwtSigner::new(config.signing_key().unwrap());
    let verifier = JwtVerifier::new(config.verifying_key().unwrap());
    let token = signer.encode(&Payload::new(Map::new())).unwrap();
    assert!(verifier.verify(token.as_str()).is_ok());

    if let Some(passphrase) = passphrase {
        assert!(dotenv::value(&vars, "JWT_PASSPHRASE") == Some(passphrase));
        let pem = fs::read_to_string(private).unwrap();
        assert!(pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
        let mut inline = config;
        inline.private_key = Some(zeroize::Zeroizing::new(pem));
        assert!(inline.signing_key().is_ok());
    }
    app.command_args(command.clone()).await.assert_exit_code(1);
    assert!(fs::read_to_string(&env).unwrap() == original);
    if algorithm == "ed25519" {
        command.push("--force");
        app.command_args(command).await.assert_exit_code(0);
        assert!(fs::read_to_string(&env).unwrap() != original);
    }
}

#[tokio::test]
async fn jwt_generate_rsa() {
    generate("rsa", &["--bits", "2048", "--sha", "384"], Algorithm::RS384, None).await;
}

#[tokio::test]
async fn jwt_generate_ec() {
    generate(
        "ec",
        &["--curve", "prime256v1"],
        Algorithm::ES256,
        Some("synthetic \"phrase\" $value"),
    )
    .await;
}

#[tokio::test]
async fn jwt_generate_ed25519() {
    generate("ed25519", &[], Algorithm::EdDSA, None).await;
}

#[tokio::test]
async fn jwt_generate_rejects_weak_rsa() {
    let dir = tempfile::tempdir().unwrap();
    let env = dir.path().join(".env");
    let certs = dir.path().join("certs");
    app()
        .command_args([
            "jwt:generate-certs",
            "--algo",
            "rsa",
            "--bits",
            "1024",
            "--dir",
            certs.to_str().unwrap(),
            "--env-file",
            env.to_str().unwrap(),
        ])
        .await
        .assert_exit_code(2);
    assert!(!env.exists() && !certs.exists());
}

#[tokio::test]
async fn jwt_generate_rejects_empty_passphrase_file() {
    let dir = tempfile::tempdir().unwrap();
    let env = dir.path().join(".env");
    let certs = dir.path().join("certs");
    let passphrase_file = dir.path().join("passphrase");
    fs::write(&passphrase_file, "\r\n").unwrap();
    app()
        .command_args([
            "jwt:generate-certs",
            "--algo",
            "ed25519",
            "--dir",
            certs.to_str().unwrap(),
            "--env-file",
            env.to_str().unwrap(),
            "--passphrase-file",
            passphrase_file.to_str().unwrap(),
        ])
        .await
        .assert_exit_code(1);
    assert!(!env.exists() && !certs.exists());
}

#[tokio::test]
async fn jwt_generate_asks_for_passphrase_without_echo() {
    let dir = tempfile::tempdir().unwrap();
    let env = dir.path().join(".env");
    let certs = dir.path().join("certs");
    let app = app();
    let command = [
        "jwt:generate-certs",
        "--algo",
        "ed25519",
        "--dir",
        certs.to_str().unwrap(),
        "--env-file",
        env.to_str().unwrap(),
        "--ask-passphrase",
    ];
    app.command_args(command)
        .expects_password("Passphrase", "")
        .await
        .assert_exit_code(1);
    assert!(!env.exists() && !certs.exists());
    let synthetic = "test password for encrypted PEM";
    let result = app
        .command_args(command)
        .expects_password("Passphrase", synthetic)
        .await;
    result.assert_exit_code(0);
    assert!(!result.output().contains(synthetic));
    let vars = dotenv::read(&env).unwrap().unwrap();
    let config = JwtConfig::from_env(&vars.into_iter().collect()).unwrap();
    assert!(
        config
            .passphrase
            .as_deref()
            .is_some_and(|passphrase| passphrase == synthetic)
    );
    assert!(config.signing_key().is_ok());
}
