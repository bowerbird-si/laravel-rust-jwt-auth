use std::{marker::PhantomData, sync::Arc};

use laravel::{
    auth::UserProvider,
    cache::{CacheManager, Repository},
    config::{Config, Env},
    container::{Container, Registrar},
    foundation::ServiceProvider,
};

use crate::{
    AsyncBlacklistStorage, AsyncInMemoryStorage, CacheBlacklistStorage, Clock, Error, JwtConfig,
    JwtGenerateCertsCommand, JwtGuard, JwtManager, JwtSecretCommand, JwtSigner, JwtVerifier, KeyResolver,
    LaravelRequestParser, ParserChain, SystemClock,
};

/// Laravel provider corresponding to PHP's `LaravelServiceProvider`.
#[non_exhaustive]
pub struct JwtAuthServiceProvider<P> {
    config: Option<JwtConfig>,
    clock: Arc<dyn Clock>,
    repository: Option<Repository>,
    storage: Option<Arc<dyn AsyncBlacklistStorage>>,
    parser: Option<Arc<ParserChain>>,
    keyring: Option<Arc<dyn KeyResolver>>,
    user_provider: PhantomData<fn() -> P>,
}

impl<P> Default for JwtAuthServiceProvider<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P> JwtAuthServiceProvider<P> {
    /// Registers the PHP JWT configuration, manager, guard, and console commands.
    pub fn new() -> Self {
        Self {
            config: None,
            clock: Arc::new(SystemClock),
            repository: None,
            storage: None,
            parser: None,
            keyring: None,
            user_provider: PhantomData,
        }
    }

    /// Overrides the PHP JWT configuration section defaults.
    pub fn with_config(mut self, config: JwtConfig) -> Self {
        self.config = Some(config);
        self
    }

    /// Injects a clock used for PHP JWT claim and revocation timestamps.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Overrides the cache repository backing PHP's Illuminate storage provider.
    pub fn with_cache_store(mut self, repository: Repository) -> Self {
        self.repository = Some(repository);
        self
    }

    /// Overrides the PHP blacklist storage binding.
    pub fn with_storage(mut self, storage: Arc<dyn AsyncBlacklistStorage>) -> Self {
        self.storage = Some(storage);
        self
    }

    /// Overrides PHP's HTTP token parser chain.
    pub fn with_parser_chain(mut self, parser: ParserChain) -> Self {
        self.parser = Some(Arc::new(parser));
        self
    }

    /// Uses an explicit protected JWS key ID resolver for verification.
    pub fn with_keyring(mut self, keyring: Arc<dyn KeyResolver>) -> Self {
        self.keyring = Some(keyring);
        self
    }
}

impl<P: UserProvider> ServiceProvider for JwtAuthServiceProvider<P> {
    fn config(&self, config: &mut Config, env: &Env) {
        let jwt = self.config.clone().map_or_else(|| JwtConfig::from_env(env), Ok);
        match jwt {
            Ok(jwt) => {
                config.set(jwt);
            }
            Err(_) => {
                // Leave the section unset so a typed application override can replace it.
            }
        }
    }

    fn register(&self, app: &mut Registrar) {
        app.commands()
            .add::<JwtSecretCommand>()
            .add::<JwtGenerateCertsCommand>();

        let clock = self.clock.clone();
        let repository = self.repository.clone();
        let storage = self.storage.clone();
        let keyring = self.keyring.clone();
        app.singleton::<JwtManager, _, _>(move |container| {
            let clock = clock.clone();
            let repository = repository.clone();
            let storage = storage.clone();
            let keyring = keyring.clone();
            async move {
                let config = container.config().get::<JwtConfig>().ok_or_else(invalid_config)?;
                let core = config.core_config().map_err(framework_error)?;
                let credentials = config.clone();
                let (signer, verifier) = tokio::task::spawn_blocking(move || crypto(&credentials, keyring))
                    .await
                    .map_err(|_| invalid_config())?
                    .map_err(framework_error)?;
                let storage = match (storage, repository, &config.cache_store) {
                    (Some(storage), _, _) => storage,
                    (None, Some(repository), _) => Arc::new(CacheBlacklistStorage::new(repository)),
                    (None, None, name) if core.blacklist_enabled => {
                        let manager = container.resolve::<CacheManager>().await?;
                        let repository = match name {
                            Some(name) => manager.store(name),
                            None => manager.default_store(),
                        }
                        .map_err(|_| framework_error(Error::Storage))?;
                        Arc::new(CacheBlacklistStorage::new(repository))
                    }
                    _ => Arc::new(AsyncInMemoryStorage::new(clock.clone())),
                };
                JwtManager::new(core, signer, verifier, storage, clock).map_err(framework_error)
            }
        });
        let parser = self.parser.clone();
        app.singleton::<JwtGuard<P>, _, _>(move |container| {
            let parser = parser.clone();
            async move {
                let config = container.config().get::<JwtConfig>().ok_or_else(invalid_config)?;
                let mut request_parser = LaravelRequestParser::new(config.core.clone());
                if let Some(parser) = parser {
                    request_parser = request_parser.with_shared_chain(parser);
                }
                let manager = container.resolve::<JwtManager>().await?;
                let provider = P::__resolve(container.clone()).await?;
                Ok(JwtGuard::new(
                    provider,
                    (*manager).clone(),
                    Arc::new(request_parser),
                    container.config().app.url.as_str(),
                ))
            }
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        // Laravel runs provider boot hooks before dispatching console commands.
        if std::env::args_os()
            .nth(1)
            .is_some_and(|arg| arg == "jwt:secret" || arg == "jwt:generate-certs")
        {
            return Ok(());
        }
        app.resolve::<JwtManager>().await?;
        Ok(())
    }
}

fn crypto(
    config: &JwtConfig,
    keyring: Option<Arc<dyn KeyResolver>>,
) -> Result<(JwtSigner, JwtVerifier), Error> {
    let signer = JwtSigner::new(config.signing_key()?);
    let signer = match &config.key_id {
        Some(id) => signer.with_key_id(id)?,
        None if keyring.is_some() => return Err(Error::InvalidConfig),
        None => signer,
    };
    let verifier = match keyring {
        Some(keyring) => JwtVerifier::with_resolver(config.core.algo, keyring),
        None => JwtVerifier::new(config.verifying_key()?),
    };
    // Validate that tokens issued by the configured signer can be read by this installation.
    let probe = signer.encode(&crate::Payload::new(serde_json::Map::new()))?;
    verifier.verify(probe.as_str()).map_err(|_| Error::InvalidKey)?;
    Ok((signer, verifier))
}

fn invalid_config() -> laravel::Error {
    framework_error(Error::InvalidConfig)
}

fn framework_error(error: Error) -> laravel::Error {
    laravel::Error::msg(error.to_string())
}
