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
    allow_process_local_blacklist: bool,
    require_existing_generation: bool,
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
            allow_process_local_blacklist: false,
            require_existing_generation: false,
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

    /// Requires the shared blacklist generation to already exist instead of bootstrapping a new one.
    pub fn require_existing_blacklist_generation(mut self) -> Self {
        self.require_existing_generation = true;
        self
    }

    /// Permits Laravel's process-local memory cache as the JWT blacklist store.
    ///
    /// Use only when a single application process verifies the tokens and revocations
    /// may be lost on restart. Testing environments already allow the memory driver.
    pub fn allow_process_local_blacklist(mut self) -> Self {
        self.allow_process_local_blacklist = true;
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
        app.errors().dont_flash(["token"]);
        if let Some(parser) = &self.parser {
            app.errors().dont_flash(parser.input_keys());
        }
        app.commands()
            .add::<JwtSecretCommand>()
            .add::<JwtGenerateCertsCommand>();

        let clock = self.clock.clone();
        let repository = self.repository.clone();
        let storage = self.storage.clone();
        let keyring = self.keyring.clone();
        let allow_process_local = self.allow_process_local_blacklist;
        let require_existing_generation = self.require_existing_generation;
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
                let storage = match (storage, repository) {
                    (Some(storage), _) => storage,
                    (None, None) if !core.blacklist_enabled => {
                        Arc::new(AsyncInMemoryStorage::new(clock.clone()))
                    }
                    (None, repository) => {
                        let repository = match repository {
                            Some(repository) => {
                                if core.blacklist_enabled {
                                    validate_store_driver(
                                        &container,
                                        repository.name(),
                                        allow_process_local,
                                        false,
                                    )?;
                                }
                                repository
                            }
                            None => {
                                configured_cache_store(
                                    &container,
                                    config.cache_store.as_deref(),
                                    allow_process_local,
                                )
                                .await?
                            }
                        };
                        let storage = if require_existing_generation {
                            CacheBlacklistStorage::with_existing_generation(repository)
                        } else {
                            CacheBlacklistStorage::new(repository)
                        };
                        if core.blacklist_enabled {
                            storage.init().await.map_err(framework_error)?;
                        }
                        Arc::new(storage)
                    }
                };
                JwtManager::new(core, signer, verifier, storage, clock).map_err(framework_error)
            }
        });
        crate::middleware::register_principal_guard::<P>(app);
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
                    config
                        .expected_issuer
                        .as_deref()
                        .or(config.core.expected_issuer.as_deref())
                        .unwrap_or(container.config().app.url.as_str()),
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

async fn configured_cache_store(
    container: &Container,
    store: Option<&str>,
    allow_process_local: bool,
) -> laravel::Result<Repository> {
    let config = container.config();
    let name = store.unwrap_or(&config.cache.default);
    validate_store_driver(container, name, allow_process_local, true)?;
    container
        .resolve::<CacheManager>()
        .await?
        .store(name)
        .map_err(|_| framework_error(Error::Storage))
}

fn validate_store_driver(
    container: &Container,
    name: &str,
    allow_process_local: bool,
    require_configured: bool,
) -> laravel::Result<()> {
    let config = container.config();
    let Some(store) = config.cache.stores.get(name) else {
        return if require_configured {
            Err(framework_error(Error::Storage))
        } else {
            Ok(())
        };
    };
    let driver = store.driver();
    if driver.eq_ignore_ascii_case("discard") || driver.eq_ignore_ascii_case("failover") {
        return Err(laravel::Error::msg(
            "JWT blacklisting requires a retaining cache store without failover",
        ));
    }
    if driver.eq_ignore_ascii_case("memory") && config.app.env.as_str() != "testing" && !allow_process_local {
        return Err(laravel::Error::msg(
            "JWT memory blacklisting requires allow_process_local_blacklist() outside testing",
        ));
    }
    Ok(())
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
