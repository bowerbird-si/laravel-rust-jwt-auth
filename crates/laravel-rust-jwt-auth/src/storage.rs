use std::{
    fmt::Write as _,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use laravel::cache::Repository;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::{
    Clock, CoreConfig, Error, Payload,
    core::{BlacklistEntry, BlacklistStorage, InMemoryStorage, blacklist_record},
};

/// Async counterpart of PHP's `Providers\Storage\Storage` contract.
#[async_trait]
pub trait AsyncBlacklistStorage: Send + Sync {
    /// Atomically inserts a missing record, like PHP cache `Repository::add`.
    async fn add_if_absent(
        &self,
        key: &str,
        entry: BlacklistEntry,
        ttl_seconds: Option<u64>,
    ) -> Result<bool, Error>;
    /// Stores or overwrites a record with indefinite retention, like PHP `Storage::forever`.
    async fn put_forever(&self, key: &str, entry: BlacklistEntry) -> Result<(), Error>;
    /// Reads a live record, like PHP `Storage::get`.
    async fn get(&self, key: &str) -> Result<Option<BlacklistEntry>, Error>;
    /// Removes a record, like PHP `Storage::destroy`.
    async fn destroy(&self, key: &str) -> Result<bool, Error>;
    /// Clears the JWT keyspace, like PHP `Storage::flush`.
    async fn flush(&self) -> Result<(), Error>;
}

/// Process-local implementation of PHP's array-cache storage provider.
#[non_exhaustive]
pub struct AsyncInMemoryStorage(tokio::sync::Mutex<InMemoryStorage>);

impl AsyncInMemoryStorage {
    /// Opens an empty process-local blacklist.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self(tokio::sync::Mutex::new(InMemoryStorage::new(clock)))
    }
}

#[async_trait]
impl AsyncBlacklistStorage for AsyncInMemoryStorage {
    async fn add_if_absent(
        &self,
        key: &str,
        entry: BlacklistEntry,
        ttl_seconds: Option<u64>,
    ) -> Result<bool, Error> {
        self.0.lock().await.add_if_absent(key, entry, ttl_seconds)
    }

    async fn put_forever(&self, key: &str, entry: BlacklistEntry) -> Result<(), Error> {
        self.0.lock().await.put_forever(key, entry)
    }

    async fn get(&self, key: &str) -> Result<Option<BlacklistEntry>, Error> {
        self.0.lock().await.get(key)
    }

    async fn destroy(&self, key: &str) -> Result<bool, Error> {
        self.0.lock().await.destroy(key)
    }

    async fn flush(&self) -> Result<(), Error> {
        self.0.lock().await.flush()
    }
}

const GENERATION_KEY: &str = "jwt:bl:v1:gen";
const LONG_TTL: Duration = Duration::from_secs(100 * 365 * 24 * 60 * 60);

#[derive(PartialEq, Eq, Serialize, Deserialize)]
enum Entry {
    GraceUntil(i64),
    Revoked,
    Forever,
}

/// PHP's Illuminate storage provider backed by the Laravel cache repository.
///
/// Use an atomic cache store shared by all processes that verify the same tokens. Pass an unmemoized repository. Laravel
/// repository calls require an application scope. Permanent records use a 100-year TTL.
#[non_exhaustive]
pub struct CacheBlacklistStorage {
    repository: Repository,
    initialized: AtomicBool,
    require_existing_generation: bool,
    initialize: Mutex<()>,
}

impl CacheBlacklistStorage {
    /// Uses the selected Laravel cache store for PHP blacklist operations.
    pub fn new(repository: Repository) -> Self {
        Self {
            repository,
            initialized: AtomicBool::new(false),
            require_existing_generation: false,
            initialize: Mutex::new(()),
        }
    }

    /// Joins an already-provisioned blacklist namespace without creating a new generation on miss.
    pub fn with_existing_generation(repository: Repository) -> Self {
        Self {
            repository,
            initialized: AtomicBool::new(false),
            require_existing_generation: true,
            initialize: Mutex::new(()),
        }
    }

    /// Verifies the configured storage retains a shared blacklist generation.
    ///
    /// ```no_run
    /// # async fn initialize(repository: laravel::cache::Repository) -> Result<(), laravel_rust_jwt_auth::Error> {
    /// let storage = laravel_rust_jwt_auth::CacheBlacklistStorage::new(repository);
    /// storage.init().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn init(&self) -> Result<(), Error> {
        self.ensure_generation().await.map(|_| ())
    }

    async fn read_generation(&self) -> Result<Option<String>, Error> {
        let generation: Option<String> = self
            .repository
            .get(GENERATION_KEY)
            .await
            .map_err(|_| Error::Storage)?;
        if generation
            .as_ref()
            .is_some_and(|value| value.len() != 32 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err(Error::Storage);
        }
        Ok(generation)
    }

    async fn ensure_generation(&self) -> Result<String, Error> {
        // Take the snapshot before reading. An already initialized instance must
        // reject a miss, even if a concurrent process can initialize its own store.
        let initialized = self.initialized.load(Ordering::Acquire);
        if let Some(generation) = self.read_generation().await? {
            self.initialized.store(true, Ordering::Release);
            return Ok(generation);
        }
        if initialized || self.require_existing_generation {
            return Err(Error::Storage);
        }

        let _initializing = self.initialize.lock().await;
        if self.initialized.load(Ordering::Acquire) {
            return self.read_generation().await?.ok_or(Error::Storage);
        }

        let generation = new_generation()?;
        self.repository
            .add(GENERATION_KEY, generation, LONG_TTL)
            .await
            .map_err(|_| Error::Storage)?;
        self.initialized.store(true, Ordering::Release);
        self.read_generation().await?.ok_or(Error::Storage)
    }

    async fn key(&self, key: &str) -> Result<String, Error> {
        let generation = self.ensure_generation().await?;
        let mut storage_key = format!("jwt:bl:v1:{generation}:");
        for byte in Sha256::digest(key.as_bytes()) {
            write!(storage_key, "{byte:02x}").map_err(|_| Error::Storage)?;
        }
        Ok(storage_key)
    }
}

fn new_generation() -> Result<String, Error> {
    let mut generation = [0; 16];
    getrandom::fill(&mut generation).map_err(|_| Error::Randomness)?;
    Ok(format!("{:032x}", u128::from_be_bytes(generation)))
}

fn stored(entry: BlacklistEntry) -> Result<Entry, Error> {
    match entry {
        BlacklistEntry::Forever => Ok(Entry::Forever),
        BlacklistEntry::Revoked => Ok(Entry::Revoked),
        BlacklistEntry::GraceUntil(deadline) => Ok(Entry::GraceUntil(deadline)),
        _ => Err(Error::Storage),
    }
}

#[async_trait]
impl AsyncBlacklistStorage for CacheBlacklistStorage {
    async fn add_if_absent(
        &self,
        key: &str,
        entry: BlacklistEntry,
        ttl_seconds: Option<u64>,
    ) -> Result<bool, Error> {
        self.repository
            .add(
                &self.key(key).await?,
                stored(entry)?,
                ttl_seconds.map_or(LONG_TTL, Duration::from_secs),
            )
            .await
            .map_err(|_| Error::Storage)
    }

    async fn put_forever(&self, key: &str, entry: BlacklistEntry) -> Result<(), Error> {
        let key = self.key(key).await?;
        let entry = stored(entry)?;
        self.repository
            .put(&key, &entry, LONG_TTL)
            .await
            .map_err(|_| Error::Storage)?;
        // A discard store acknowledges put while retaining nothing.
        if self
            .repository
            .get::<Entry>(&key)
            .await
            .map_err(|_| Error::Storage)?
            != Some(entry)
        {
            return Err(Error::Storage);
        }
        Ok(())
    }

    async fn get(&self, key: &str) -> Result<Option<BlacklistEntry>, Error> {
        let record: Option<Entry> = self
            .repository
            .get(&self.key(key).await?)
            .await
            .map_err(|_| Error::Storage)?;
        Ok(record.map(|entry| match entry {
            Entry::Forever => BlacklistEntry::Forever,
            Entry::Revoked => BlacklistEntry::Revoked,
            Entry::GraceUntil(deadline) => BlacklistEntry::GraceUntil(deadline),
        }))
    }

    async fn destroy(&self, key: &str) -> Result<bool, Error> {
        self.repository
            .forget(&self.key(key).await?)
            .await
            .map_err(|_| Error::Storage)
    }

    async fn flush(&self) -> Result<(), Error> {
        // Clearing revocations is an explicit administrative action.
        let _initializing = self.initialize.lock().await;
        let generation = new_generation()?;
        self.repository
            .put(GENERATION_KEY, &generation, LONG_TTL)
            .await
            .map_err(|_| Error::Storage)?;
        if self.read_generation().await?.as_ref() != Some(&generation) {
            return Err(Error::Storage);
        }
        self.initialized.store(true, Ordering::Release);
        Ok(())
    }
}

/// Async counterpart of PHP's `Blacklist`.
#[non_exhaustive]
pub struct AsyncBlacklist {
    storage: Arc<dyn AsyncBlacklistStorage>,
    clock: Arc<dyn Clock>,
    key: String,
    grace: u64,
    refresh: Option<u64>,
    leeway: i64,
}

impl AsyncBlacklist {
    /// Opens a PHP-style blacklist using a storage backend and clock.
    pub fn new(storage: Arc<dyn AsyncBlacklistStorage>, clock: Arc<dyn Clock>, config: &CoreConfig) -> Self {
        Self {
            storage,
            clock,
            key: "jti".into(),
            grace: config.blacklist_grace_period,
            refresh: config.refresh_ttl,
            leeway: config.leeway,
        }
    }

    /// Sets the lookup claim, like PHP `Blacklist::setKey`.
    pub fn with_key(mut self, claim: impl Into<String>) -> Self {
        self.key = claim.into();
        self
    }

    /// Revokes a token without extending an existing grace window, like PHP `Blacklist::add`.
    pub async fn add(&self, payload: &Payload) -> Result<bool, Error> {
        let key = self.key(payload)?;
        if !payload.has_key("exp") {
            return self.add_forever(payload).await;
        }
        let (entry, ttl) = self.record(payload)?;
        if !self.storage.add_if_absent(key, entry, ttl).await? && self.storage.get(key).await?.is_none() {
            return Err(Error::Storage);
        }
        Ok(true)
    }

    /// Revokes the token immediately, like PHP `Blacklist::addForever`.
    pub async fn add_forever(&self, payload: &Payload) -> Result<bool, Error> {
        self.storage
            .put_forever(self.key(payload)?, BlacklistEntry::Forever)
            .await?;
        Ok(true)
    }

    /// Checks the grace deadline, like PHP `Blacklist::has`.
    pub async fn has(&self, payload: &Payload) -> Result<bool, Error> {
        Ok(self
            .storage
            .get(self.key(payload)?)
            .await?
            .is_some_and(|entry| self.is_revoked(entry)))
    }

    /// Removes one revocation, like PHP `Blacklist::remove`.
    pub async fn remove(&self, payload: &Payload) -> Result<bool, Error> {
        self.storage.destroy(self.key(payload)?).await
    }

    /// Clears revocations, like PHP `Blacklist::clear`.
    pub async fn clear(&self) -> Result<(), Error> {
        self.storage.flush().await
    }

    /// Returns PHP `Blacklist::getGracePeriod`, in seconds.
    pub fn grace_period(&self) -> u64 {
        self.grace
    }

    /// Returns PHP `Blacklist::getRefreshTTL`, in minutes.
    pub fn refresh_ttl(&self) -> Option<u64> {
        self.refresh
    }

    /// Reads the lookup claim, like PHP `Blacklist::getKey`.
    pub fn key<'a>(&self, payload: &'a Payload) -> Result<&'a str, Error> {
        payload
            .get(&self.key)
            .and_then(serde_json::Value::as_str)
            .filter(|key| !key.is_empty())
            .ok_or(Error::TokenInvalid)
    }

    /// Computes PHP `Blacklist::getMinutesUntilExpired`. `None` means indefinite retention.
    pub fn calculate_ttl_minutes(&self, payload: &Payload) -> Result<Option<u64>, Error> {
        Ok(self.record(payload)?.1.map(|seconds| seconds.div_ceil(60)))
    }

    pub(crate) async fn revoke_for_refresh(
        &self,
        payload: &Payload,
        force_forever: bool,
    ) -> Result<(), Error> {
        let key = self.key(payload)?;
        if force_forever {
            // Claim the token immediately before upgrading retention. An existing
            // entry belongs to a different refresh or invalidation.
            if !self
                .storage
                .add_if_absent(key, BlacklistEntry::Revoked, None)
                .await?
            {
                return Err(Error::TokenBlacklisted);
            }
            return self.storage.put_forever(key, BlacklistEntry::Forever).await;
        }
        let (entry, ttl) = self.record(payload)?;
        if self.storage.add_if_absent(key, entry, ttl).await? {
            return Ok(());
        }
        if self.grace != 0
            && self
                .storage
                .get(key)
                .await?
                .is_some_and(|existing| !self.is_revoked(existing))
        {
            return Ok(());
        }
        Err(Error::TokenBlacklisted)
    }

    fn is_revoked(&self, entry: BlacklistEntry) -> bool {
        !matches!(entry, BlacklistEntry::GraceUntil(deadline) if self.clock.now_unix() < deadline)
    }

    fn record(&self, payload: &Payload) -> Result<(BlacklistEntry, Option<u64>), Error> {
        blacklist_record(
            payload,
            self.clock.now_unix(),
            self.grace,
            self.refresh,
            self.leeway,
        )
    }
}
