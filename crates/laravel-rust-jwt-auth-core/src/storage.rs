use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use crate::{Clock, Error, SystemClock};

/// PHP `Blacklist` storage value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BlacklistEntry {
    /// PHP `valid_until`: the token remains usable strictly before this Unix second.
    GraceUntil(i64),
    /// Immediately revoked, independently of the reader clock. Retention uses the store TTL.
    Revoked,
    /// PHP `forever`: immediately and indefinitely revoked.
    Forever,
}

/// Synchronous storage corresponding to PHP's `Providers\Storage\Storage` contract.
///
/// Isolate these keys from other application data. Implementations must make insert-if-absent
/// atomic across all callers, including across processes when backed by shared storage.
pub trait BlacklistStorage: Send + Sync {
    /// Atomically inserts an entry for a previously absent key, like PHP cache `Repository::add`.
    ///
    /// An expired record counts as absent. `None` retains the entry indefinitely.
    /// Returns whether this call inserted a new record.
    fn add_if_absent(&self, key: &str, entry: BlacklistEntry, ttl_secs: Option<u64>) -> Result<bool, Error>;

    /// Replaces the entry and stores it without expiry, like PHP `Storage::forever`.
    fn put_forever(&self, key: &str, entry: BlacklistEntry) -> Result<(), Error>;

    /// Returns a live entry, like PHP `Storage::get`.
    fn get(&self, key: &str) -> Result<Option<BlacklistEntry>, Error>;

    /// Removes a live entry, like PHP `Storage::destroy`.
    fn destroy(&self, key: &str) -> Result<bool, Error>;

    /// Clears the blacklist's dedicated keyspace, like PHP `Storage::flush`.
    fn flush(&self) -> Result<(), Error>;
}

struct Record {
    entry: BlacklistEntry,
    expires_at: Option<i64>,
}

impl Record {
    fn is_live(&self, now: i64) -> bool {
        self.expires_at.is_none_or(|expires| now < expires)
    }
}

#[derive(Default)]
struct State {
    entries: HashMap<String, Record>,
    last_prune: Option<i64>,
}

/// Thread-safe, process-local equivalent of PHP's array-cache storage provider.
pub struct InMemoryStorage {
    state: RwLock<State>,
    clock: Arc<dyn Clock>,
}

impl InMemoryStorage {
    /// Opens an empty store using the given clock for expiration.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            state: RwLock::new(State::default()),
            clock,
        }
    }

    fn prune(state: &mut State, now: i64) {
        if state.last_prune.is_none_or(|last| now.saturating_sub(last) >= 60) {
            state.entries.retain(|_, record| record.is_live(now));
            state.last_prune = Some(now);
        }
    }
}

impl Default for InMemoryStorage {
    fn default() -> Self {
        Self::new(Arc::new(SystemClock))
    }
}

impl BlacklistStorage for InMemoryStorage {
    fn add_if_absent(&self, key: &str, entry: BlacklistEntry, ttl_secs: Option<u64>) -> Result<bool, Error> {
        let mut state = self.state.write().map_err(|_| Error::Storage)?;
        let now = self.clock.now_unix();
        if state.entries.get(key).is_some_and(|record| record.is_live(now)) {
            return Ok(false);
        }
        let expires_at = ttl_secs
            .map(|ttl| {
                i64::try_from(ttl)
                    .ok()
                    .and_then(|ttl| now.checked_add(ttl))
                    .ok_or(Error::Storage)
            })
            .transpose()?;
        Self::prune(&mut state, now);
        state.entries.insert(key.to_owned(), Record { entry, expires_at });
        Ok(true)
    }

    fn put_forever(&self, key: &str, entry: BlacklistEntry) -> Result<(), Error> {
        let mut state = self.state.write().map_err(|_| Error::Storage)?;
        Self::prune(&mut state, self.clock.now_unix());
        state.entries.insert(
            key.to_owned(),
            Record {
                entry,
                expires_at: None,
            },
        );
        Ok(())
    }

    fn get(&self, key: &str) -> Result<Option<BlacklistEntry>, Error> {
        let state = self.state.read().map_err(|_| Error::Storage)?;
        let now = self.clock.now_unix();
        Ok(state
            .entries
            .get(key)
            .filter(|record| record.is_live(now))
            .map(|record| record.entry))
    }

    fn destroy(&self, key: &str) -> Result<bool, Error> {
        let mut state = self.state.write().map_err(|_| Error::Storage)?;
        Ok(state
            .entries
            .remove(key)
            .is_some_and(|record| record.is_live(self.clock.now_unix())))
    }

    fn flush(&self) -> Result<(), Error> {
        self.state.write().map_err(|_| Error::Storage)?.entries.clear();
        Ok(())
    }
}
