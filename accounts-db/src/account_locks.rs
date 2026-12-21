#[cfg(feature = "dev-context-only-utils")]
use qualifier_attr::qualifiers;
use {
    ahash::{AHashMap, AHashSet},
    solana_message::AccountKeys,
    solana_pubkey::Pubkey,
    solana_transaction::versioned::TransactionVersion,
    solana_transaction_error::{TransactionError, TransactionResult},
    std::{
        cell::RefCell,
        collections::hash_map,
        sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

/// Default maximum number of accounts a transaction may lock.
/// The runtime configuration may override this limit.
pub const DEFAULT_TX_ACCOUNT_LOCKS: usize = 64;

/// Account lock limits selected by transaction format.
#[derive(Clone, Copy)]
pub struct TransactionAccountLockLimits {
    pub legacy: usize,
    pub v0: usize,
    pub v1: usize,
}

impl TransactionAccountLockLimits {
    pub fn for_version(self, version: TransactionVersion) -> TransactionResult<usize> {
        match version {
            TransactionVersion::Legacy(_) => Ok(self.legacy),
            TransactionVersion::Number(0) => Ok(self.v0),
            TransactionVersion::Number(1) => Ok(self.v1),
            _ => Err(TransactionError::UnsupportedVersion),
        }
    }
}

/// Release generation of the banks' account locks: a counter that moves after an unlock freed an
/// account (its read or write lock count reached zero) while someone waits for releases.
///
/// Every bank has its own [`AccountLocks`] (`Bank::new_from_parent` creates a fresh `Accounts`),
/// so the generation is process-wide ([`ACCOUNT_LOCK_RELEASES`]): a waiter re-reads the locks of
/// whichever bank is current when it moves. It is only a hint that something was freed: a reader
/// that sees it move must still check the locks it cares about, and a spurious move is harmless.
///
/// Why (jito-solana vault-mev standing executor): a standing copy refused because another
/// A batch can release a lock without committing any watched writes. Wake waiters in both cases.
/// Cost on the unlock path: [`AccountLocks::unlock_accounts`] counts the lock counts it drops to
/// zero (an increment in the branch that already removes the map entry), and
/// `Accounts::unlock_accounts` then makes one relaxed load of the waiter count after it released
/// the mutex. Only while a waiter is registered does a freeing unlock add one atomic increment.
/// No allocation, no extra lock, and nothing more while nobody waits.
/// Keeps hot atomics on separate cache lines across both 64-byte and 128-byte coherence granules.
#[repr(align(128))]
#[derive(Debug, Default)]
struct CachePadded<T>(T);

#[derive(Debug, Default)]
pub struct AccountLockReleases {
    generation: CachePadded<AtomicU64>,
    waiters: CachePadded<AtomicUsize>,
}

/// The process-wide release generation of every bank's account locks (see
/// [`AccountLockReleases`]).
pub static ACCOUNT_LOCK_RELEASES: AccountLockReleases = AccountLockReleases::new();

impl AccountLockReleases {
    pub const fn new() -> Self {
        Self {
            generation: CachePadded(AtomicU64::new(0)),
            waiters: CachePadded(AtomicUsize::new(0)),
        }
    }

    /// Unlocks that freed an account while someone waited, so far. Read it BEFORE checking the
    /// locks: an account found held is then freed at a later generation.
    pub fn generation(&self) -> u64 {
        self.generation.0.load(Ordering::Acquire)
    }

    /// Whether a waiter is registered.
    pub fn has_waiters(&self) -> bool {
        self.waiters.0.load(Ordering::Relaxed) > 0
    }

    /// Register a waiter for as long as the guard lives. Register before checking the locks:
    /// the check takes the locks' mutex, and an unlock that frees an account after that check
    /// reads the waiter count after releasing the same mutex, so it sees this registration and
    /// moves the generation.
    pub fn register_waiter(&self) -> AccountLockReleaseWaiter<'_> {
        self.waiters.0.fetch_add(1, Ordering::SeqCst);
        AccountLockReleaseWaiter { releases: self }
    }

    /// Called after an unlock released the locks' mutex, with how many lock counts it dropped to
    /// zero. With nobody waiting this is one relaxed load.
    #[inline]
    pub fn note_freed(&self, freed: usize) {
        if freed > 0 && self.waiters.0.load(Ordering::Relaxed) > 0 {
            self.generation.0.fetch_add(1, Ordering::Release);
        }
    }
}

/// A registered release waiter (see [`AccountLockReleases::register_waiter`]); dropping it
/// unregisters.
#[derive(Debug)]
pub struct AccountLockReleaseWaiter<'a> {
    releases: &'a AccountLockReleases,
}

impl Drop for AccountLockReleaseWaiter<'_> {
    fn drop(&mut self) {
        self.releases.waiters.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Debug, Default)]
pub struct AccountLocks {
    write_locks: AHashMap<Pubkey, u64>,
    readonly_locks: AHashMap<Pubkey, u64>,
}

impl AccountLocks {
    pub fn try_lock_accounts<'a>(
        &mut self,
        keys: impl Iterator<Item = (&'a Pubkey, bool)> + Clone,
    ) -> TransactionResult<()> {
        self.can_lock_accounts(keys.clone())?;
        self.lock_accounts(keys);
        Ok(())
    }

    /// Lock accounts for all transactions in a batch which don't conflict
    /// with existing locks. Returns a vector of `TransactionResult` indicating
    /// success or failure for each transaction in the batch.
    pub fn try_lock_transaction_batch<'a>(
        &mut self,
        mut validated_batch_keys: Vec<
            TransactionResult<impl Iterator<Item = (&'a Pubkey, bool)> + Clone>,
        >,
    ) -> Vec<TransactionResult<()>> {
        validated_batch_keys.iter_mut().for_each(|validated_keys| {
            if let Ok(keys) = validated_keys.as_ref()
                && let Err(e) = self.can_lock_accounts(keys.clone())
            {
                *validated_keys = Err(e);
            }
        });

        validated_batch_keys
            .into_iter()
            .map(|available_keys| available_keys.map(|keys| self.lock_accounts(keys)))
            .collect()
    }

    /// Unlock the account keys in `keys` after a transaction.
    /// The bool in the tuple indicates if the account is writable.
    /// In debug-mode this function will panic if an attempt is made to unlock
    /// an account that wasn't locked in the way requested.
    /// Returns how many read or write lock counts reached zero, i.e. how many (account, access)
    /// pairs these locks no longer hold (see [`AccountLockReleases`]).
    pub fn unlock_accounts<'a>(
        &mut self,
        keys: impl Iterator<Item = (&'a Pubkey, bool)>,
    ) -> usize {
        let mut freed = 0;
        for (k, writable) in keys {
            let released = if writable {
                self.unlock_write(k)
            } else {
                self.unlock_readonly(k)
            };
            freed += usize::from(released);
        }
        freed
    }

    /// Whether these locks keep a transaction from locking each account with the given access,
    /// in order: a write needs the account free of read and write locks, a read only of write
    /// locks.
    pub fn blocks<'a>(&self, keys: impl Iterator<Item = (&'a Pubkey, bool)>) -> Vec<bool> {
        keys.map(|(key, writable)| {
            if writable {
                !self.can_write_lock(key)
            } else {
                !self.can_read_lock(key)
            }
        })
        .collect()
    }

    /// Like [`Self::blocks`], writing into a caller-owned slice so callers avoid allocating while
    /// holding the locks' mutex.
    pub fn blocks_into<'a>(
        &self,
        keys: impl Iterator<Item = (&'a Pubkey, bool)>,
        out: &mut [bool],
    ) {
        for ((key, writable), slot) in keys.zip(out.iter_mut()) {
            *slot = if writable {
                !self.can_write_lock(key)
            } else {
                !self.can_read_lock(key)
            };
        }
    }

    /// Short-circuiting check for whether any `(account, writable)` access is currently blocked.
    pub fn blocks_any<'a>(&self, keys: impl Iterator<Item = (&'a Pubkey, bool)>) -> bool {
        self.can_lock_accounts(keys).is_err()
    }

    fn can_lock_accounts<'a>(
        &self,
        keys: impl Iterator<Item = (&'a Pubkey, bool)>,
    ) -> TransactionResult<()> {
        for (key, writable) in keys {
            if writable {
                if !self.can_write_lock(key) {
                    return Err(TransactionError::AccountInUse);
                }
            } else if !self.can_read_lock(key) {
                return Err(TransactionError::AccountInUse);
            }
        }

        Ok(())
    }

    fn lock_accounts<'a>(&mut self, keys: impl Iterator<Item = (&'a Pubkey, bool)>) {
        for (key, writable) in keys {
            if writable {
                self.lock_write(key);
            } else {
                self.lock_readonly(key);
            }
        }
    }

    #[cfg_attr(feature = "dev-context-only-utils", qualifiers(pub))]
    pub(crate) fn is_locked_readonly(&self, key: &Pubkey) -> bool {
        self.readonly_locks.get(key).is_some_and(|count| *count > 0)
    }

    #[cfg_attr(feature = "dev-context-only-utils", qualifiers(pub))]
    pub(crate) fn is_locked_write(&self, key: &Pubkey) -> bool {
        self.write_locks.get(key).is_some_and(|count| *count > 0)
    }

    fn can_read_lock(&self, key: &Pubkey) -> bool {
        // If the key is not write-locked, it can be read-locked
        !self.is_locked_write(key)
    }

    fn can_write_lock(&self, key: &Pubkey) -> bool {
        // If the key is not read-locked or write-locked, it can be write-locked
        !self.is_locked_readonly(key) && !self.is_locked_write(key)
    }

    fn lock_readonly(&mut self, key: &Pubkey) {
        *self.readonly_locks.entry(*key).or_default() += 1;
    }

    fn lock_write(&mut self, key: &Pubkey) {
        *self.write_locks.entry(*key).or_default() += 1;
    }

    /// Returns whether the read-lock count reached zero.
    fn unlock_readonly(&mut self, key: &Pubkey) -> bool {
        if let hash_map::Entry::Occupied(mut occupied_entry) = self.readonly_locks.entry(*key) {
            let count = occupied_entry.get_mut();
            *count -= 1;
            if *count == 0 {
                occupied_entry.remove_entry();
                return true;
            }
        } else {
            debug_assert!(
                false,
                "Attempted to remove a read-lock for a key that wasn't read-locked"
            );
        }
        false
    }

    /// Returns whether the write-lock count reached zero.
    fn unlock_write(&mut self, key: &Pubkey) -> bool {
        if let hash_map::Entry::Occupied(mut occupied_entry) = self.write_locks.entry(*key) {
            let count = occupied_entry.get_mut();
            *count -= 1;
            if *count == 0 {
                occupied_entry.remove_entry();
                return true;
            }
        } else {
            debug_assert!(
                false,
                "Attempted to remove a write-lock for a key that wasn't write-locked"
            );
        }
        false
    }
}

/// Validate account locks before locking.
pub fn validate_account_locks(
    account_keys: AccountKeys,
    tx_account_lock_limit: usize,
) -> TransactionResult<()> {
    if account_keys.len() > tx_account_lock_limit {
        Err(TransactionError::TooManyAccountLocks)
    } else if has_duplicates(account_keys) {
        Err(TransactionError::AccountLoadedTwice)
    } else {
        Ok(())
    }
}

thread_local! {
    static HAS_DUPLICATES_SET: RefCell<AHashSet<Pubkey>> = RefCell::new(AHashSet::with_capacity(DEFAULT_TX_ACCOUNT_LOCKS));
}

/// Check for duplicate account keys.
fn has_duplicates(account_keys: AccountKeys) -> bool {
    // Benchmarking has shown that for sets of 32 or more keys, it is faster to
    // use a HashSet to check for duplicates.
    // For smaller sets a brute-force O(n^2) check seems to be faster.
    const USE_ACCOUNT_LOCK_SET_SIZE: usize = 32;
    if account_keys.len() >= USE_ACCOUNT_LOCK_SET_SIZE {
        HAS_DUPLICATES_SET.with_borrow_mut(|set| {
            let has_duplicates = account_keys.iter().any(|key| !set.insert(*key));
            set.clear();
            has_duplicates
        })
    } else {
        for (idx, key) in account_keys.iter().enumerate() {
            for jdx in idx + 1..account_keys.len() {
                if key == &account_keys[jdx] {
                    return true;
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use {super::*, solana_message::v0::LoadedAddresses};

    #[test]
    fn unlock_counts_only_the_lock_counts_it_drops_to_zero() {
        let mut locks = AccountLocks::default();
        let (a, b, c) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        // Two readers of `a`, a writer of `b`, a reader of `c`.
        locks.lock_accounts([(&a, false), (&b, true), (&c, false)].into_iter());
        locks.lock_accounts([(&a, false)].into_iter());
        assert_eq!(
            locks.blocks([(&a, true), (&a, false), (&b, false), (&c, true)].into_iter()),
            vec![true, false, true, true]
        );
        assert!(locks.blocks_any([(&a, false), (&b, false)].into_iter()));
        assert!(!locks.blocks_any([(&a, false), (&c, false)].into_iter()));
        // `a` keeps one reader: only `b` and `c` are freed.
        assert_eq!(
            locks.unlock_accounts([(&a, false), (&b, true), (&c, false)].into_iter()),
            2
        );
        assert_eq!(
            locks.blocks([(&a, true), (&b, true), (&c, true)].into_iter()),
            vec![true, false, false]
        );
        assert!(locks.blocks_any([(&a, true), (&b, true)].into_iter()));
        assert!(!locks.blocks_any([(&b, true), (&c, true)].into_iter()));
        assert_eq!(locks.unlock_accounts([(&a, false)].into_iter()), 1);
        assert_eq!(locks.blocks([(&a, true)].into_iter()), vec![false]);
        assert!(!locks.blocks_any([(&a, true)].into_iter()));
        let mut out = [true; 2];
        locks.blocks_into([(&a, true), (&b, false)].into_iter(), &mut out);
        assert_eq!(out, [false, false]);
    }

    #[test]
    fn release_generation_and_waiters_occupy_distinct_cache_lines() {
        let releases = AccountLockReleases::new();
        let gen_addr = (&releases.generation.0 as *const AtomicU64) as usize;
        let waiters_addr = (&releases.waiters.0 as *const AtomicUsize) as usize;
        assert!(gen_addr.abs_diff(waiters_addr) >= 128);
    }

    #[test]
    fn the_release_generation_moves_only_while_someone_waits() {
        let releases = AccountLockReleases::new();
        releases.note_freed(3);
        assert_eq!(releases.generation(), 0, "nobody waits: the fast path");
        let waiter = releases.register_waiter();
        assert!(releases.has_waiters());
        releases.note_freed(0);
        assert_eq!(releases.generation(), 0, "nothing was freed");
        releases.note_freed(2);
        assert_eq!(releases.generation(), 1, "one move per freeing unlock");
        let second = releases.register_waiter();
        drop(waiter);
        releases.note_freed(1);
        assert_eq!(releases.generation(), 2, "a waiter remains");
        drop(second);
        assert!(!releases.has_waiters());
        releases.note_freed(1);
        assert_eq!(releases.generation(), 2);
    }

    #[test]
    fn test_transaction_account_lock_limits_for_version() {
        let limits = TransactionAccountLockLimits {
            legacy: 64,
            v0: 32,
            v1: 96,
        };
        assert_eq!(limits.for_version(TransactionVersion::LEGACY), Ok(64));
        assert_eq!(limits.for_version(TransactionVersion::Number(0)), Ok(32));
        assert_eq!(limits.for_version(TransactionVersion::Number(1)), Ok(96));
        assert_eq!(
            limits.for_version(TransactionVersion::Number(2)),
            Err(TransactionError::UnsupportedVersion)
        );
    }

    #[test]
    fn test_validate_account_locks_valid_no_dynamic() {
        let static_keys = &[Pubkey::new_unique(), Pubkey::new_unique()];
        let account_keys = AccountKeys::new(static_keys, None);
        assert!(validate_account_locks(account_keys, DEFAULT_TX_ACCOUNT_LOCKS).is_ok());
    }

    #[test]
    fn test_validate_account_locks_too_many_no_dynamic() {
        let static_keys = &[Pubkey::new_unique(), Pubkey::new_unique()];
        let account_keys = AccountKeys::new(static_keys, None);
        assert_eq!(
            validate_account_locks(account_keys, 1),
            Err(TransactionError::TooManyAccountLocks)
        );
    }

    #[test]
    fn test_validate_account_locks_duplicate_no_dynamic() {
        let duplicate_key = Pubkey::new_unique();
        let static_keys = &[duplicate_key, Pubkey::new_unique(), duplicate_key];
        let account_keys = AccountKeys::new(static_keys, None);
        assert_eq!(
            validate_account_locks(account_keys, DEFAULT_TX_ACCOUNT_LOCKS),
            Err(TransactionError::AccountLoadedTwice)
        );
    }

    #[test]
    fn test_validate_account_locks_valid_dynamic() {
        let static_keys = &[Pubkey::new_unique(), Pubkey::new_unique()];
        let dynamic_keys = LoadedAddresses {
            writable: vec![Pubkey::new_unique()],
            readonly: vec![Pubkey::new_unique()],
        };
        let account_keys = AccountKeys::new(static_keys, Some(&dynamic_keys));
        assert!(validate_account_locks(account_keys, DEFAULT_TX_ACCOUNT_LOCKS).is_ok());
    }

    #[test]
    fn test_validate_account_locks_too_many_dynamic() {
        let static_keys = &[Pubkey::new_unique()];
        let dynamic_keys = LoadedAddresses {
            writable: vec![Pubkey::new_unique()],
            readonly: vec![Pubkey::new_unique()],
        };
        let account_keys = AccountKeys::new(static_keys, Some(&dynamic_keys));
        assert_eq!(
            validate_account_locks(account_keys, 2),
            Err(TransactionError::TooManyAccountLocks)
        );
    }

    #[test]
    fn test_validate_account_locks_duplicate_dynamic() {
        let duplicate_key = Pubkey::new_unique();
        let static_keys = &[duplicate_key];
        let dynamic_keys = LoadedAddresses {
            writable: vec![Pubkey::new_unique()],
            readonly: vec![duplicate_key],
        };
        let account_keys = AccountKeys::new(static_keys, Some(&dynamic_keys));
        assert_eq!(
            validate_account_locks(account_keys, DEFAULT_TX_ACCOUNT_LOCKS),
            Err(TransactionError::AccountLoadedTwice)
        );
    }

    #[test]
    fn test_has_duplicates_small() {
        let mut keys = (0..16).map(|_| Pubkey::new_unique()).collect::<Vec<_>>();
        let account_keys = AccountKeys::new(&keys, None);
        assert!(!has_duplicates(account_keys));

        keys[14] = keys[3]; // Duplicate key
        let account_keys = AccountKeys::new(&keys, None);
        assert!(has_duplicates(account_keys));
    }

    #[test]
    fn test_has_duplicates_large() {
        let mut keys = (0..64).map(|_| Pubkey::new_unique()).collect::<Vec<_>>();
        let account_keys = AccountKeys::new(&keys, None);
        assert!(!has_duplicates(account_keys));

        keys[47] = keys[3]; // Duplicate key
        let account_keys = AccountKeys::new(&keys, None);
        assert!(has_duplicates(account_keys));
    }
}
