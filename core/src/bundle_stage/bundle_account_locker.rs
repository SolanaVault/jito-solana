//! Handles pre-locking bundle accounts so that accounts bundles touch can be reserved ahead

// of time for execution. Also, ensures that ALL accounts mentioned across a bundle are locked
// to avoid race conditions between BundleStage and BankingStage.
//
// For instance, imagine a bundle with three transactions and the set of accounts for each transaction
// is: {{A, B}, {B, C}, {C, D}}. We need to lock A, B, and C even though only one is executed at a time.
// Imagine BundleStage is in the middle of processing {C, D} and we didn't have a lock on accounts {A, B, C}.
// In this situation, there's a chance that BankingStage can process a transaction containing A or B
// and commit the results before the bundle completes. By the time the bundle commits the new account
// state for {A, B, C}, A and B would be incorrect and the entries containing the bundle would be
// replayed improperly and that leader would have produced an invalid block.
//
// Release generation: every unlock that drops an account's read or write lock count to zero
// bumps a counter readers poll without the mutex ([`BundleLockReleaseWatch`]). The vault-mev
// standing executor waits on it: a standing copy refused because a queued bundle held one of
// its accounts is re-run only once the locker no longer holds that account, which is when the
// banking stage's scheduler, which re-checks these locks on every pass, can schedule a plain
// transaction on it too. The counter is the only addition to the unlock path: no allocation,
// no extra lock, one atomic increment after the mutex is released, and only when an account
// was actually freed.
use {
    ahash::HashMap,
    solana_accounts_db::{
        account_locks::validate_account_locks, accounts::TransactionAccountLocksIterator,
    },
    solana_hash::Hash,
    solana_pubkey::Pubkey,
    solana_runtime::bank::Bank,
    solana_runtime_transaction::transaction_with_meta::TransactionWithMeta,
    std::{
        collections::hash_map::Entry,
        sync::{
            Arc, Mutex, MutexGuard,
            atomic::{AtomicU64, Ordering},
        },
    },
    thiserror::Error,
};

#[derive(Clone, Error, Debug)]
pub enum BundleAccountLockerError {
    #[error("locking error")]
    LockingError,
}

pub type BundleAccountLockerResult<T> = Result<T, BundleAccountLockerError>;

#[derive(Default, Clone)]
pub struct BundleAccountLocks {
    read_locks: HashMap<Pubkey, u64>,
    write_locks: HashMap<Pubkey, u64>,
    pending_tx_hashes: HashMap<Hash, u64>,
}

impl BundleAccountLocks {
    pub fn read_locks(&self) -> &HashMap<Pubkey, u64> {
        &self.read_locks
    }

    pub fn write_locks(&self) -> &HashMap<Pubkey, u64> {
        &self.write_locks
    }

    pub fn pending_tx_hashes(&self) -> &HashMap<Hash, u64> {
        &self.pending_tx_hashes
    }

    /// Whether a buffered or in-flight bundle currently contains a transaction with this
    /// message hash. Used by `PackingScheduler` to yield dual-submitted TPU copies so the
    /// bundle can land atomically with its tip instead of failing with `AlreadyProcessed`.
    pub fn contains_pending_tx(&self, message_hash: &Hash) -> bool {
        !self.pending_tx_hashes.is_empty() && self.pending_tx_hashes.contains_key(message_hash)
    }

    pub fn track_pending_tx_hashes<'a>(&mut self, hashes: impl IntoIterator<Item = &'a Hash>) {
        for hash in hashes {
            *self.pending_tx_hashes.entry(*hash).or_insert(0) += 1;
        }
    }

    /// Release one reference per listed pending bundle transaction hash. Returns how many
    /// distinct hashes reached zero and were removed.
    pub fn untrack_pending_tx_hashes<'a>(
        &mut self,
        hashes: impl IntoIterator<Item = &'a Hash>,
    ) -> usize {
        let mut released = 0;
        for hash in hashes {
            if let Entry::Occupied(mut entry) = self.pending_tx_hashes.entry(*hash) {
                *entry.get_mut() = entry.get().saturating_sub(1);
                if *entry.get() == 0 {
                    entry.remove();
                    released += 1;
                }
            }
        }
        released
    }

    /// Whether these locks keep a transaction from locking `account` with the given access: a
    /// write needs the account free of both read and write locks, a read only of write locks.
    /// The rule `BankingStage` applies when it builds a batch.
    pub fn blocks(&self, account: &Pubkey, writable: bool) -> bool {
        self.write_locks.contains_key(account)
            || (writable && self.read_locks.contains_key(account))
    }

    pub fn lock_accounts<'a, T: Iterator<Item = (&'a Pubkey, bool)>, I: IntoIterator<Item = T>>(
        &mut self,
        transaction_locks: I,
    ) {
        for transaction_lock in transaction_locks {
            for (acc, writable) in transaction_lock {
                if writable {
                    *self.write_locks.entry(*acc).or_insert(0) += 1;
                } else {
                    *self.read_locks.entry(*acc).or_insert(0) += 1;
                }
            }
        }
    }

    /// Release one lock per listed account access. Returns how many read or write lock counts
    /// reached zero, i.e. how many (account, access) pairs these locks no longer hold.
    pub fn unlock_accounts<
        'a,
        T: Iterator<Item = (&'a Pubkey, bool)>,
        I: IntoIterator<Item = T>,
    >(
        &mut self,
        transaction_locks: I,
    ) -> usize {
        let mut released = 0;
        for transaction_lock in transaction_locks {
            for (acc, writable) in transaction_lock {
                let locks = if writable {
                    &mut self.write_locks
                } else {
                    &mut self.read_locks
                };
                if let Entry::Occupied(mut entry) = locks.entry(*acc) {
                    *entry.get_mut() = entry.get().saturating_sub(1);
                    if *entry.get() == 0 {
                        entry.remove();
                        released += 1;
                    }
                }
            }
        }
        released
    }
}

/// Read side of a [`BundleAccountLocker`]'s release generation (see the module docs): a
/// counter that moves after every unlock that freed an account. Cloning shares the counter.
#[derive(Clone, Debug, Default)]
pub struct BundleLockReleaseWatch(Arc<AtomicU64>);

impl BundleLockReleaseWatch {
    /// Unlocks that freed an account so far. Read before reading the locks: an account found
    /// held is then released at a later generation.
    pub fn generation(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Clone, Default)]
pub struct BundleAccountLocker {
    account_locks: Arc<Mutex<BundleAccountLocks>>,
    /// Moves after every unlock that freed an account (see the module docs).
    releases: BundleLockReleaseWatch,
}

impl BundleAccountLocker {
    /// used in BankingStage during TransactionBatch construction to ensure that BankingStage
    /// doesn't lock anything currently locked in the BundleAccountLocker
    pub fn account_locks(&self) -> MutexGuard<'_, BundleAccountLocks> {
        self.account_locks.lock().unwrap()
    }

    /// The release generation of this locker, readable without its mutex.
    pub fn release_watch(&self) -> BundleLockReleaseWatch {
        self.releases.clone()
    }

    /// Prepares a locked bundle and returns a LockedBundle containing locked accounts.
    /// When a LockedBundle is dropped, the accounts are automatically unlocked
    pub fn lock_bundle<Tx: TransactionWithMeta>(
        &self,
        transactions: &[Tx],
        bank: &Bank,
    ) -> BundleAccountLockerResult<()> {
        let transaction_locks = Self::get_transaction_locks(transactions, bank)?;
        self.account_locks
            .lock()
            .unwrap()
            .lock_accounts(transaction_locks);
        Ok(())
    }

    /// Unlocks bundle accounts. Note that LockedBundle::drop will auto-drop the bundle account locks
    pub fn unlock_bundle<Tx: TransactionWithMeta>(
        &self,
        transactions: &[Tx],
        bank: &Bank,
    ) -> BundleAccountLockerResult<()> {
        let transaction_locks = Self::get_transaction_locks(transactions, bank)?;
        let released = self
            .account_locks
            .lock()
            .unwrap()
            .unlock_accounts(transaction_locks);
        // After the mutex is released: a reader that sees the new generation finds the
        // accounts free when it takes the mutex.
        if released > 0 {
            self.releases.0.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    /// Atomically unlocks bundle accounts and unregisters pending bundle transaction hashes
    /// under a single lock acquisition, advancing the release watch at most once.
    ///
    /// Pending hashes are always unregistered even if lock validation returns an error, so
    /// dual-submitted TPU transactions can never leak in `pending_tx_hashes`.
    pub fn unlock_bundle_and_untrack_pending_tx_hashes<'a, Tx: TransactionWithMeta>(
        &self,
        transactions: &[Tx],
        bank: &Bank,
        hashes: impl IntoIterator<Item = &'a Hash>,
    ) -> BundleAccountLockerResult<()> {
        let transaction_locks = Self::get_transaction_locks(transactions, bank);
        let (released, result) = {
            let mut locks = self.account_locks.lock().unwrap();
            let mut released = locks.untrack_pending_tx_hashes(hashes);
            match transaction_locks {
                Ok(transaction_locks) => {
                    released += locks.unlock_accounts(transaction_locks);
                    (released, Ok(()))
                }
                Err(err) => (released, Err(err)),
            }
        };
        if released > 0 {
            self.releases.0.fetch_add(1, Ordering::Release);
        }
        result
    }

    /// Register message hashes belonging to a bundle newly buffered in `BundleStorage`.
    pub fn track_pending_tx_hashes<'a>(&self, hashes: impl IntoIterator<Item = &'a Hash>) {
        self.account_locks
            .lock()
            .unwrap()
            .track_pending_tx_hashes(hashes);
    }

    /// Unregister message hashes when a bundle is destroyed or cleared from `BundleStorage`,
    /// advancing the release watch whenever any hash count reaches zero.
    pub fn untrack_pending_tx_hashes<'a>(&self, hashes: impl IntoIterator<Item = &'a Hash>) {
        let released = self
            .account_locks
            .lock()
            .unwrap()
            .untrack_pending_tx_hashes(hashes);
        if released > 0 {
            self.releases.0.fetch_add(1, Ordering::Release);
        }
    }

    /// Returns the read and write locks for this bundle
    /// Each lock type contains a HashMap which maps Pubkey to number of locks held
    fn get_transaction_locks<'a, Tx: TransactionWithMeta>(
        transactions: &'a [Tx],
        bank: &Bank,
    ) -> BundleAccountLockerResult<
        impl Iterator<Item = impl Iterator<Item = (&'a Pubkey, bool)> + use<'a, Tx>> + use<'a, Tx>,
    > {
        let transaction_account_lock_limits = bank.get_transaction_account_lock_limits();
        for tx in transactions {
            if transaction_account_lock_limits
                .for_version(tx.version())
                .and_then(|limit| validate_account_locks(tx.account_keys(), limit))
                .is_err()
            {
                return Err(BundleAccountLockerError::LockingError);
            }
        }

        Ok(transactions
            .iter()
            .map(|tx| TransactionAccountLocksIterator::new(tx).accounts_with_is_writable()))
    }
}

#[cfg(test)]
mod tests {
    use {
        crate::{
            banking_stage::transaction_scheduler::{
                receive_and_buffer::TransactionViewReceiveAndBuffer,
                transaction_state_container::RuntimeTransactionView,
            },
            bundle_stage::bundle_account_locker::{BundleAccountLocker, BundleAccountLocks},
        },
        ahash::HashMap,
        solana_genesis_config::GenesisConfig,
        solana_hash::Hash,
        solana_keypair::Keypair,
        solana_ledger::genesis_utils::create_genesis_config,
        solana_perf::packet::BytesPacket,
        solana_pubkey::Pubkey,
        solana_runtime::{bank::Bank, genesis_utils::GenesisConfigInfo},
        solana_signer::Signer,
        solana_system_transaction::transfer,
        solana_transaction::versioned::VersionedTransaction,
        std::collections::HashSet,
    };

    fn scheduled_transfer(
        bank: &Bank,
        genesis_config: &GenesisConfig,
        from: &Keypair,
        to: &Pubkey,
    ) -> Vec<RuntimeTransactionView> {
        let tx = VersionedTransaction::from(transfer(from, to, 1, genesis_config.hash()));
        let packet = BytesPacket::from_data(&tx).unwrap();
        let mut tx = TransactionViewReceiveAndBuffer::try_handle_packet(
            bytes::Bytes::copy_from_slice(packet.data(..).unwrap()),
            bank,
            bank,
            bank.get_transaction_account_lock_limits(),
            &HashSet::default(),
        )
        .unwrap();
        vec![tx.take_transaction_for_scheduling().0]
    }

    fn assert_locks<const N: usize>(locker: &BundleAccountLocker, write_locks: [Pubkey; N]) {
        let locks = locker.account_locks();
        assert_eq!(
            locks.write_locks().keys().cloned().collect::<HashSet<_>>(),
            HashSet::from_iter(write_locks)
        );
        assert_eq!(
            locks.read_locks().keys().cloned().collect::<HashSet<_>>(),
            HashSet::from_iter([solana_system_interface::program::id()])
        );
    }

    #[test]
    fn test_simple_lock_bundles() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(2);
        let (bank, _) = Bank::new_with_bank_forks_for_tests(&genesis_config);

        let bundle_account_locker = BundleAccountLocker::default();

        let kp0 = Keypair::new();
        let kp1 = Keypair::new();
        let mint = mint_keypair.pubkey();

        let tx0 = scheduled_transfer(&bank, &genesis_config, &mint_keypair, &kp0.pubkey());
        let tx1 = scheduled_transfer(&bank, &genesis_config, &mint_keypair, &kp1.pubkey());

        bundle_account_locker.lock_bundle(&tx0, &bank).unwrap();

        assert_locks(&bundle_account_locker, [mint, kp0.pubkey()]);

        bundle_account_locker.lock_bundle(&tx1, &bank).unwrap();
        assert_eq!(
            bundle_account_locker.account_locks().write_locks(),
            &HashMap::from_iter([(mint, 2), (kp0.pubkey(), 1), (kp1.pubkey(), 1)])
        );
        assert_eq!(
            bundle_account_locker.account_locks().read_locks(),
            &HashMap::from_iter([(solana_system_interface::program::id(), 2)])
        );

        bundle_account_locker.unlock_bundle(&tx0, &bank).unwrap();

        assert_locks(&bundle_account_locker, [mint, kp1.pubkey()]);

        bundle_account_locker.unlock_bundle(&tx1, &bank).unwrap();

        assert!(
            bundle_account_locker
                .account_locks()
                .write_locks()
                .is_empty()
        );
        assert!(
            bundle_account_locker
                .account_locks()
                .read_locks()
                .is_empty()
        );
    }

    #[test]
    fn unlock_counts_the_accounts_it_frees() {
        let shared = Pubkey::new_unique();
        let other = Pubkey::new_unique();
        let mut locks = BundleAccountLocks::default();
        locks.lock_accounts([
            vec![(&shared, true), (&other, false)].into_iter(),
            vec![(&shared, true)].into_iter(),
        ]);
        assert!(locks.blocks(&shared, false), "a write lock blocks a read");
        assert!(locks.blocks(&other, true), "a read lock blocks a write");
        assert!(
            !locks.blocks(&other, false),
            "a read lock does not block a read"
        );
        // The first unlock only lowers the shared write count; the read lock goes.
        assert_eq!(
            locks.unlock_accounts([[(&shared, true), (&other, false)].into_iter()]),
            1
        );
        assert!(locks.blocks(&shared, true));
        assert!(!locks.blocks(&other, true));
        assert_eq!(locks.unlock_accounts([[(&shared, true)].into_iter()]), 1);
        assert!(!locks.blocks(&shared, true));
        // Unlocking what is not held frees nothing.
        assert_eq!(locks.unlock_accounts([[(&shared, true)].into_iter()]), 0);
    }

    #[test]
    fn release_generation_moves_on_the_last_unlock_only() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(2);
        let (bank, _) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let bundle_account_locker = BundleAccountLocker::default();
        let watch = bundle_account_locker.release_watch();
        let tx = scheduled_transfer(&bank, &genesis_config, &mint_keypair, &Pubkey::new_unique());

        // Two queued bundles lock the same accounts.
        bundle_account_locker.lock_bundle(&tx, &bank).unwrap();
        bundle_account_locker.lock_bundle(&tx, &bank).unwrap();
        assert_eq!(watch.generation(), 0, "locking never moves it");
        // The first unlock leaves every account held by the second bundle.
        bundle_account_locker.unlock_bundle(&tx, &bank).unwrap();
        assert_eq!(watch.generation(), 0, "a partial unlock frees nothing");
        assert!(
            bundle_account_locker
                .account_locks()
                .blocks(&mint_keypair.pubkey(), true)
        );
        // The last one frees them: one move per unlock, however many accounts it freed.
        bundle_account_locker.unlock_bundle(&tx, &bank).unwrap();
        assert_eq!(watch.generation(), 1);
        assert!(
            !bundle_account_locker
                .account_locks()
                .blocks(&mint_keypair.pubkey(), true)
        );
        // Clones of the locker (the bundle stage, BankingStage and tx-submit each hold one)
        // share the counter.
        let clone = bundle_account_locker.clone();
        clone.lock_bundle(&tx, &bank).unwrap();
        clone.unlock_bundle(&tx, &bank).unwrap();
        assert_eq!(watch.generation(), 2);
        assert_eq!(bundle_account_locker.release_watch().generation(), 2);
    }

    #[test]
    fn pending_tx_hashes_refcount_and_release_generation() {
        let locker = BundleAccountLocker::default();
        let watch = locker.release_watch();
        let h1 = Hash::new_unique();
        let h2 = Hash::new_unique();

        assert!(!locker.account_locks().contains_pending_tx(&h1));
        locker.track_pending_tx_hashes([&h1, &h2]);
        locker.track_pending_tx_hashes([&h1]);
        assert_eq!(
            watch.generation(),
            0,
            "tracking must not move release watch"
        );
        assert!(locker.account_locks().contains_pending_tx(&h1));
        assert!(locker.account_locks().contains_pending_tx(&h2));

        // First untrack of h1 lowers refcount 2 -> 1 without freeing it.
        locker.untrack_pending_tx_hashes([&h1]);
        assert_eq!(watch.generation(), 0);
        assert!(locker.account_locks().contains_pending_tx(&h1));

        // Second untrack removes h1 and advances generation once.
        locker.untrack_pending_tx_hashes([&h1]);
        assert_eq!(watch.generation(), 1);
        assert!(!locker.account_locks().contains_pending_tx(&h1));
        assert!(locker.account_locks().contains_pending_tx(&h2));

        // Untracking h2 frees it and advances generation again; redundant untrack is a no-op.
        locker.untrack_pending_tx_hashes([&h2]);
        assert_eq!(watch.generation(), 2);
        assert!(locker.account_locks().pending_tx_hashes().is_empty());
        locker.untrack_pending_tx_hashes([&h2]);
        assert_eq!(watch.generation(), 2);
    }

    #[test]
    fn unlock_bundle_and_untrack_pending_tx_hashes_advances_generation_once() {
        use solana_runtime_transaction::transaction_meta::TransactionMeta;
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(10_000);
        let (bank, _) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let locker = BundleAccountLocker::default();
        let watch = locker.release_watch();

        let tx = scheduled_transfer(&bank, &genesis_config, &mint_keypair, &Pubkey::new_unique());
        let tx_hash = *tx[0].message_hash();

        locker.track_pending_tx_hashes([&tx_hash]);
        locker.lock_bundle(&tx, &bank).unwrap();
        assert_eq!(watch.generation(), 0);

        locker
            .unlock_bundle_and_untrack_pending_tx_hashes(&tx, &bank, [&tx_hash])
            .unwrap();
        assert_eq!(
            watch.generation(),
            1,
            "atomic unlock + untrack must advance release watch once, not twice"
        );
        assert!(locker.account_locks().read_locks().is_empty());
        assert!(locker.account_locks().write_locks().is_empty());
        assert!(locker.account_locks().pending_tx_hashes().is_empty());
    }
}
