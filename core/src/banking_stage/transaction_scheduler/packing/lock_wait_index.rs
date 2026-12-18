use {
    super::super::transaction_priority_id::TransactionPriorityId,
    ahash::{AHashMap, AHashSet},
    solana_pubkey::Pubkey,
    std::collections::hash_map::Entry,
};

#[derive(Default)]
struct AccountWaiters {
    writers: AHashSet<TransactionPriorityId>,
    readers: AHashSet<TransactionPriorityId>,
}

/// A reverse index over parked lock waiters. The scheduler's parked-entry limit
/// and the transaction account limit bound its size. Removing a waiter also
/// removes all its memberships and drops any account bucket that becomes empty.
#[derive(Default)]
pub(super) struct LockWaitIndex {
    by_account: AHashMap<Pubkey, AccountWaiters>,
}

impl LockWaitIndex {
    pub(super) fn insert(
        &mut self,
        id: TransactionPriorityId,
        writes: &[Pubkey],
        reads: &[Pubkey],
    ) {
        for account in writes {
            self.by_account
                .entry(*account)
                .or_default()
                .writers
                .insert(id);
        }
        for account in reads {
            self.by_account
                .entry(*account)
                .or_default()
                .readers
                .insert(id);
        }
    }

    pub(super) fn remove(
        &mut self,
        id: TransactionPriorityId,
        writes: &[Pubkey],
        reads: &[Pubkey],
    ) {
        for (accounts, writable) in [(writes, true), (reads, false)] {
            for account in accounts {
                let Entry::Occupied(mut entry) = self.by_account.entry(*account) else {
                    continue;
                };
                let waiters = entry.get_mut();
                let matching = if writable {
                    &mut waiters.writers
                } else {
                    &mut waiters.readers
                };
                matching.remove(&id);
                // An account may keep one waiter after a burst. Release excess
                // capacity so past bursts on different accounts do not accumulate.
                let count = matching.len();
                if matching.capacity() > count.saturating_mul(4).max(16) {
                    matching.shrink_to(count.saturating_mul(2));
                }
                if waiters.writers.is_empty() && waiters.readers.is_empty() {
                    entry.remove();
                }
            }
        }
    }

    /// Adds possibly unblocked waiters to `out` and returns the number of waiter
    /// memberships visited. The caller still checks lock eligibility before admission.
    pub(super) fn matching(
        &self,
        writes: &[Pubkey],
        reads: &[Pubkey],
        out: &mut AHashSet<TransactionPriorityId>,
    ) -> usize {
        if self.by_account.is_empty() {
            return 0;
        }
        let mut visited = 0;
        let mut seen = AHashSet::new();
        // A batch can release the same account many times. Visit its bucket once
        // and process writes first because a write release also wakes readers.
        for (accounts, writable) in [(writes, true), (reads, false)] {
            for account in accounts {
                if let Some(waiters) = self.by_account.get(account)
                    && seen.insert(*account)
                {
                    visited += waiters.writers.len();
                    out.extend(waiters.writers.iter().copied());
                    if writable {
                        visited += waiters.readers.len();
                        out.extend(waiters.readers.iter().copied());
                    }
                }
            }
        }
        visited
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_releases_by_access_mode() {
        let account = Pubkey::new_unique();
        let other = Pubkey::new_unique();
        let writer = TransactionPriorityId::new(5, 0, 0);
        let reader = TransactionPriorityId::new(6, 1, 1);
        let unrelated = TransactionPriorityId::new(7, 2, 2);
        let mut index = LockWaitIndex::default();
        index.insert(writer, &[account], &[]);
        index.insert(reader, &[], &[account]);
        index.insert(unrelated, &[other], &[]);

        let mut matched = AHashSet::new();
        assert_eq!(index.matching(&[], &[account], &mut matched), 1);
        assert_eq!(matched, [writer].into_iter().collect::<AHashSet<_>>());
        matched.clear();
        assert_eq!(index.matching(&[account], &[], &mut matched), 2);
        assert_eq!(
            matched,
            [writer, reader].into_iter().collect::<AHashSet<_>>()
        );
    }

    #[test]
    fn visits_each_released_key_once_and_deduplicates_waiters() {
        let first = Pubkey::new_unique();
        let second = Pubkey::new_unique();
        let waiter = TransactionPriorityId::new(5, 0, 0);
        let mut index = LockWaitIndex::default();
        index.insert(waiter, &[second], &[first]);

        let mut matched = AHashSet::new();
        assert_eq!(
            index.matching(&[first, first], &[first, second, second], &mut matched),
            2,
        );
        assert_eq!(matched, [waiter].into_iter().collect::<AHashSet<_>>());
    }

    #[test]
    fn removing_a_waiter_preserves_a_new_arrival_with_the_same_slab_id() {
        let account = Pubkey::new_unique();
        let other = Pubkey::new_unique();
        let evicted = TransactionPriorityId::new(5, 0, 0);
        let replacement = TransactionPriorityId::new(5, 1, 0);
        let mut index = LockWaitIndex::default();
        index.insert(evicted, &[account], &[other]);
        index.insert(replacement, &[account], &[]);
        index.remove(evicted, &[account], &[other]);

        let mut matched = AHashSet::new();
        assert_eq!(index.matching(&[account, other], &[], &mut matched), 1);
        assert_eq!(matched, [replacement].into_iter().collect::<AHashSet<_>>());
        assert!(!index.by_account.contains_key(&other));
        index.remove(replacement, &[account], &[]);
        assert!(index.by_account.is_empty());
    }
}
