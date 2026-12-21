//! Candidate keys only. A matching version on *any* fork admits the key until
//! restart. A stale hit costs a bank read. Removing a key on a later write could
//! hide it from another fork, an earlier commitment, or an in-flight scan.
use {
    super::{AccountsDb, PopulateReadCache},
    crate::{
        accounts_scan::{ScanError, ScanGuard, ScanResult},
        ancestors::Ancestors,
        bank_id::BankId,
    },
    solana_account::{AccountSharedData, ReadableAccount},
    solana_pubkey::Pubkey,
    std::sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

#[derive(Debug, Clone)]
pub struct VaultProgramRule {
    pub program: Pubkey,
    pub data_size: Option<u64>,
    pub memcmp: Vec<(usize, Vec<u8>)>,
    /// Optional response restriction, e.g. only allow the 8-byte ALT slice.
    pub data_slice: Option<(usize, usize)>,
    /// Requires a query memcmp of exactly one pubkey here.
    pub partition_pubkey_offset: Option<usize>,
    /// May use the shared reserve when ordinary additions run out.
    pub protected: bool,
}

impl VaultProgramRule {
    fn matches(&self, data: &[u8]) -> bool {
        self.data_size.is_none_or(|size| data.len() as u64 == size)
            && self.memcmp.iter().all(|(offset, bytes)| {
                data.get(*offset..)
                    .is_some_and(|tail| tail.starts_with(bytes))
            })
    }
}

/// Each restore worker accumulates matches locally, without locking.
#[derive(Debug, Default)]
pub(super) struct SnapshotKeys {
    keys: ahash::HashMap<(usize, usize), Vec<Pubkey>>,
    rows: usize,
}

impl SnapshotKeys {
    pub(super) fn merge(&mut self, other: Self) {
        for (i, mut keys) in other.keys {
            self.keys.entry(i).or_default().append(&mut keys);
        }
    }
}

/// Pubkeys sort lexicographically. Keep a compact range directory sized
/// for about four keys per prefix, so random replay writes into a large
/// base usually need just the directory read and one short contiguous scan.
#[derive(Debug)]
struct Base {
    keys: Box<[Pubkey]>,
    offsets: Box<[u32]>,
    shift: u32,
}

impl Base {
    #[inline]
    fn prefix(key: &Pubkey, shift: u32) -> usize {
        let bytes = key.as_array();
        (u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) >> shift) as usize
    }

    fn from_sorted(keys: Vec<Pubkey>) -> Self {
        let mut offsets = Vec::new();
        let mut shift = 0;
        if keys.len() >= 8192 && u32::try_from(keys.len()).is_ok() {
            let bins = (keys.len() / 4).next_power_of_two().min(1 << 20);
            shift = 32 - bins.ilog2();
            offsets.resize(bins + 1, 0);
            for key in &keys {
                offsets[Self::prefix(key, shift) + 1] += 1;
            }
            for i in 1..offsets.len() {
                offsets[i] += offsets[i - 1];
            }
        }
        Self {
            keys: keys.into_boxed_slice(),
            offsets: offsets.into_boxed_slice(),
            shift,
        }
    }

    #[inline]
    fn contains(&self, key: &Pubkey) -> bool {
        let range = if self.offsets.is_empty() {
            &self.keys[..]
        } else {
            let i = Self::prefix(key, self.shift);
            &self.keys[self.offsets[i] as usize..self.offsets[i + 1] as usize]
        };
        if range.len() <= 8 {
            range.contains(key)
        } else {
            range.binary_search(key).is_ok()
        }
    }
}

// An append-only binary trie for keys first seen after restore. A published
// node never moves. Scans only use OnceLock::get, so a preempted RPC thread
// cannot hold a lock needed by replay. A new candidate allocates one node,
// without a hash-table resize or a copy of the other candidates.
#[derive(Debug)]
struct AddedKey {
    key: Pubkey,
    children: [Link; 2],
}

// A published None means this list failed admission. Never allocate an
// over-budget node, or charge a second writer racing to initialize this link.
type Link = OnceLock<Option<Box<AddedKey>>>;
const NODE_BYTES: usize = size_of::<AddedKey>().next_power_of_two();
const ADDITION_BYTES: usize = 1 << 30;
const RESERVED_BYTES: usize = 16 << 20;
// Independent restore guards. Allow duplicate versions before deduplication
// (about the former aggregate allowance) and bound the packed key payload.
const RESTORE_ROWS: usize = 80 * 1024 * 1024;
const BASE_KEYS: usize = (1 << 30) / size_of::<Pubkey>();

// Distribute the shared quota across cache lines. A busy shard spills
// into the next, so skew never strands space. Only new keys claim a slot.
const STRIPES: usize = 64;
#[derive(Debug)]
#[repr(align(128))]
struct Credits(AtomicUsize);

impl Credits {
    fn take(&self) -> bool {
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok()
    }
}

#[derive(Debug)]
struct Additions {
    limit: usize,
    reserve: usize,
    general: Box<[Credits; STRIPES]>,
    protected: Credits,
}

impl Additions {
    fn new(limit: usize, reserve: usize) -> Self {
        let slots = (limit - reserve) / NODE_BYTES;
        Self {
            limit,
            reserve,
            general: Box::new(std::array::from_fn(|i| {
                Credits(AtomicUsize::new(
                    slots / STRIPES + usize::from(i < slots % STRIPES),
                ))
            })),
            protected: Credits(AtomicUsize::new(reserve / NODE_BYTES)),
        }
    }

    #[inline]
    fn admit(&self, protected: bool) -> bool {
        // Keep a writer on one cache line until its stripe runs out.
        // This is only a starting point. No thread holds unused credits.
        thread_local! {
            static PREFERRED: std::cell::Cell<usize> = {
                static NEXT: AtomicUsize = AtomicUsize::new(0);
                std::cell::Cell::new(NEXT.fetch_add(1, Ordering::Relaxed) % STRIPES)
            };
        }
        let start = PREFERRED.get();
        if self.general[start].take() {
            return true;
        }
        for i in 1..STRIPES {
            let stripe = (start + i) % STRIPES;
            if self.general[stripe].take() {
                PREFERRED.set(stripe);
                return true;
            }
        }
        protected && self.protected.take()
    }

    fn used(&self) -> usize {
        let free = self
            .general
            .iter()
            .map(|s| s.0.load(Ordering::Relaxed))
            .sum::<usize>()
            + self.protected.0.load(Ordering::Relaxed);
        self.limit - free * NODE_BYTES
    }
}

pub struct VaultProgramIndexStatus<'a> {
    pub instance: &'a str,
    pub budget_bytes: usize,
    pub reserve_bytes: usize,
    pub used_bytes: usize,
    pub rules: Vec<VaultProgramRuleStatus<'a>>,
}

pub struct VaultProgramRuleStatus<'a> {
    pub rule: &'a VaultProgramRule,
    pub restored_keys: usize,
    pub added_keys: usize,
    pub estimated_bytes: usize,
    pub complete: bool,
}

// Group by a bounded hash of all 32 bytes. Collisions cost extra reads,
// never lost keys. Give WSOL its own bucket to keep common keys
// out of scans for unrelated mints.
const PARTITIONS: usize = 1 << 16;
const WSOL: Pubkey = solana_pubkey::pubkey!("So11111111111111111111111111111111111111112");

#[derive(Debug, Default)]
struct Bucket {
    base: OnceLock<Base>,
    count: AtomicUsize,
}

#[derive(Debug)]
#[repr(align(128))]
struct Candidates {
    rule: VaultProgramRule,
    buckets: Box<[Bucket]>,
    hash: ahash::RandomState,
    restored: OnceLock<usize>,
    added: Box<[Link]>,
    count: AtomicUsize,
    incomplete: AtomicBool,
}

impl Candidates {
    fn new(rule: VaultProgramRule) -> Self {
        let n = if rule.partition_pubkey_offset.is_some() {
            PARTITIONS
        } else {
            1
        };
        Self {
            rule,
            buckets: (0..n).map(|_| Bucket::default()).collect(),
            hash: ahash::RandomState::new(),
            restored: OnceLock::new(),
            added: (0..(n + 255)).map(|_| OnceLock::new()).collect(),
            count: AtomicUsize::new(0),
            incomplete: AtomicBool::new(false),
        }
    }

    #[inline]
    fn partition(&self, mint: &[u8; 32]) -> usize {
        if mint == WSOL.as_array() {
            0
        } else {
            1 + self.hash.hash_one(mint) as usize % (PARTITIONS - 1)
        }
    }

    fn query_bucket(&self, mint_at: impl Fn(usize) -> Option<Pubkey>) -> ScanResult<usize> {
        match self.rule.partition_pubkey_offset {
            None => Ok(0),
            Some(offset) => mint_at(offset)
                .map(|mint| self.partition(mint.as_array()))
                .ok_or_else(|| {
                    ScanError::Aborted("Vault partition requires a full pubkey filter".into())
                }),
        }
    }

    fn fail(&self, cause: &'static str) {
        if !self.incomplete.swap(true, Ordering::AcqRel) {
            log::error!(
                "Vault program index incomplete for {} ({cause}). Disabling scans for this rule",
                self.rule.program
            );
        }
    }

    fn add(&self, bucket: usize, key: &Pubkey, budget: &Additions) {
        let group = &self.buckets[bucket];
        if self.incomplete.load(Ordering::Acquire)
            || group.base.get().is_some_and(|base| base.contains(key))
        {
            return;
        }
        // Shard the unpartitioned and dominant SOL lists on the first key
        // byte. The other mint buckets use all 256 bits in a single tree.
        let bytes = key.as_ref();
        let (root, start) = if bucket != 0 {
            (255 + bucket, 0)
        } else {
            (usize::from(bytes[0]), 8)
        };
        let mut link = &self.added[root];
        for bit in start..=bytes.len() * 8 {
            let Some(node) = link.get_or_init(|| {
                if !budget.admit(self.rule.protected) {
                    self.fail("shared additions budget exhausted");
                    return None;
                }
                self.count.fetch_add(1, Ordering::Relaxed);
                if self.buckets.len() > 1 {
                    group.count.fetch_add(1, Ordering::Relaxed);
                }
                Some(Box::new(AddedKey {
                    key: *key,
                    children: Default::default(),
                }))
            }) else {
                return;
            };
            if node.key == *key {
                return;
            }
            let Some(byte) = bytes.get(bit / 8) else {
                break;
            };
            link = &node.children[usize::from((byte >> (bit % 8)) & 1)];
        }
        // Never lose a key silently even if the traversal invariant changes.
        self.fail("invalid trie path");
    }

    fn visit(
        &self,
        bucket: usize,
        sorted: bool,
        mut checkpoint: impl FnMut() -> ScanResult<()>,
        mut visit: impl FnMut(&Pubkey) -> ScanResult<()>,
    ) -> ScanResult<()> {
        let ensure_complete = || {
            if self.incomplete.load(Ordering::Acquire) {
                Err(ScanError::Aborted("Vault program index incomplete".into()))
            } else {
                Ok(())
            }
        };
        ensure_complete()?;
        checkpoint()?;
        // Each key visible in a frozen bank was published before freeze,
        // along with every ancestor in the trie. Newer writes can only add
        // candidates, which are rechecked against that same bank.
        let group = &self.buckets[bucket];
        let base = group.base.get().map_or(&[][..], |base| &base.keys[..]);
        let mut base = base.iter().peekable();
        let mut visited = 0usize;
        let mut emit = |key: &Pubkey, checkpoint: &mut dyn FnMut() -> ScanResult<()>| {
            // Check even if the key no longer exists or changed owner.
            if visited.is_multiple_of(256) {
                ensure_complete()?;
                checkpoint()?;
            }
            visited += 1;
            visit(key)
        };
        if !sorted {
            for key in base.by_ref() {
                emit(key, &mut checkpoint)?;
            }
        }

        // Roots of the SOL and unpartitioned buckets are already ordered by
        // first byte. Other buckets have just one root. Merge each root into
        // the sorted base independently so scratch tracks only the largest root.
        let roots = if bucket != 0 {
            &self.added[255 + bucket..=255 + bucket]
        } else {
            &self.added[..256]
        };
        let mut pending = Vec::new();
        let mut added = Vec::new();
        let mut runs = Vec::new();
        for root in roots {
            let Some(Some(root)) = root.get() else {
                continue;
            };
            pending.push(root.as_ref());
            while let Some(node) = pending.pop() {
                if sorted {
                    // Even a single skewed root can grow to the shared budget.
                    // Cap each buffer and uninterrupted sort at 1 MiB of
                    // pubkeys. Recheck pressure between full runs.
                    if added.len() == 32_768 {
                        added.sort_unstable();
                        runs.push(std::mem::take(&mut added));
                        ensure_complete()?;
                        checkpoint()?;
                    }
                    added.push(node.key);
                    if added.len().is_multiple_of(4096) {
                        ensure_complete()?;
                        checkpoint()?;
                    }
                } else {
                    emit(&node.key, &mut checkpoint)?;
                }
                pending.extend(
                    node.children
                        .iter()
                        .filter_map(|link| link.get()?.as_deref()),
                );
            }
            if !sorted {
                continue;
            }

            added.sort_unstable();
            let mut merge = |key: &Pubkey| {
                while let Some(earlier) = base.next_if(|earlier| *earlier < key) {
                    emit(earlier, &mut checkpoint)?;
                }
                emit(key, &mut checkpoint)
            };
            if runs.is_empty() {
                added.iter().try_for_each(&mut merge)?;
            } else {
                use itertools::Itertools;
                runs.iter()
                    .chain(std::iter::once(&added))
                    .kmerge()
                    .try_for_each(merge)?;
                runs.clear();
            }
            added.clear();
        }
        for key in base {
            emit(key, &mut checkpoint)?;
        }
        ensure_complete()
    }
}

#[derive(Debug)]
pub(super) struct VaultProgramIndex {
    by_owner: ahash::HashMap<Pubkey, Vec<usize>>,
    lists: Vec<Candidates>,
    budget: Additions,
    restore_rows: AtomicUsize,
    instance: String,
}

impl VaultProgramIndex {
    pub(super) fn new(rules: Vec<VaultProgramRule>) -> Option<Box<Self>> {
        if rules.is_empty() {
            return None;
        }
        let mut by_owner = ahash::HashMap::<Pubkey, Vec<usize>>::default();
        for (i, rule) in rules.iter().enumerate() {
            by_owner.entry(rule.program).or_default().push(i);
        }
        Some(Box::new(Self {
            by_owner,
            lists: rules.into_iter().map(Candidates::new).collect(),
            budget: Additions::new(ADDITION_BYTES, RESERVED_BYTES),
            restore_rows: AtomicUsize::new(0),
            instance: format!(
                "{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            ),
        }))
    }

    #[inline]
    fn matching(&self, account: &impl ReadableAccount, mut accept: impl FnMut(usize, usize)) {
        if let Some(ids) = self.by_owner.get(account.owner()) {
            if account.lamports() == 0 {
                return;
            }
            for &i in ids {
                let list = &self.lists[i];
                let data = account.data();
                if !list.rule.matches(data) {
                    continue;
                }
                let bucket = if let Some(offset) = list.rule.partition_pubkey_offset {
                    // A shorter account cannot satisfy a full 32-byte memcmp.
                    let Some(mint) = data.get(offset..).and_then(|d| d.first_chunk::<32>()) else {
                        continue;
                    };
                    list.partition(mint)
                } else {
                    0
                };
                accept(i, bucket);
            }
        }
    }

    pub(super) fn record_snapshot(
        &self,
        keys: &mut SnapshotKeys,
        key: &Pubkey,
        account: &impl ReadableAccount,
    ) {
        self.matching(account, |i, bucket| {
            let list = &self.lists[i];
            if list.incomplete.load(Ordering::Relaxed) {
                return;
            }
            // Charge in complete blocks, with <1024 extra rows per worker.
            keys.rows += 1;
            if keys.rows.is_multiple_of(1024)
                && self.restore_rows.fetch_add(1024, Ordering::Relaxed) >= RESTORE_ROWS
            {
                list.fail("duplicate-inclusive restore row limit");
                return;
            }
            keys.keys.entry((i, bucket)).or_default().push(*key);
        });
    }

    pub(super) fn finish_snapshot(&self, snapshot: SnapshotKeys, truncated: bool) {
        // Restores run before replay. Do not retain duplicate versions or
        // unbounded spare capacity in the immutable base.
        for list in &self.lists {
            if truncated || list.count.load(Ordering::Relaxed) != 0 {
                list.fail("truncated restore or preexisting writes");
            }
        }
        let mut remaining = BASE_KEYS;
        for ((i, bucket), mut keys) in snapshot.keys {
            let list = &self.lists[i];
            if list.incomplete.load(Ordering::Acquire) {
                continue;
            }
            keys.sort_unstable();
            keys.dedup();
            let group = &list.buckets[bucket];
            let n = keys.len();
            if n > remaining || group.base.set(Base::from_sorted(keys)).is_err() {
                list.fail("restore key budget or duplicate base");
                continue;
            }
            remaining -= n;
            list.count.fetch_add(n, Ordering::Relaxed);
            if list.buckets.len() > 1 {
                group.count.store(n, Ordering::Relaxed);
            }
        }
        for (i, list) in self.lists.iter().enumerate() {
            if list
                .restored
                .set(list.count.load(Ordering::Relaxed))
                .is_err()
            {
                list.fail("repeated snapshot restore");
            }
            log::info!(
                "Vault program index rule {i} owner={} candidates={} complete={}",
                list.rule.program,
                list.count.load(Ordering::Relaxed),
                !list.incomplete.load(Ordering::Acquire),
            );
        }
    }

    #[inline]
    pub(super) fn record_write(&self, key: &Pubkey, account: &impl ReadableAccount) {
        self.matching(account, |i, bucket| {
            self.lists[i].add(bucket, key, &self.budget)
        });
    }

    fn status(&self) -> VaultProgramIndexStatus<'_> {
        // O(rules), independent of candidate and partition counts. Concurrent
        // admissions can make usage slightly newer than individual samples.
        let rules = self
            .lists
            .iter()
            .map(|list| {
                let restored_keys = list.restored.get().copied().unwrap_or_default();
                let added_keys = list
                    .count
                    .load(Ordering::Relaxed)
                    .saturating_sub(restored_keys);
                VaultProgramRuleStatus {
                    rule: &list.rule,
                    restored_keys,
                    added_keys,
                    estimated_bytes: restored_keys * size_of::<Pubkey>() + added_keys * NODE_BYTES,
                    complete: !list.incomplete.load(Ordering::Acquire),
                }
            })
            .collect();
        VaultProgramIndexStatus {
            instance: &self.instance,
            budget_bytes: self.budget.limit,
            reserve_bytes: self.budget.reserve,
            used_bytes: self.budget.used(),
            rules,
        }
    }

    fn select(
        &self,
        program: &Pubkey,
        covers: impl Fn(&VaultProgramRule) -> bool,
    ) -> Option<&Candidates> {
        self.by_owner
            .get(program)?
            .iter()
            .map(|&i| &self.lists[i])
            .filter(|list| covers(&list.rule) && !list.incomplete.load(Ordering::Acquire))
            .min_by_key(|list| list.count.load(Ordering::Relaxed))
    }
}

impl AccountsDb {
    fn vault_candidates(
        &self,
        program: &Pubkey,
        covers: impl Fn(&VaultProgramRule) -> bool,
    ) -> ScanResult<&Candidates> {
        self.vault_program_index
            .as_ref()
            .and_then(|index| index.select(program, covers))
            .ok_or_else(|| {
                ScanError::Aborted("No complete Vault program index covers this query".into())
            })
    }

    /// Includes incomplete lists, even when they are ineligible for scans.
    pub fn vault_program_index_status(&self) -> Option<VaultProgramIndexStatus<'_>> {
        self.vault_program_index
            .as_ref()
            .map(|index| index.status())
    }

    /// Metadata only. Check rule readiness without acquiring a bank scan or loading keys.
    pub fn has_vault_program_rule(
        &self,
        program: &Pubkey,
        matches: impl Fn(&VaultProgramRule) -> bool,
    ) -> bool {
        self.vault_candidates(program, matches).is_ok()
    }

    /// Admission hint only. The scan always selects and verifies coverage again.
    pub fn vault_program_candidate_count(
        &self,
        program: &Pubkey,
        covers: impl Fn(&VaultProgramRule) -> bool,
        mint_at: impl Fn(usize) -> Option<Pubkey>,
    ) -> ScanResult<usize> {
        let list = self.vault_candidates(program, covers)?;
        let bucket = list.query_bucket(mint_at)?;
        // An unpartitioned rule needs only the list counter. Avoid a
        // redundant atomic increment on every new replay membership.
        let count = if list.buckets.len() == 1 {
            &list.count
        } else {
            &list.buckets[bucket].count
        };
        Ok(count.load(Ordering::Relaxed))
    }

    /// The caller must select a frozen bank and recheck all query predicates.
    /// The coverage predicate proves every requested match is a candidate.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_vault_program_accounts(
        &self,
        ancestors: &Ancestors,
        bank_id: BankId,
        program: &Pubkey,
        covers: impl Fn(&VaultProgramRule) -> bool,
        mint_at: impl Fn(usize) -> Option<Pubkey>,
        sorted: bool,
        checkpoint: impl FnMut() -> ScanResult<()>,
        mut visit: impl FnMut(&Pubkey, &AccountSharedData) -> ScanResult<()>,
    ) -> ScanResult<()> {
        let list = self.vault_candidates(program, covers)?;
        let removed = || ScanError::SlotRemoved {
            slot: ancestors.max_slot(),
            bank_id,
        };
        let mut guard = ScanGuard::try_new(&self.scan_tracker, bank_id, || self.max_root())
            .ok_or_else(removed)?;
        if !guard.should_use_ancestors(ancestors) {
            return Err(ScanError::Aborted(
                "Vault scan bank no longer descends from the current root".into(),
            ));
        }
        list.visit(list.query_bucket(mint_at)?, sorted, checkpoint, |key| {
            if guard.is_bank_removed() {
                return Err(removed());
            }
            if let Some((account, _)) = self.do_load_with_index_cache::<false>(
                ancestors,
                key,
                PopulateReadCache::False,
                Some(|lamports, owner: &Pubkey, len: usize| {
                    lamports != 0
                        && owner == program
                        && list.rule.data_size.is_none_or(|size| size == len as u64)
                }),
            ) {
                visit(key, &account)?;
            }
            Ok(())
        })?;
        if guard.was_scan_corrupted() {
            return Err(removed());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::accounts_db::{ACCOUNTS_DB_CONFIG_FOR_TESTING, AccountsDbConfig},
        std::sync::Arc,
    };

    #[test]
    fn vault_program_partition_restore_changes_forks_and_overflow() {
        let owner = Pubkey::new_unique();
        let other = Pubkey::new_unique();
        let rule = VaultProgramRule {
            program: owner,
            data_size: None,
            memcmp: vec![(0, vec![7])],
            partition_pubkey_offset: Some(75),
            data_slice: None,
            protected: false,
        };
        let mut index = VaultProgramIndex::new(vec![rule]).unwrap();
        index.budget = budget(1, 0);
        let list = &index.lists[0];
        let first = Pubkey::new_unique();
        let second = Pubkey::new_unique();
        let pool = |mint: Pubkey| {
            let mut data = vec![7; 75];
            data.extend_from_slice(mint.as_ref());
            solana_account::Account {
                lamports: 1,
                data,
                owner,
                ..Default::default()
            }
        };
        let mut a = SnapshotKeys::default();
        let mut b = SnapshotKeys::default();
        let mut short = pool(WSOL);
        short.data.pop();
        index.record_snapshot(&mut a, &Pubkey::new_unique(), &short);
        index.record_snapshot(&mut a, &first, &pool(WSOL));
        index.record_snapshot(&mut b, &first, &pool(WSOL));
        index.record_snapshot(&mut b, &second, &pool(other));
        a.merge(b);
        index.finish_snapshot(a, false);
        assert!(list.query_bucket(|_| None).is_err());
        let keys = |mint| {
            let bucket = list.query_bucket(|at| (at == 75).then_some(mint)).unwrap();
            let mut got = Vec::new();
            list.visit(
                bucket,
                true,
                || Ok(()),
                |key| {
                    got.push(*key);
                    Ok(())
                },
            )
            .unwrap();
            got
        };
        assert_eq!(keys(WSOL), [first]);
        assert_eq!(keys(other), [second]);
        // Either fork's mint can be visible at a requested commitment.
        for _ in 0..3 {
            index.record_write(&first, &pool(other));
            index.record_write(&first, &pool(WSOL));
        }
        assert_eq!(keys(WSOL), [first]);
        let mut both = [first, second];
        both.sort_unstable();
        assert_eq!(keys(other), both);
        assert_eq!(list.count.load(Ordering::Relaxed), 3);
        assert_eq!(index.status().used_bytes, NODE_BYTES);
        assert_eq!(index.status().rules[0].restored_keys, 2);
        assert_eq!(list.buckets[0].count.load(Ordering::Relaxed), 1);
        assert_eq!(
            list.buckets[list.partition(other.as_array())]
                .count
                .load(Ordering::Relaxed),
            2
        );
        index.record_write(&second, &pool(WSOL));
        assert!(index.select(&owner, |_| true).is_none());
    }

    fn budget(nodes: usize, reserved: usize) -> Additions {
        Additions::new(nodes * NODE_BYTES, reserved * NODE_BYTES)
    }

    fn test_db(owner: Pubkey, additions: usize) -> AccountsDb {
        let mut db = AccountsDb::new_for_tests_with_config(
            Vec::new(),
            AccountsDbConfig {
                vault_program_accounts: vec![VaultProgramRule {
                    program: owner,
                    data_size: Some(4),
                    memcmp: vec![],
                    partition_pubkey_offset: None,
                    data_slice: None,
                    protected: false,
                }],
                ..ACCOUNTS_DB_CONFIG_FOR_TESTING
            },
        );
        db.vault_program_index.as_mut().unwrap().budget = budget(additions, 0);
        db
    }

    fn scan(db: &AccountsDb, owner: Pubkey, slots: Vec<u64>) -> ScanResult<Vec<Pubkey>> {
        let bank_id = BankId::new(*slots.last().unwrap());
        let mut keys = Vec::new();
        db.scan_vault_program_accounts(
            &Ancestors::from(slots),
            bank_id,
            &owner,
            |_| true,
            |_| None,
            true,
            || Ok(()),
            |key, account| {
                assert_ne!(account.lamports(), 0);
                assert_eq!(account.owner(), &owner);
                if account.data().len() == 4 {
                    keys.push(*key);
                }
                Ok(())
            },
        )?;
        keys.sort_unstable();
        Ok(keys)
    }

    #[test]
    fn vault_program_snapshot_and_replay_across_forks() {
        let owner = Pubkey::new_unique();
        let db = test_db(owner, 100);
        let a = Pubkey::new_unique();
        let b = Pubkey::new_unique();
        let live = AccountSharedData::new(1, 4, &owner);
        let closed = AccountSharedData::new(0, 0, &Pubkey::default());
        let different = AccountSharedData::new(1, 3, &owner);
        let reassigned = AccountSharedData::new(1, 4, &Pubkey::new_unique());
        for slot in [0, 1] {
            let store = db.create_store(slot, 1000);
            store
                .write_accounts(&(slot, &[(&a, &live), (&b, &different)][..]))
                .unwrap();
            db.storage.insert(Arc::new(store));
        }
        db.generate_index(None, false, &[]);
        assert_eq!(scan(&db, owner, vec![0, 1]).unwrap(), vec![a]);
        db.store_for_tests((2, &[(&a, &closed), (&b, &live)][..]));
        db.store_for_tests((3, &[(&a, &reassigned)][..]));
        assert_eq!(scan(&db, owner, vec![0, 1, 2]).unwrap(), vec![b]);
        assert!(scan(&db, owner, vec![0, 1, 3]).unwrap().is_empty());
        assert_eq!(scan(&db, owner, vec![0, 1]).unwrap(), vec![a]);
        db.store_for_tests((4, &[(&a, &live), (&b, &different)][..]));
        assert_eq!(scan(&db, owner, vec![0, 1, 2, 4]).unwrap(), vec![a]);
        db.scan_tracker.mark_banks_removed([BankId::new(3)]);
        assert!(matches!(
            scan(&db, owner, vec![0, 1, 3]),
            Err(ScanError::SlotRemoved { .. })
        ));
    }

    #[test]
    fn vault_program_partitioned_restore_and_forked_replay_with_collisions() {
        let program = Pubkey::new_unique();
        let db = AccountsDb::new_for_tests_with_config(
            Vec::new(),
            AccountsDbConfig {
                vault_program_accounts: vec![VaultProgramRule {
                    program,
                    data_size: None,
                    memcmp: vec![(0, vec![42])],
                    partition_pubkey_offset: Some(75),
                    data_slice: None,
                    protected: false,
                }],
                ..ACCOUNTS_DB_CONFIG_FOR_TESTING
            },
        );
        let list = &db.vault_program_index.as_ref().unwrap().lists[0];
        let mut seen = ahash::HashMap::default();
        let (x, y) = (0..PARTITIONS)
            .find_map(|_| {
                let mint = Pubkey::new_unique();
                let bucket = list.partition(mint.as_array());
                assert_ne!(bucket, 0);
                seen.insert(bucket, mint).map(|previous| (previous, mint))
            })
            .expect("more mints than non-SOL buckets");
        let account = |mint: Pubkey| {
            let mut data = vec![42; 75];
            data.extend_from_slice(mint.as_ref());
            AccountSharedData::from(solana_account::Account {
                lamports: 1,
                owner: program,
                data,
                ..Default::default()
            })
        };
        let (a, b, c) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let store = db.create_store(0, 4096);
        store
            .write_accounts(&(0, &[(&a, &account(x)), (&b, &account(y))][..]))
            .unwrap();
        db.storage.insert(Arc::new(store));
        db.generate_index(None, false, &[]);
        let scan = |slots: Vec<u64>, mint: Pubkey| {
            let mut hits = vec![];
            let id = BankId::new(*slots.last().unwrap());
            db.scan_vault_program_accounts(
                &Ancestors::from(slots),
                id,
                &program,
                |_| true,
                |at| (at == 75).then_some(mint),
                true,
                || Ok(()),
                |key, account| {
                    if account.data()[75..107] == mint.to_bytes() {
                        hits.push(*key);
                    }
                    Ok(())
                },
            )
            .unwrap();
            hits
        };
        assert_eq!(scan(vec![0], x), [a]);
        assert_eq!(scan(vec![0], y), [b]);
        let closed = AccountSharedData::new(0, 0, &Pubkey::default());
        db.store_for_tests((
            1,
            &[(&a, &account(WSOL)), (&b, &closed), (&c, &account(x))][..],
        ));
        db.store_for_tests((2, &[(&a, &account(y)), (&b, &account(WSOL))][..]));
        assert_eq!(scan(vec![0, 1], WSOL), [a]);
        assert_eq!(scan(vec![0, 2], WSOL), [b]);
        assert_eq!(scan(vec![0, 1], x), [c]);
        assert!(scan(vec![0, 1], y).is_empty());
        assert_eq!(scan(vec![0, 2], y), [a]);
        assert!(scan(vec![0, 2], x).is_empty());
        assert_eq!(scan(vec![0], x), [a]);
        assert!(scan(vec![0], WSOL).is_empty());
    }

    #[test]
    fn vault_program_large_base_prefix_boundaries_and_duplicate_writes() {
        let owner = Pubkey::new_unique();
        let db = test_db(owner, 16384);
        let index = db.vault_program_index.as_ref().unwrap();
        let live = AccountSharedData::new(1, 4, &owner);
        let mut snapshot = SnapshotKeys::default();
        let mut expected = Vec::new();
        for n in (0..=u16::MAX).rev().filter(|n| n % 5 == 0) {
            let mut bytes = [0; 32];
            bytes[..2].copy_from_slice(&n.to_be_bytes());
            let key = Pubkey::new_from_array(bytes);
            index.record_snapshot(&mut snapshot, &key, &live);
            expected.push(key);
        }
        index.finish_snapshot(snapshot, false);
        for key in &expected {
            index.record_write(key, &live);
        }
        let list = &index.lists[0];
        let mut got = Vec::new();
        list.visit(
            0,
            true,
            || Ok(()),
            |key| {
                got.push(*key);
                Ok(())
            },
        )
        .unwrap();
        expected.reverse();
        assert_eq!(got, expected);
    }

    #[test]
    fn vault_program_shared_budget_has_no_stranded_or_double_spent_credits() {
        assert_eq!(NODE_BYTES, 64);
        assert_eq!(ADDITION_BYTES, 1_073_741_824);
        let budget = budget(2051, 23);
        // Fewer workers than stripes. They have to spill into the unused
        // stripes and race for the very last credit.
        let barrier = std::sync::Barrier::new(8);
        let accepted: usize = std::thread::scope(|scope| {
            let jobs: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        (0..2051).take_while(|_| budget.admit(false)).count()
                    })
                })
                .collect();
            jobs.into_iter().map(|j| j.join().unwrap()).sum()
        });
        assert_eq!(accepted, 2028);
        assert_eq!(budget.used(), 2028 * NODE_BYTES);
        for _ in 0..23 {
            assert!(budget.admit(true));
        }
        assert!(!budget.admit(true));
        assert_eq!(budget.used(), budget.limit);
    }

    #[test]
    fn vault_program_shared_across_owners_and_restore_guard_is_separate() {
        let owner = Pubkey::new_unique();
        let second = Pubkey::new_unique();
        let rule = |program| VaultProgramRule {
            program,
            data_size: None,
            memcmp: Vec::new(),
            partition_pubkey_offset: None,
            data_slice: None,
            protected: false,
        };
        let mut index = VaultProgramIndex::new(vec![rule(owner), rule(second)]).unwrap();
        index.budget = budget(3, 0);
        let a = AccountSharedData::new(1, 4, &owner);
        let b = AccountSharedData::new(1, 4, &second);
        let mut snapshot = SnapshotKeys::default();
        for _ in 0..100 {
            index.record_snapshot(&mut snapshot, &Pubkey::new_unique(), &a);
        }
        index.finish_snapshot(snapshot, false);
        assert_eq!(index.status().used_bytes, 0);
        let key = Pubkey::new_unique();
        index.record_write(&key, &a);
        index.record_write(&key, &b);
        index.record_write(&Pubkey::new_unique(), &a);
        index.record_write(&key, &a);
        assert!(index.status().rules.iter().all(|r| r.complete));
        index.record_write(&Pubkey::new_unique(), &b);
        let status = index.status();
        assert_eq!(status.used_bytes, 3 * NODE_BYTES);
        assert!(status.rules[0].complete);
        assert_eq!(status.rules[0].estimated_bytes, 100 * 32 + 2 * NODE_BYTES);
        assert!(!status.rules[1].complete);
        assert!(index.select(&owner, |_| true).is_some());
        assert!(index.select(&second, |_| true).is_none());
    }

    #[test]
    fn vault_program_restore_overflow_never_returns_a_subset() {
        let owner = Pubkey::new_unique();
        let db = test_db(owner, 10);
        let index = db.vault_program_index.as_ref().unwrap();
        index.restore_rows.store(RESTORE_ROWS, Ordering::Relaxed);
        let mut snapshot = SnapshotKeys::default();
        let live = AccountSharedData::new(1, 4, &owner);
        for _ in 0..1024 {
            index.record_snapshot(&mut snapshot, &Pubkey::new_unique(), &live);
        }
        index.finish_snapshot(snapshot, false);
        assert!(scan(&db, owner, vec![0]).is_err());
        let status = db.vault_program_index_status().unwrap();
        assert_eq!(status.used_bytes, 0);
        assert!(!status.rules[0].complete);
    }

    #[test]
    fn vault_program_truncated_restore_is_not_an_empty_success() {
        let owner = Pubkey::new_unique();
        let db = test_db(owner, 10);
        db.vault_program_index
            .as_ref()
            .unwrap()
            .finish_snapshot(SnapshotKeys::default(), true);
        assert!(scan(&db, owner, vec![0]).is_err());
    }

    #[test]
    fn vault_program_inflight_overflow_rejects_the_whole_scan() {
        let owner = Pubkey::new_unique();
        let db = test_db(owner, 0);
        let index = db.vault_program_index.as_ref().unwrap();
        let live = AccountSharedData::new(1, 4, &owner);
        let mut snapshot = SnapshotKeys::default();
        index.record_snapshot(&mut snapshot, &Pubkey::new_unique(), &live);
        index.finish_snapshot(snapshot, false);
        let selected = index.select(&owner, |_| true).unwrap();
        let result = selected.visit(
            0,
            true,
            || Ok(()),
            |_| {
                index.record_write(&Pubkey::new_unique(), &live);
                Ok(())
            },
        );
        assert!(matches!(result, Err(ScanError::Aborted(_))));
        assert!(index.select(&owner, |_| true).is_none());
    }

    #[test]
    fn vault_program_matching_rules_are_independent() {
        let owner = Pubkey::new_unique();
        let mut rule = VaultProgramRule {
            program: owner,
            data_size: None,
            memcmp: Vec::new(),
            partition_pubkey_offset: None,
            data_slice: Some((4, 8)),
            protected: false,
        };
        let all = rule.clone();
        rule.memcmp = vec![(22, vec![42; 32])];
        rule.data_slice = None;
        rule.protected = true;
        let mut index = VaultProgramIndex::new(vec![all, rule]).unwrap();
        index.budget = budget(2, 1);
        let mut snapshot = SnapshotKeys::default();
        let other = AccountSharedData::new(1, 64, &owner);
        let mut payer = solana_account::Account::from(other.clone());
        payer.data[22..54].fill(42);
        let key = Pubkey::new_unique();
        index.record_snapshot(&mut snapshot, &key, &other);
        index.record_snapshot(&mut snapshot, &Pubkey::new_unique(), &other);
        index.finish_snapshot(snapshot, false);
        // Becoming a payer table must add a key even if a broader rule already has it.
        index.record_write(&key, &payer);
        index.record_write(&key, &other);
        let narrow = index.select(&owner, |_| true).unwrap();
        assert_eq!(narrow.rule.data_slice, None);
        let mut keys = Vec::new();
        narrow
            .visit(
                0,
                true,
                || Ok(()),
                |key| {
                    keys.push(*key);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(keys, vec![key]);
        // An overflow of the global list must not disable payer lookups.
        index.record_write(&Pubkey::new_unique(), &other);
        assert!(index.select(&owner, |r| r.data_slice.is_some()).is_none());
        assert!(index.select(&owner, |r| r.data_slice.is_none()).is_some());
        // The rejected bulk insertion spent nothing. The payer still has room.
        index.record_write(&Pubkey::new_unique(), &payer);
        let status = index.status();
        assert_eq!(status.used_bytes, 2 * NODE_BYTES);
        assert_eq!(status.rules[0].restored_keys, 2);
        assert_eq!(status.rules[0].added_keys, 0);
        assert!(!status.rules[0].complete);
        assert_eq!(status.rules[1].added_keys, 2);
        assert!(status.rules[1].complete);
        index.record_write(&Pubkey::new_unique(), &payer);
        assert!(!index.status().rules[1].complete);
        assert_eq!(index.status().used_bytes, 2 * NODE_BYTES);
    }

    #[test]
    fn vault_program_concurrent_growth_preserves_all_frozen_candidates() {
        let owner = Pubkey::new_unique();
        let db = test_db(owner, 4096);
        let index = db.vault_program_index.as_ref().unwrap();
        let account = AccountSharedData::new(1, 4, &owner);
        let mut keys: Vec<_> = (0..12_288u32)
            .map(|i| {
                let mut key = [0; 32];
                key[..4].copy_from_slice(&i.wrapping_mul(2654435761).to_le_bytes());
                Pubkey::new_from_array(key)
            })
            .collect();
        let list = &index.lists[0];
        let mut snapshot = SnapshotKeys::default();
        for key in &keys[..8192] {
            index.record_snapshot(&mut snapshot, key, &account);
        }
        index.finish_snapshot(snapshot, false);
        let ready = std::sync::Barrier::new(5);
        std::thread::scope(|scope| {
            for i in 0..4 {
                let (ready, keys, account) = (&ready, &keys, &account);
                scope.spawn(move || {
                    ready.wait();
                    for j in 0..4096 {
                        index.record_write(&keys[8192 + (j + i * 31) % 4096], account);
                    }
                });
            }
            ready.wait();
            let mut during = Vec::new();
            list.visit(
                0,
                true,
                || Ok(()),
                |key| {
                    during.push(*key);
                    Ok(())
                },
            )
            .unwrap();
            assert!(during.windows(2).all(|pair| pair[0] < pair[1]));
            assert!(keys[..8192].iter().all(|k| during.binary_search(k).is_ok()));
        });
        assert_eq!(list.count.load(Ordering::Relaxed), keys.len());
        let status = db.vault_program_index_status().unwrap();
        assert_eq!(status.used_bytes, 4096 * NODE_BYTES);
        assert!(status.rules[0].complete);
        assert_eq!(status.rules[0].restored_keys, 8192);
        assert_eq!(status.rules[0].added_keys, 4096);
        assert_eq!(
            db.vault_program_candidate_count(&owner, |_| true, |_| None)
                .unwrap(),
            keys.len()
        );
        keys.sort_unstable();
        for sorted in [false, true] {
            let mut actual = Vec::new();
            list.visit(
                0,
                sorted,
                || Ok(()),
                |key| {
                    actual.push(*key);
                    Ok(())
                },
            )
            .unwrap();
            if !sorted {
                actual.sort_unstable();
            }
            assert_eq!(actual, keys);
        }
    }

    #[test]
    fn vault_program_skewed_growth_merges_runs_and_checks_pressure_during_sort() {
        let owner = Pubkey::new_unique();
        let db = test_db(owner, 70_008);
        let index = db.vault_program_index.as_ref().unwrap();
        let live = AccountSharedData::new(1, 4, &owner);
        let list = &index.lists[0];
        let mut snapshot = SnapshotKeys::default();
        let mut expected = Vec::new();
        let mut fresh = Vec::new();
        for (prefix, n) in [(0, 3), (10, 80_000), (255, 7)] {
            for i in 0..n {
                let mut bytes = [prefix; 32];
                bytes[1..5].copy_from_slice(&(i as u32).wrapping_mul(2654435761).to_be_bytes());
                let key = Pubkey::new_from_array(bytes);
                expected.push(key);
                if i % 8 == 0 {
                    index.record_snapshot(&mut snapshot, &key, &live);
                } else {
                    fresh.push(key);
                }
            }
        }
        index.finish_snapshot(snapshot, false);
        for key in &fresh {
            index.record_write(key, &live);
        }
        expected.sort_unstable();
        for sorted in [false, true] {
            let mut got = Vec::new();
            list.visit(
                0,
                sorted,
                || Ok(()),
                |key| {
                    got.push(*key);
                    Ok(())
                },
            )
            .unwrap();
            if !sorted {
                got.sort_unstable();
            }
            assert_eq!(got, expected);
        }
        // The large root crosses two full sort runs before its first
        // account can be returned. Stop at the second run boundary.
        let mut checks = 0;
        let result = list.visit(
            0,
            true,
            || {
                checks += 1;
                if checks == 2 + 2 * (32_768 / 4096 + 1) {
                    return Err(ScanError::Aborted("cancelled".into()));
                }
                Ok(())
            },
            |key| {
                assert!(key.as_array()[0] < 10);
                Ok(())
            },
        );
        assert!(matches!(result, Err(ScanError::Aborted(_))));
    }

    #[test]
    fn vault_program_identical_prefixes_through_the_last_bit() {
        let owner = Pubkey::new_unique();
        let db = test_db(owner, 249);
        let index = db.vault_program_index.as_ref().unwrap();
        let account = AccountSharedData::new(1, 4, &owner);
        // Force one branch at every possible depth, including the final bit.
        let mut expected = Vec::new();
        for bit in 8..=256 {
            let mut key = [0; 32];
            if bit < 256 {
                key[bit / 8] = 1 << (bit % 8);
            }
            let key = Pubkey::new_from_array(key);
            index.record_write(&key, &account);
            index.record_write(&key, &account);
            expected.push(key);
        }
        let mut actual = Vec::new();
        index.lists[0]
            .visit(
                0,
                true,
                || Ok(()),
                |key| {
                    actual.push(*key);
                    Ok(())
                },
            )
            .unwrap();
        expected.sort_unstable();
        assert_eq!(expected, actual);
    }

    #[test]
    fn vault_program_cancel_stale_keys_and_release_root() {
        let owner = Pubkey::new_unique();
        let db = test_db(owner, 4096);
        let index = db.vault_program_index.as_ref().unwrap();
        let account = AccountSharedData::new(1, 4, &owner);
        // Candidates from another fork. No account callback will run.
        for _ in 0..2048 {
            index.record_write(&Pubkey::new_unique(), &account);
        }
        let mut checks = 0;
        let result = db.scan_vault_program_accounts(
            &Ancestors::from(vec![0]),
            BankId::new(0),
            &owner,
            |_| true,
            |_| None,
            true,
            || {
                assert_eq!(db.scan_tracker.min_ongoing_scan_root(), Some(0));
                checks += 1;
                if checks == 3 {
                    return Err(ScanError::Aborted("cancelled".into()));
                }
                Ok(())
            },
            |_, _| panic!("unrelated fork"),
        );
        assert!(matches!(result, Err(ScanError::Aborted(_))));
        assert_eq!(checks, 3);
        assert!(db.scan_tracker.min_ongoing_scan_root().is_none());
    }

    #[test]
    fn vault_program_last_write_wins_and_rechecks_after_flush() {
        let owner = Pubkey::new_unique();
        let db = test_db(owner, 4);
        let a = Pubkey::new_unique();
        let b = Pubkey::new_unique();
        let valid = AccountSharedData::new(1, 4, &owner);
        let resized = AccountSharedData::new(1, 3, &owner);
        db.store_for_tests((
            0,
            &[(&a, &resized), (&b, &valid), (&a, &valid), (&b, &resized)][..],
        ));
        assert_eq!(scan(&db, owner, vec![0]).unwrap(), vec![a]);
        db.add_root_and_flush_write_cache(0);
        assert_eq!(scan(&db, owner, vec![0]).unwrap(), vec![a]);
        db.store_for_tests((1, &[(&a, &resized), (&b, &valid)][..]));
        assert_eq!(scan(&db, owner, vec![0, 1]).unwrap(), vec![b]);
        assert_eq!(scan(&db, owner, vec![0]).unwrap(), vec![a]);
        db.add_root_and_flush_write_cache(1);
        assert_eq!(scan(&db, owner, vec![1]).unwrap(), vec![b]);
        assert!(scan(&db, owner, vec![0]).is_err());
        let id = BankId::new(1);
        let result = db.scan_vault_program_accounts(
            &Ancestors::from(vec![1]),
            id,
            &owner,
            |_| true,
            |_| None,
            true,
            || Ok(()),
            |_, _| {
                db.scan_tracker.mark_banks_removed([id]);
                Ok(())
            },
        );
        assert!(matches!(result, Err(ScanError::SlotRemoved { .. })));
        assert!(db.scan_tracker.min_ongoing_scan_root().is_none());
    }

    #[test]
    fn vault_program_overflow_never_returns_a_subset() {
        let owner = Pubkey::new_unique();
        let db = test_db(owner, 1);
        let live = AccountSharedData::new(1, 4, &owner);
        let a = Pubkey::new_unique();
        let b = Pubkey::new_unique();
        db.store_for_tests((0, &[(&a, &live)][..]));
        assert_eq!(scan(&db, owner, vec![0]).unwrap(), vec![a]);
        db.store_for_tests((1, &[(&b, &live)][..]));
        assert!(scan(&db, owner, vec![0, 1]).is_err());
    }
}
