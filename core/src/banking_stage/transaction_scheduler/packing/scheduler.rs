//! Local fee-aware packing with bounded lookahead and ordered, refundable admission.
use {
    super::{
        super::{
            scheduler::{Scheduler, SchedulingSummary},
            scheduler_common::SchedulingCommon,
            scheduler_error::SchedulerError,
            transaction_priority_id::TransactionPriorityId,
            transaction_state_container::StateContainer,
        },
        cold_trial::{ColdArm, ColdMode, ColdTrialBank, MIN_PRIORITY_FEE},
        compat::{
            StatusProbe, bam_disconnected, can_schedule, reservation_cost, transaction_reward,
            try_processed_status,
        },
        lock_wait_index::LockWaitIndex,
        metrics::{PackingMetrics, WakeReason},
        model::ExecutionModel,
        plan::{self, Candidate, PlanLimits},
        work::PackingWork,
    },
    crate::{
        banking_stage::{
            consumer::SERIALIZED_ENTRIES_OVERHEAD,
            decision_maker::BufferedPacketsDecision,
            scheduler_messages::{
                ConsumeWork, FinishedConsumeWork, NotCommittedReason, TransactionBatchId,
                TransactionId, TransactionResult,
            },
        },
        bundle_stage::bundle_account_locker::BundleAccountLocker,
    },
    agave_feature_set::FeatureSet,
    agave_scheduling_utils::thread_aware_account_locks::{ThreadSet, TryLockError},
    ahash::{AHashMap, AHashSet},
    crossbeam_channel::{Receiver, Sender, TryRecvError},
    solana_accounts_db::account_locks::{
        ACCOUNT_LOCK_RELEASES, AccountLockReleaseWaiter, AccountLockReleases,
    },
    solana_clock::{BankId, Epoch, Slot},
    solana_cost_model::{cost_model::CostModel, cost_tracker::CostTrackerError},
    solana_loader_v3_interface::instruction::UpgradeableLoaderInstruction,
    solana_loader_v4_interface::instruction::LoaderV4Instruction,
    solana_pubkey::Pubkey,
    solana_runtime::bank::Bank,
    solana_runtime_transaction::transaction_with_meta::TransactionWithMeta,
    solana_transaction_error::TransactionError,
    std::{
        collections::{BTreeSet, HashMap},
        sync::{
            Arc,
            atomic::{AtomicU8, AtomicU64, Ordering},
        },
        time::{Duration, Instant},
    },
};

const COST_DEFERRED: u8 = 1;
const TIME_DEFERRED: u8 = 2;
const MAX_UNROOTED_STATUS_HOLDS_PER_BANK: u64 = 256;
pub(crate) const MAX_NONCE_DWELL_US: u64 = 5_000;
const MAX_NONCE_DWELL_SCAN: usize = 512;
const MAX_UNPRODUCTIVE_PACING_EXCEPTION_WAKES: u8 = 4;
pub(crate) const DEFAULT_BUSY_COALESCE_US: u64 = 300;
const MAX_BANK_LOCK_WAKE_PROBES: usize = 16;
const SERIALIZED_BATCH_OVERHEAD: u64 = SERIALIZED_ENTRIES_OVERHEAD;
const HIGH_FEE: u64 = 1_000_000;
const WORKER_CREDIT: u8 = 1;
const WORKER_HORIZON: u8 = 2;
const WORKER_FINISH: u8 = 4;
const WORKER_CHANNEL: u8 = 8;
// Discriminants for zero-allocation fast-path checks on loader instructions.
const LOADER_V3_WRITE_TAG: [u8; 4] = 1u32.to_le_bytes();
const LOADER_V4_WRITE_TAG: u32 = 0;
const LOADER_V4_COPY_TAG: u32 = 1;
const LOADER_V4_SET_PROGRAM_LENGTH_TAG: u32 = 2;
const LOADER_V4_TRANSFER_AUTHORITY_TAG: u32 = 5;
const LOADER_V4_FINALIZE_TAG: u32 = 6;

/// Compile-time exhaustiveness guard for `LoaderV4Instruction` variants so any new
/// upstream variant triggers a compile error and explicit review here.
const fn _assert_loader_v4_variants(ix: &LoaderV4Instruction) -> bool {
    match ix {
        LoaderV4Instruction::Write { .. }
        | LoaderV4Instruction::Copy { .. }
        | LoaderV4Instruction::SetProgramLength { .. }
        | LoaderV4Instruction::TransferAuthority
        | LoaderV4Instruction::Finalize => false,
        LoaderV4Instruction::Deploy | LoaderV4Instruction::Retract => true,
    }
}

/// Returns `true` if a successfully committed transaction may have deployed, upgraded,
/// closed, or retracted executable program code.
///
/// Buffer preparation (`InitializeBuffer`, `Write`, `SetAuthority`, `ExtendProgram`,
/// buffer `Close`) cannot alter executable bytecode and must not wipe warm execution
/// profiles. Any unrecognized loader instruction or non-builtin program invoked alongside
/// a loader key (potential CPI upgrade, e.g. multisig) conservatively invalidates.
fn tx_may_mutate_program_code<Tx: TransactionWithMeta>(tx: &Tx) -> bool {
    let loader_v3 = solana_sdk_ids::bpf_loader_upgradeable::id();
    let loader_v4 = solana_sdk_ids::loader_v4::id();
    if !tx
        .account_keys()
        .iter()
        .any(|key| *key == loader_v3 || *key == loader_v4)
    {
        return false;
    }

    let compute_budget = solana_sdk_ids::compute_budget::id();
    let system_program = solana_sdk_ids::system_program::id();

    for (program_id, ix) in tx.program_instructions_iter() {
        if *program_id == loader_v3 {
            if ix.data.starts_with(&LOADER_V3_WRITE_TAG) {
                continue;
            }
            match wincode::deserialize::<UpgradeableLoaderInstruction>(ix.data) {
                Ok(
                    UpgradeableLoaderInstruction::InitializeBuffer
                    | UpgradeableLoaderInstruction::Write { .. }
                    | UpgradeableLoaderInstruction::SetAuthority
                    | UpgradeableLoaderInstruction::SetAuthorityChecked
                    | UpgradeableLoaderInstruction::ExtendProgram { .. },
                ) => {}
                // Closing an uninitialized (2 accounts) or buffer (3 accounts) account cannot
                // affect a live program; closing a ProgramData account requires 4 accounts.
                Ok(UpgradeableLoaderInstruction::Close) if ix.accounts.len() < 4 => {}
                Ok(
                    UpgradeableLoaderInstruction::DeployWithMaxDataLen { .. }
                    | UpgradeableLoaderInstruction::Upgrade
                    | UpgradeableLoaderInstruction::Close,
                )
                | Err(_) => return true,
            }
        } else if *program_id == loader_v4 {
            let Some(tag) = ix
                .data
                .get(..4)
                .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
            else {
                return true;
            };
            match tag {
                LOADER_V4_WRITE_TAG
                | LOADER_V4_COPY_TAG
                | LOADER_V4_SET_PROGRAM_LENGTH_TAG
                | LOADER_V4_TRANSFER_AUTHORITY_TAG
                | LOADER_V4_FINALIZE_TAG => {}
                _ => return true,
            }
        } else if *program_id == compute_budget || *program_id == system_program {
            continue;
        } else {
            // Non-builtin program with a loader account present may CPI into the loader.
            return true;
        }
    }

    false
}

macro_rules! count {
    ($self:expr, $field:ident, $amount:expr) => {
        $self.metrics.counters.$field = $self.metrics.counters.$field.saturating_add($amount as u64)
    };
}

pub(crate) struct PackingConfig {
    pub indexed_lock_wake: bool,
    pub lookahead: usize,
    pub max_blocked: usize,
    pub planning_time: Duration,
    pub auction_interval: Duration,
    pub queue_horizon: Duration,
    pub max_batches_per_worker: usize,
    pub batch_transactions: usize,
    pub batch_bytes: u64,
    pub recording_margin: Duration,
    pub tail_window: Duration,
    pub model_capacity: usize,
}

impl Default for PackingConfig {
    fn default() -> Self {
        Self {
            indexed_lock_wake: false,
            lookahead: 128,
            max_blocked: 2048,
            planning_time: Duration::from_micros(250),
            auction_interval: Duration::from_millis(1),
            queue_horizon: Duration::from_millis(5),
            max_batches_per_worker: 2,
            batch_transactions: 64,
            batch_bytes: super::super::greedy_scheduler::GreedySchedulerConfig::default()
                .target_entry_bytes_per_batch,
            recording_margin: Duration::from_millis(1),
            tail_window: Duration::from_millis(10),
            model_capacity: 4096,
        }
    }
}

pub(crate) fn may_qualify_for_pacing_exception(priority: u64, cost: u64) -> bool {
    // Matches `calculate_priority_and_cost`: `priority = floor(reward * 1_000_000 / (cost + 1))`
    // (with `reward * 1_000_000` saturating at `u64::MAX`). Round up so no qualifying
    // `HIGH_FEE` or `>= MIN_PRIORITY_FEE && >= 1.0 lamport/CU` bid is missed while keeping
    // low-fee and giant low-density spam from waking a pacing-stalled queue.
    const PRIORITY_MULTIPLIER: u128 = 1_000_000;
    let denom = u128::from(cost).saturating_add(1);
    let saturated = u128::from(priority) >= u128::from(u64::MAX) / denom;
    let max_reward = u128::from(priority)
        .saturating_add(1)
        .saturating_mul(denom)
        .div_ceil(PRIORITY_MULTIPLIER);
    let high_fee = max_reward >= u128::from(HIGH_FEE);
    let dense_min_fee = max_reward >= u128::from(MIN_PRIORITY_FEE)
        && u128::from(priority).saturating_add(1) >= PRIORITY_MULTIPLIER;
    saturated || high_fee || dense_min_fee
}

#[derive(Default, Clone)]
struct Locks {
    writes: Vec<Pubkey>,
    reads: Vec<Pubkey>,
}

impl Locks {
    fn new(tx: &impl TransactionWithMeta) -> Self {
        let mut keys = Self::default();
        for (index, key) in tx.account_keys().iter().enumerate() {
            if tx.is_writable(index) {
                keys.writes.push(*key);
            } else {
                keys.reads.push(*key);
            }
        }
        keys.reads.extend(tx.implicit_read_locks());
        keys
    }
    fn iter(&self) -> impl Iterator<Item = (&Pubkey, bool)> + Clone {
        self.writes
            .iter()
            .map(|key| (key, true))
            .chain(self.reads.iter().map(|key| (key, false)))
    }
    fn conflicts(&self, other: &Self) -> bool {
        self.writes
            .iter()
            .any(|k| other.writes.contains(k) || other.reads.contains(k))
            || self.reads.iter().any(|k| other.writes.contains(k))
    }
}

#[derive(Clone, Copy)]
enum Wait {
    Refund(u64),
    Locks,
    Bundle(u64),
    BankLock(u64),
    Worker,
    UntilBank,
}

struct Blocked {
    candidate: Candidate,
    locks: Locks,
    wait: Wait,
}

#[derive(Default)]
struct IndexedLockWake {
    locks: LockWaitIndex,
    lock_positions: AHashMap<TransactionPriorityId, usize>,
    other_positions: BTreeSet<usize>,
    matches: AHashSet<TransactionPriorityId>,
    last_waiter_removals: u64,
}

struct WakeEvent<'a> {
    released: Option<&'a Locks>,
    refund_generation: u64,
    bundle_generation: u64,
    bank_lock_generation: u64,
    now: Instant,
}

struct BankContext {
    cold_trial_bank: Option<Arc<ColdTrialBank>>,
    bank: Arc<Bank>,
    deadline: Instant,
    start: Instant,
    refunds: Arc<AtomicU64>,
}

struct Inflight {
    thread: usize,
    candidates: Vec<Candidate>,
    deferrals: Vec<u8>,
    reserved_cost: u64,
    expected_cost: u64,
    predicted_us: u64,
    shadow_predicted_us: u64,
    cold_trial: bool,
    predicted_finish_us: u64,
    shadow_finish_us: u64,
    bytes: u64,
    tail: bool,
}

pub(crate) struct PackingScheduler<Tx: TransactionWithMeta> {
    common: SchedulingCommon<Tx>,
    config: PackingConfig,
    fill_time: Option<Duration>,
    context: Option<BankContext>,
    bank_changed: bool,
    blocked: Vec<Blocked>,
    indexed_wake: Option<IndexedLockWake>,
    inflight: HashMap<TransactionBatchId, Inflight>,
    pending_candidates: Vec<Vec<Candidate>>,
    pending_deferrals: Vec<Vec<u8>>,
    pending_reservations: Vec<Option<PackingWork>>,
    pending_paying_wake_since: Vec<Option<Instant>>,
    pending_idle_paying_since: Vec<Option<Instant>>,
    pending_us: Vec<u64>,
    pending_shadow_us: Vec<u64>,
    available_at: Vec<Instant>,
    shadow_available_at: Vec<Instant>,
    last_auction: Option<Instant>,
    completion_ready: bool,
    work_woken: bool,
    budget_exhausted_prev_pass: bool,
    stalled_queue: Option<(usize, Option<(u64, u64)>)>,
    pacing_stalled: Option<(u64, u64)>,
    unproductive_pacing_exception_wakes: u8,
    earliest_nonce_dwell: Option<Instant>,
    last_refund_generation: u64,
    last_bundle_generation: u64,
    last_bank_lock_generation: u64,
    last_parked_nonce_evictions: u64,
    model: ExecutionModel,
    bundle_locker: BundleAccountLocker,
    bam_state: Option<Arc<AtomicU8>>,
    bank_lock_releases: &'static AccountLockReleases,
    bank_lock_waiter: Option<AccountLockReleaseWaiter<'static>>,
    bank_lock_parked: usize,
    metrics: PackingMetrics,
    already_processed_filter: Option<Arc<AtomicU8>>,
    auction_bypass: Option<Arc<AtomicU8>>,
    nonce_dwell: Duration,
    busy_coalesce: Duration,
    calibrated_cold_model: Option<Arc<AtomicU8>>,
    last_cold_model_epoch: Option<Epoch>,
    last_model_slot: Option<Slot>,
    last_model_feature_set: Option<Arc<FeatureSet>>,
    final_slot_cold_estimator: Option<(Arc<AtomicU8>, ColdMode)>,
    // Bank IDs increase with each incarnation. Reattaching an older bank
    // after a takeover cannot start a new clean A/B observation.
    latest_cold_bam_bank: Option<BankId>,
}

impl<Tx: TransactionWithMeta> PackingScheduler<Tx> {
    fn refresh_gauges(&mut self) {
        let Some(ctx) = &self.context else {
            return;
        };
        let tracker = ctx.bank.read_cost_tracker().unwrap();
        let c = &mut self.metrics.counters;
        if ctx
            .cold_trial_bank
            .as_deref()
            .is_some_and(ColdTrialBank::was_interrupted)
        {
            c.final_slot_cold_bam_interrupted = 1;
            self.latest_cold_bam_bank = self
                .latest_cold_bam_bank
                .max(Some(u64::from(ctx.bank.bank_id())));
        }
        c.already_processed_filter_enabled = u64::from(self.already_processed_filter.is_some());
        c.auction_bypass_enabled = u64::from(self.auction_bypass.is_some());
        c.nonce_dwell_us = self.nonce_dwell.as_micros().min(u128::from(u64::MAX)) as u64;
        c.busy_coalesce_us = self.busy_coalesce.as_micros().min(u128::from(u64::MAX)) as u64;
        c.calibrated_cold_model_enabled = u64::from(self.calibrated_cold_model.is_some());
        c.lookahead = self.config.lookahead as u64;
        c.auction_interval_us = self
            .config
            .auction_interval
            .as_micros()
            .min(u128::from(u64::MAX)) as u64;
        c.queue_horizon_us = self
            .config
            .queue_horizon
            .as_micros()
            .min(u128::from(u64::MAX)) as u64;
        c.recording_margin_us = self
            .config
            .recording_margin
            .as_micros()
            .min(u128::from(u64::MAX)) as u64;
        c.slot_duration_us = (ctx.bank.ns_per_slot / 1000).min(u128::from(u64::MAX)) as u64;
        c.bank_block_cost = tracker.block_cost();
        c.bank_block_limit = tracker.get_block_limit();
        c.bank_account_limit = tracker.get_account_limit();
        c.bank_entry_bytes = ctx.bank.entry_bytes_budget().consumed();
        c.bank_entry_limit = ctx.bank.entry_bytes_budget().slot_limit();
        c.blocked_at_report = self.blocked.len() as u64;
        c.inflight_at_report = self.inflight.len() as u64;
    }

    pub(crate) fn new(
        senders: Vec<Sender<ConsumeWork<Tx>>>,
        receiver: Receiver<FinishedConsumeWork<Tx>>,
        config: PackingConfig,
        fill_time: Option<Duration>,
        bundle_locker: BundleAccountLocker,
    ) -> Self {
        assert!((1..=128).contains(&config.lookahead));
        assert!(config.batch_transactions > 0 && config.batch_bytes > SERIALIZED_BATCH_OVERHEAD);
        assert!(config.max_batches_per_worker > 0 && config.max_blocked > 0);
        assert!(!config.planning_time.is_zero());
        let threads = senders.len();
        let now = Instant::now();
        Self {
            common: SchedulingCommon::new(senders, receiver, config.batch_transactions),
            model: ExecutionModel::new(config.model_capacity),
            pending_candidates: (0..threads).map(|_| Vec::new()).collect(),
            pending_deferrals: (0..threads).map(|_| Vec::new()).collect(),
            pending_reservations: (0..threads).map(|_| None).collect(),
            pending_paying_wake_since: vec![None; threads],
            pending_idle_paying_since: vec![None; threads],
            pending_us: vec![0; threads],
            pending_shadow_us: vec![0; threads],
            available_at: vec![now; threads],
            shadow_available_at: vec![now; threads],
            context: None,
            bank_changed: false,
            blocked: Vec::new(),
            indexed_wake: config.indexed_lock_wake.then(IndexedLockWake::default),
            inflight: HashMap::new(),
            last_auction: None,
            completion_ready: false,
            work_woken: false,
            budget_exhausted_prev_pass: false,
            stalled_queue: None,
            pacing_stalled: None,
            unproductive_pacing_exception_wakes: 0,
            earliest_nonce_dwell: None,
            last_refund_generation: 0,
            last_bundle_generation: 0,
            last_bank_lock_generation: 0,
            last_parked_nonce_evictions: 0,
            bundle_locker,
            bam_state: None,
            bank_lock_releases: &ACCOUNT_LOCK_RELEASES,
            bank_lock_waiter: None,
            bank_lock_parked: 0,
            metrics: PackingMetrics::new(config.indexed_lock_wake),
            already_processed_filter: None,
            auction_bypass: None,
            nonce_dwell: Duration::ZERO,
            busy_coalesce: Duration::ZERO,
            calibrated_cold_model: None,
            last_cold_model_epoch: None,
            last_model_slot: None,
            last_model_feature_set: None,
            final_slot_cold_estimator: None,
            latest_cold_bam_bank: None,
            config,
            fill_time,
        }
    }

    pub(crate) fn set_bam_state(&mut self, bam_state: Arc<AtomicU8>) {
        self.bam_state = Some(bam_state);
    }

    #[cfg(test)]
    fn set_bank_lock_releases(&mut self, releases: &'static AccountLockReleases) {
        assert_eq!(self.bank_lock_parked, 0);
        self.bank_lock_waiter = None;
        self.bank_lock_releases = releases;
        self.last_bank_lock_generation = releases.generation();
    }

    fn bam_connected(&self) -> bool {
        self.bam_state
            .as_deref()
            .is_some_and(|state| !bam_disconnected(state))
    }

    fn sync_bank_lock_waiter(&mut self) {
        if self.bank_lock_parked == 0 {
            self.bank_lock_waiter = None;
        }
    }

    fn release_bank_lock_parked<S: StateContainer<Tx>>(&mut self, container: &mut S) {
        let mut position = 0;
        while position < self.blocked.len() {
            if matches!(self.blocked[position].wait, Wait::BankLock(_)) {
                let id = self.blocked[position].candidate.id;
                self.remove_blocked(position);
                if Self::live(container, id) {
                    let state = container.get_mut_transaction_state(id.id).unwrap();
                    state.packing_lock_indexed = false;
                    state.packing_parked = false;
                    state.packing_wake_reason = None;
                    container.push_ids_into_queue(std::iter::once(id));
                } else {
                    count!(self, stale_ids, 1);
                    count!(self, wake_stale_entries, 1);
                }
            } else {
                position += 1;
            }
        }
        self.sync_bank_lock_waiter();
    }

    fn try_park_account_in_use<S: StateContainer<Tx>>(
        &mut self,
        container: &mut S,
        id: TransactionId,
        tx: Tx,
        candidate: &Candidate,
        target_slot: Slot,
        work_bank_id: Option<BankId>,
    ) -> Option<Tx> {
        if self.bam_connected() {
            return Some(tx);
        }
        let bank = {
            let Some(ctx) = &self.context else {
                return Some(tx);
            };
            if ctx.bank.slot() != target_slot || !can_schedule(&ctx.bank) {
                return Some(tx);
            }
            if work_bank_id.is_some_and(|bid| bid != u64::from(ctx.bank.bank_id())) {
                return Some(tx);
            }
            ctx.bank.clone()
        };
        if container.get_mut_transaction_state(id).is_none() {
            return Some(tx);
        }
        let locks = Locks::new(&tx);
        let bundle_generation = self.bundle_locker.release_watch().generation();
        let (bundle_conflict, hash_conflict) = {
            let bundle = self.bundle_locker.account_locks();
            let hash_conflict = bundle.contains_pending_tx(tx.message_hash());
            let lock_conflict = hash_conflict
                || locks.writes.iter().any(|k| {
                    bundle.write_locks().contains_key(k) || bundle.read_locks().contains_key(k)
                })
                || locks
                    .reads
                    .iter()
                    .any(|k| bundle.write_locks().contains_key(k));
            (lock_conflict, hash_conflict)
        };
        if bundle_conflict {
            container
                .get_mut_transaction_state(id)
                .unwrap()
                .retry_transaction(tx);
            count!(self, bundle_conflict_deferral_attempts, 1);
            if hash_conflict {
                count!(self, bundle_hash_conflict_deferral_attempts, 1);
            }
            self.park(
                container,
                candidate.clone(),
                Wait::Bundle(bundle_generation),
                Instant::now(),
            );
            return None;
        }
        // Register the release watcher before reading generation and probing locks:
        // any unlock that releases a held lock after this probe sees waiters > 0
        // and moves the generation past `bank_lock_generation`.
        if self.bank_lock_waiter.is_none() {
            self.bank_lock_waiter = Some(self.bank_lock_releases.register_waiter());
        }
        let bank_lock_generation = self.bank_lock_releases.generation();
        if bank.rc.accounts.try_any_account_lock_held(locks.iter()) == Some(true) {
            container
                .get_mut_transaction_state(id)
                .unwrap()
                .retry_transaction(tx);
            count!(self, bank_lock_deferral_attempts, 1);
            self.park(
                container,
                candidate.clone(),
                Wait::BankLock(bank_lock_generation),
                Instant::now(),
            );
            self.sync_bank_lock_waiter();
            return None;
        }
        self.sync_bank_lock_waiter();
        Some(tx)
    }

    pub(crate) fn enable_already_processed_filter(&mut self, bam_state: Arc<AtomicU8>) {
        if self.indexed_wake.is_some() {
            self.already_processed_filter = Some(bam_state);
            self.metrics.counters.already_processed_filter_enabled = 1;
        }
    }

    #[cfg(test)]
    pub(crate) fn enable_auction_bypass(&mut self, bam_state: Arc<AtomicU8>) {
        self.enable_auction_bypass_with_options(
            bam_state,
            self.config.auction_interval,
            Duration::from_micros(DEFAULT_BUSY_COALESCE_US),
        );
    }

    pub(crate) fn enable_auction_bypass_with_options(
        &mut self,
        bam_state: Arc<AtomicU8>,
        nonce_dwell: Duration,
        busy_coalesce: Duration,
    ) {
        if self.indexed_wake.is_some() {
            let clamped_dwell = nonce_dwell.min(Duration::from_micros(MAX_NONCE_DWELL_US));
            let clamped_coalesce = busy_coalesce.min(self.config.auction_interval);
            self.auction_bypass = Some(bam_state);
            self.nonce_dwell = clamped_dwell;
            self.busy_coalesce = clamped_coalesce;
            self.metrics.counters.auction_bypass_enabled = 1;
            self.metrics.counters.nonce_dwell_us =
                clamped_dwell.as_micros().min(u128::from(u64::MAX)) as u64;
            self.metrics.counters.busy_coalesce_us =
                clamped_coalesce.as_micros().min(u128::from(u64::MAX)) as u64;
        }
    }

    fn auction_bypass_active(&self) -> bool {
        self.auction_bypass.as_deref().is_some_and(bam_disconnected)
    }

    fn bypasses_soft_pacing(&self, candidate: &Candidate, block_limit: u64) -> bool {
        if candidate.priority_fee >= HIGH_FEE {
            return true;
        }
        if candidate.priority_fee >= MIN_PRIORITY_FEE
            && candidate.priority_fee >= candidate.expected_cost
        {
            return true;
        }
        let c = &self.metrics.counters;
        let warmup_cost = (block_limit / 16).max(1);
        candidate.priority_fee != 0
            && c.committed_cost_units >= warmup_cost
            && u128::from(candidate.reward) * u128::from(c.committed_cost_units)
                >= u128::from(c.committed_reward_lamports)
                    .saturating_mul(u128::from(candidate.expected_cost))
                    .saturating_mul(2)
    }

    pub(crate) fn enable_calibrated_cold_model(&mut self, bam_state: Arc<AtomicU8>) {
        if self.indexed_wake.is_some() {
            self.calibrated_cold_model = Some(bam_state);
            self.model.set_calibrated(true);
            self.metrics.counters.calibrated_cold_model_enabled = 1;
        }
    }

    fn use_calibrated_cold_model(&self) -> bool {
        self.calibrated_cold_model
            .as_deref()
            .is_some_and(bam_disconnected)
    }

    pub(crate) fn enable_final_slot_cold_estimator(&mut self, bam_state: Arc<AtomicU8>) {
        self.enable_final_slot_cold_estimator_with_mode(bam_state, ColdMode::Ab);
    }

    pub(crate) fn enable_final_slot_cold_estimator_with_mode(
        &mut self,
        bam_state: Arc<AtomicU8>,
        mode: ColdMode,
    ) {
        if self.indexed_wake.is_some() {
            self.final_slot_cold_estimator = Some((bam_state, mode));
        }
    }

    fn active_cold_arm(&self) -> ColdArm {
        self.context
            .as_ref()
            .and_then(|ctx| ctx.cold_trial_bank.as_deref())
            .map_or(ColdArm::Off, ColdTrialBank::active_arm)
    }

    fn observe_cold_bam(&mut self, decision: &BufferedPacketsDecision) {
        if let Some((bam, _)) = &self.final_slot_cold_estimator
            && let Some(bank) = decision.bank()
            && ColdArm::is_final_slot(bank.slot())
            && self.latest_cold_bam_bank != Some(u64::from(bank.bank_id()))
            && !bam_disconnected(bam)
        {
            // The controller polls completions even when BAM owns dispatch. This
            // includes banks first seen under BAM, before local context attachment.
            self.latest_cold_bam_bank = self
                .latest_cold_bam_bank
                .max(Some(u64::from(bank.bank_id())));
            if let Some(ctx) = &self.context
                && u64::from(ctx.bank.bank_id()) == u64::from(bank.bank_id())
                && let Some(trial) = &ctx.cold_trial_bank
            {
                trial.interrupt();
                self.metrics.counters.final_slot_cold_bam_interrupted = 1;
            }
        }
    }

    fn worker_is_idle_for_cold_trial(&self, thread: usize) -> bool {
        self.common.in_flight_tracker.num_in_flight_per_thread()[thread] == 0
            && self.pending_candidates[thread].is_empty()
    }

    fn has_idle_worker(&self) -> bool {
        (0..self.available_at.len()).any(|thread| {
            self.worker_is_idle_for_cold_trial(thread)
                && !self.common.consume_work_senders[thread].is_full()
        })
    }

    fn live<S: StateContainer<Tx>>(container: &mut S, id: TransactionPriorityId) -> bool {
        container
            .get_mut_transaction_state(id.id)
            .is_some_and(|s| s.arrival_order() == id.arrival_order && s.priority() == id.priority)
    }

    fn park<S: StateContainer<Tx>>(
        &mut self,
        container: &mut S,
        c: Candidate,
        wait: Wait,
        _now: Instant,
    ) {
        if !Self::live(container, c.id) {
            count!(self, stale_ids, 1);
            return;
        }
        if let Some(state) = container.get_mut_transaction_state(c.id.id) {
            state.packing_wake_reason = None;
            if matches!(wait, Wait::Refund(_)) {
                state.note_packing_deferral(COST_DEFERRED);
            }
            if matches!(wait, Wait::UntilBank) {
                state.note_packing_deferral(TIME_DEFERRED);
            }
        }
        if self.blocked.len() >= self.config.max_blocked {
            count!(self, wake_park_overflows, 1);
            container.push_ids_into_queue(std::iter::once(c.id));
            self.sync_bank_lock_waiter();
            return;
        }
        let locks = Locks::new(container.get_transaction(c.id.id).unwrap());
        if let Some(index) = &mut self.indexed_wake {
            let position = self.blocked.len();
            if matches!(wait, Wait::Locks) {
                index.locks.insert(c.id, &locks.writes, &locks.reads);
                index.lock_positions.insert(c.id, position);
                container
                    .get_mut_transaction_state(c.id.id)
                    .unwrap()
                    .packing_lock_indexed = true;
            } else {
                index.other_positions.insert(position);
            }
        }
        container
            .get_mut_transaction_state(c.id.id)
            .unwrap()
            .packing_parked = true;
        if let Wait::BankLock(bank_lock_generation) = wait {
            self.bank_lock_parked += 1;
            self.bank_lock_waiter
                .get_or_insert_with(|| self.bank_lock_releases.register_waiter());
            if self.bank_lock_parked == 1 {
                self.last_bank_lock_generation = bank_lock_generation;
            }
        }
        self.blocked.push(Blocked {
            candidate: c,
            locks,
            wait,
        });
        self.metrics.counters.max_blocked = self
            .metrics
            .counters
            .max_blocked
            .max(self.blocked.len() as u64);
    }

    fn purge_evicted_parked<S: StateContainer<Tx>>(&mut self, container: &mut S) {
        let current = container.parked_nonce_evictions();
        if std::mem::replace(&mut self.last_parked_nonce_evictions, current) == current {
            return;
        }
        let mut purged = false;
        let mut position = 0;
        while position < self.blocked.len() {
            if !Self::live(container, self.blocked[position].candidate.id) {
                self.remove_blocked(position);
                count!(self, parked_evictions_purged, 1);
                purged = true;
            } else {
                position += 1;
            }
        }
        if purged {
            self.work_woken = true;
        }
    }

    fn wake<S: StateContainer<Tx>>(
        &mut self,
        container: &mut S,
        released: Option<&Locks>,
        now: Instant,
    ) {
        self.purge_evicted_parked(container);
        let generation = self
            .context
            .as_ref()
            .map(|c| c.refunds.load(Ordering::Acquire))
            .unwrap_or(0);
        let bundle_generation = self.bundle_locker.release_watch().generation();
        let bank_lock_generation = if self.bank_lock_parked > 0 {
            self.bank_lock_releases.generation()
        } else {
            self.last_bank_lock_generation
        };
        let bank_lock_changed =
            self.bank_lock_parked > 0 && bank_lock_generation != self.last_bank_lock_generation;
        if !self.bank_changed
            && released.is_none()
            && generation == self.last_refund_generation
            && bundle_generation == self.last_bundle_generation
            && !bank_lock_changed
        {
            return;
        }
        self.last_refund_generation = generation;
        self.last_bundle_generation = bundle_generation;
        if self.bank_lock_parked > 0 {
            self.last_bank_lock_generation = bank_lock_generation;
        }
        let stale_index = self.indexed_wake.as_mut().is_some_and(|index| {
            let current = container.indexed_lock_waiter_removals();
            std::mem::replace(&mut index.last_waiter_removals, current) != current
        });
        if self.blocked.is_empty() {
            self.bank_changed = false;
            return;
        }
        let started = Instant::now();
        count!(self, wake_calls, 1);
        let event = WakeEvent {
            released,
            refund_generation: generation,
            bundle_generation,
            bank_lock_generation,
            now,
        };
        let mut bank_lock_probes = 0;
        let has_indexed_waiters = self
            .indexed_wake
            .as_ref()
            .is_some_and(|index| !index.lock_positions.is_empty());
        if has_indexed_waiters && !self.bank_changed && !stale_index {
            self.wake_indexed(container, &event, &mut bank_lock_probes);
        } else {
            if stale_index && !self.bank_changed {
                count!(self, wake_index_stale_sweeps, 1);
            }
            let mut position = 0;
            while position < self.blocked.len() {
                if !self.wake_at(container, position, &event, false, &mut bank_lock_probes) {
                    position += 1;
                }
            }
        }
        self.bank_changed = false;
        let elapsed = started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        count!(self, wake_ns, elapsed);
        if released.is_some() {
            count!(self, wake_completion_ns, elapsed);
        }
    }

    fn wake_indexed<S: StateContainer<Tx>>(
        &mut self,
        container: &mut S,
        event: &WakeEvent<'_>,
        bank_lock_probes: &mut usize,
    ) {
        let index = self.indexed_wake.as_mut().unwrap();
        let mut pending = index.other_positions.clone();
        if let Some(released) = event.released {
            index.matches.clear();
            let visits =
                index
                    .locks
                    .matching(&released.writes, &released.reads, &mut index.matches);
            count!(self, wake_index_bucket_visits, visits);
            count!(self, wake_index_unique_matches, index.matches.len());
            pending.extend(index.matches.iter().map(|id| index.lock_positions[id]));
        }
        while let Some(position) = pending.pop_first() {
            let tail = self.blocked.len() - 1;
            if self.wake_at(container, position, event, true, bank_lock_probes)
                && pending.remove(&tail)
            {
                // Visit the swapped-in tail next, just as the full vector scan would.
                pending.insert(position);
            }
        }
    }

    /// Returns whether the entry was removed. Indexed lock entries can only reach
    /// this path after a release of an incompatible access mode.
    fn wake_at<S: StateContainer<Tx>>(
        &mut self,
        container: &mut S,
        position: usize,
        event: &WakeEvent<'_>,
        indexed: bool,
        bank_lock_probes: &mut usize,
    ) -> bool {
        let id = self.blocked[position].candidate.id;
        let wait = self.blocked[position].wait;
        count!(self, wake_entries_visited, 1);
        match wait {
            Wait::Locks => count!(self, wake_lock_entries_visited, 1),
            Wait::Worker => count!(self, wake_worker_entries_visited, 1),
            Wait::Refund(_) => count!(self, wake_refund_entries_visited, 1),
            Wait::Bundle(_) => count!(self, wake_bundle_entries_visited, 1),
            Wait::BankLock(_) => count!(self, wake_bank_lock_entries_visited, 1),
            Wait::UntilBank => count!(self, wake_deadline_entries_visited, 1),
        }
        let mut re_park_bank_lock = false;
        let ready = self.bank_changed
            || match wait {
                Wait::Refund(old) => old != event.refund_generation,
                Wait::Locks => {
                    indexed
                        || event.released.is_some_and(|locks| {
                            count!(self, wake_lock_conflict_checks, 1);
                            self.blocked[position].locks.conflicts(locks)
                        })
                }
                Wait::Worker => event.released.is_some(),
                Wait::Bundle(old) => old != event.bundle_generation,
                Wait::BankLock(old) => {
                    if old == event.bank_lock_generation {
                        false
                    } else if *bank_lock_probes < MAX_BANK_LOCK_WAKE_PROBES
                        && let Some(ctx) = &self.context
                    {
                        *bank_lock_probes += 1;
                        if ctx
                            .bank
                            .rc
                            .accounts
                            .try_any_account_lock_held(self.blocked[position].locks.iter())
                            == Some(true)
                        {
                            re_park_bank_lock = true;
                            false
                        } else {
                            true
                        }
                    } else {
                        true
                    }
                }
                Wait::UntilBank => self.context.as_ref().is_some_and(|ctx| {
                    let b = &self.blocked[position];
                    let estimate = self.model.estimate_with_mode(
                        b.candidate.profile,
                        b.candidate.requested_cost,
                        ctx.bank.slot(),
                        self.use_calibrated_cold_model(),
                    );
                    let remaining = ctx
                        .deadline
                        .saturating_duration_since(event.now)
                        .saturating_sub(self.config.recording_margin);
                    // Reconsider on existing wake events only when new feedback improves fit.
                    (estimate.execution_us < b.candidate.execution_us
                        && Duration::from_micros(estimate.execution_us) <= remaining)
                        || (!estimate.learned
                            && b.candidate.priority_fee >= MIN_PRIORITY_FEE
                            && self.active_cold_arm() == ColdArm::Treatment
                            && self
                                .model
                                .shadow_cold_execution_us(
                                    b.candidate.requested_cost,
                                    ctx.bank.slot(),
                                )
                                .is_some_and(|us| {
                                    us < b.candidate.shadow_time()
                                        && Duration::from_micros(us) <= remaining
                                }))
                }),
            };
        let live = Self::live(container, id);
        if !ready && live {
            if re_park_bank_lock {
                self.blocked[position].wait = Wait::BankLock(event.bank_lock_generation);
            }
            return false;
        }
        self.remove_blocked(position);
        if live {
            let reason = if self.bank_changed {
                count!(self, bank_wakeups, 1);
                WakeReason::Bank
            } else {
                match wait {
                    Wait::Locks => {
                        count!(self, lock_wakeups, 1);
                        WakeReason::Lock
                    }
                    Wait::Worker => {
                        count!(self, worker_wakeups, 1);
                        WakeReason::Worker
                    }
                    Wait::Refund(_) => {
                        count!(self, cost_wakeups, 1);
                        WakeReason::Refund
                    }
                    Wait::Bundle(_) => {
                        count!(self, bundle_rechecks, 1);
                        WakeReason::Bundle
                    }
                    Wait::BankLock(_) => {
                        count!(self, bank_lock_rechecks, 1);
                        WakeReason::BankLock
                    }
                    Wait::UntilBank => {
                        count!(self, time_wakeups, 1);
                        WakeReason::Deadline
                    }
                }
            };
            let state = container.get_mut_transaction_state(id.id).unwrap();
            state.packing_lock_indexed = false;
            state.packing_parked = false;
            state.packing_wake_reason = Some(reason);
            container.push_ids_into_queue(std::iter::once(id));
            self.work_woken = true;
        } else {
            count!(self, stale_ids, 1);
            count!(self, wake_stale_entries, 1);
        }
        true
    }

    fn remove_blocked(&mut self, position: usize) {
        let blocked = self.blocked.swap_remove(position);
        if matches!(blocked.wait, Wait::BankLock(_)) {
            self.bank_lock_parked = self.bank_lock_parked.saturating_sub(1);
            self.sync_bank_lock_waiter();
        }
        if let Some(index) = &mut self.indexed_wake {
            if matches!(blocked.wait, Wait::Locks) {
                let id = blocked.candidate.id;
                index
                    .locks
                    .remove(id, &blocked.locks.writes, &blocked.locks.reads);
                index.lock_positions.remove(&id);
            } else {
                index.other_positions.remove(&position);
            }
            if let Some(moved) = self.blocked.get(position) {
                if matches!(moved.wait, Wait::Locks) {
                    index.lock_positions.insert(moved.candidate.id, position);
                } else {
                    index.other_positions.remove(&self.blocked.len());
                    index.other_positions.insert(position);
                }
            }
        }
    }

    fn candidate<S: StateContainer<Tx>>(
        &mut self,
        container: &mut S,
        id: TransactionPriorityId,
    ) -> Option<Candidate> {
        if !Self::live(container, id) {
            count!(self, stale_ids, 1);
            return None;
        }
        let bank = &self.context.as_ref()?.bank;
        let state = container.get_mut_transaction_state(id.id)?;
        let tx = state.transaction();
        let Ok(configuration) = tx.transaction_configuration(&bank.feature_set) else {
            container.remove_by_id(id.id);
            count!(self, invalid_transactions, 1);
            return None;
        };
        if bank
            .resanitize_transaction_minimally(
                tx,
                state.max_age().sanitized_epoch,
                state.max_age().alt_invalidation_slot,
            )
            .is_err()
        {
            container.remove_by_id(id.id);
            count!(self, invalid_transactions, 1);
            return None;
        }
        let mut probe = StatusProbe::NotChecked;
        if let Some(bam_state) = &self.already_processed_filter
            && bam_disconnected(bam_state)
        {
            let started = Instant::now();
            probe = try_processed_status(bank, tx);
            let elapsed_ns = started.elapsed().as_nanos().min(u128::from(u64::MAX));
            if bam_disconnected(bam_state) {
                count!(self, already_processed_filter_checks, 1);
                count!(
                    self,
                    already_processed_filter_cache_busy,
                    probe == StatusProbe::CacheBusy
                );
                count!(self, already_processed_filter_lookup_ns, elapsed_ns);
            } else {
                probe = StatusProbe::NotChecked;
            }
        }

        let cost = reservation_cost(bank, tx);
        if let StatusProbe::Processed { slot, rooted } = probe
            && self
                .already_processed_filter
                .as_deref()
                .is_some_and(bam_disconnected)
        {
            count!(self, already_processed_filter_hits, 1);
            count!(
                self,
                already_processed_filter_same_slot_hits,
                slot == bank.slot()
            );
            let reason = if rooted {
                count!(self, already_processed_filter_rooted_drops, 1);
                Some("already_processed_rooted")
            } else if tx.get_durable_nonce(true).is_some() {
                // A held nonce would retain its ingress priority claim and could
                // suppress a replacement before the authoritative nonce check.
                count!(self, already_processed_filter_nonce_fallbacks, 1);
                None
            } else if self
                .metrics
                .counters
                .already_processed_filter_unrooted_holds
                == MAX_UNROOTED_STATUS_HOLDS_PER_BANK
            {
                count!(self, already_processed_filter_hold_limit_fallbacks, 1);
                None
            } else {
                count!(self, already_processed_filter_unrooted_holds, 1);
                Some("already_processed_held")
            };
            if reason.is_some() {
                count!(
                    self,
                    already_processed_filter_skipped_priority_fee_lamports,
                    configuration.priority_fee_lamports
                );
                if rooted {
                    container.remove_by_id(id.id);
                } else {
                    // Only this bank has ruled out execution. The controller
                    // flushes held work at the next bank identity transition.
                    container.hold_processed_transaction(id);
                }
                return None;
            }
        }
        let profile = self.model.key(tx);
        let estimate = self.model.estimate_with_mode(
            profile,
            cost.sum(),
            bank.slot(),
            self.use_calibrated_cold_model(),
        );
        let shadow_execution_us = (!estimate.learned)
            .then(|| self.model.shadow_cold_execution_us(cost.sum(), bank.slot()))
            .flatten();
        let reward = transaction_reward(bank, tx, &configuration);
        count!(self, shadow_cold_candidates, shadow_execution_us.is_some());
        let candidate = Candidate {
            id,
            reward,
            priority_fee: configuration.priority_fee_lamports,
            requested_cost: cost.sum(),
            expected_cost: estimate.cost,
            execution_us: estimate.execution_us,
            shadow_execution_us,
            bytes: tx.serialized_size() as u64 + SERIALIZED_BATCH_OVERHEAD,
            profile,
            learned: estimate.learned,
        };
        Some(candidate)
    }

    /// Returns the number of staged admissions cancelled before dispatch.
    fn flush<S: StateContainer<Tx>>(
        &mut self,
        container: &mut S,
        thread: usize,
        slot: Slot,
        now: Instant,
        tail: bool,
        cold_us: Option<u64>,
    ) -> Result<usize, SchedulerError> {
        if self.pending_candidates[thread].is_empty() {
            return Ok(0);
        }
        let (ids, transactions, max_ages, total_cost) = self.common.batches.take_batch(thread);
        let bytes = transactions
            .iter()
            .fold(SERIALIZED_BATCH_OVERHEAD, |sum, tx| {
                sum.saturating_add(tx.serialized_size() as u64)
            });
        let expected_cost = self.pending_candidates[thread]
            .iter()
            .map(|c| c.expected_cost)
            .sum();
        let predicted_us = std::mem::take(&mut self.pending_us[thread]);
        let shadow_predicted_us = std::mem::take(&mut self.pending_shadow_us[thread]);
        let candidates = std::mem::take(&mut self.pending_candidates[thread]);
        let deferrals = std::mem::take(&mut self.pending_deferrals[thread]);
        let paying_wake_since = self.pending_paying_wake_since[thread].take();
        let idle_paying_since = self.pending_idle_paying_since[thread].take();
        let mut packing = self.pending_reservations[thread]
            .take()
            .expect("reserved pending batch");
        let ctx = self.context.as_ref().unwrap();
        let bank = ctx.bank.clone();
        let count = ids.len();
        let deadline = ctx.deadline;
        let bank_available = can_schedule(&bank);
        // Recheck after acquiring locks and reserving cost. Pending time and the
        // worker forecast retain baseline estimates for every subsequent admission.
        let cutoff = deadline
            .checked_sub(self.config.recording_margin)
            .unwrap_or(deadline);
        let cold_trial = cold_us.map(|us| {
            (
                ctx.cold_trial_bank.as_ref().expect("exact treatment bank"),
                us,
            )
        });
        let now = if cold_trial.is_some() {
            now.max(Instant::now())
        } else {
            now
        };
        let worker_start = self.available_at[thread].max(now);
        let fits = match cold_trial {
            Some((trial, us)) => trial.can_start(worker_start, us),
            None => worker_start + Duration::from_micros(predicted_us) <= cutoff,
        };
        if !bank_available || !fits {
            // Planning, lock acquisition and other workers can consume the remaining
            // recording window after admission. Restore work before releasing its
            // queued reservations; it has never been handed to the Consumer.
            if cold_us.is_some() {
                count!(self, final_slot_cold_cancelled_before_dispatch, 1);
            }
            let mut ids = ids;
            let mut transactions = transactions;
            for ((id, tx), candidate) in ids.drain(..).zip(transactions.drain(..)).zip(candidates) {
                let locks = Locks::new(&tx);
                self.common
                    .account_locks
                    .unlock_accounts(locks.iter(), thread);
                container
                    .get_mut_transaction_state(id)
                    .unwrap()
                    .retry_transaction(tx);
                count!(self, cancelled_before_dispatch, 1);
                count!(
                    self,
                    cancelled_priority_fee_lamports,
                    candidate.priority_fee
                );
                self.park(container, candidate, Wait::UntilBank, now);
            }
            drop(packing);
            self.common.recycle_vectors(ids, transactions, max_ages);
            return Ok(count);
        }
        let dispatched_at = Instant::now();
        packing.dispatched_at = dispatched_at;
        if let Some((trial, us)) = cold_trial {
            debug_assert_eq!(count, 1);
            packing.set_cold_trial(trial.clone(), us);
        }
        let batch_id = self
            .common
            .in_flight_tracker
            .track_batch(count, total_cost, thread);
        let work = ConsumeWork {
            target_slot: slot,
            batch_id,
            ids,
            transactions,
            max_ages,
            revert_on_error: false,
            respond_with_extra_info: true,
            admission: Some((bank, smallvec::smallvec![Ok(()); count])),
            packing: Some(Box::new(packing)),
        };
        self.common.consume_work_senders[thread]
            .send(work)
            .map_err(|error| {
                // Preserve the existing immediate reservation release on a failed handoff.
                drop(error);
                SchedulerError::DisconnectedSendChannel("packing worker disconnected")
            })?;
        if let Some(since) = paying_wake_since {
            count!(self, wake_idle_paying_batches, 1);
            count!(
                self,
                wake_idle_paying_ns,
                dispatched_at
                    .duration_since(since)
                    .as_nanos()
                    .min(u128::from(u64::MAX))
            );
        }
        if let Some(since) = idle_paying_since {
            count!(self, idle_paying_batches, 1);
            count!(
                self,
                idle_paying_staging_ns,
                dispatched_at
                    .duration_since(since)
                    .as_nanos()
                    .min(u128::from(u64::MAX))
            );
        }
        self.available_at[thread] =
            self.available_at[thread].max(now) + Duration::from_micros(predicted_us);
        self.shadow_available_at[thread] =
            self.shadow_available_at[thread].max(now) + Duration::from_micros(shadow_predicted_us);
        let predicted_finish_us = self.available_at[thread]
            .saturating_duration_since(dispatched_at)
            .as_micros() as u64;
        let shadow_finish_us = self.shadow_available_at[thread]
            .saturating_duration_since(dispatched_at)
            .as_micros() as u64;
        self.inflight.insert(
            batch_id,
            Inflight {
                thread,
                candidates,
                deferrals,
                reserved_cost: total_cost,
                expected_cost,
                predicted_us,
                shadow_predicted_us,
                cold_trial: cold_us.is_some(),
                predicted_finish_us,
                shadow_finish_us,
                bytes,
                tail,
            },
        );
        if cold_us.is_some() {
            count!(self, final_slot_cold_dispatched, 1);
        }
        count!(self, batches, 1);
        count!(self, batch_transactions, count);
        count!(self, batch_bytes, bytes);
        Ok(0)
    }

    fn pacing_budget(
        &self,
        bank: &Bank,
        candidates: &[Candidate],
        queue_size: usize,
        now: Instant,
        bypass_active: bool,
    ) -> u64 {
        let ctx = self.context.as_ref().unwrap();
        let reserved: u64 = self.inflight.values().map(|w| w.reserved_cost).sum();
        let predicted: u64 = self.inflight.values().map(|w| w.expected_cost).sum();
        let used = bank
            .read_cost_tracker()
            .unwrap()
            .block_cost()
            .saturating_sub(reserved)
            .saturating_add(predicted);
        let limit = bank.read_cost_tracker().unwrap().get_block_limit();
        let slot_duration = Duration::from_nanos_u128(bank.ns_per_slot);
        let fill = self
            .fill_time
            .map(|d| d.min(slot_duration.saturating_sub(self.config.recording_margin)));
        let mut target = match fill {
            Some(fill) if !fill.is_zero() => {
                let linear = ((u128::from(limit)
                    * now.saturating_duration_since(ctx.start).as_nanos())
                    / fill.as_nanos())
                .min(u128::from(limit)) as u64;
                if bypass_active {
                    // Under auction bypass the queue stays shallow (< lookahead), so enforce
                    // linear fill_time pacing with a 12.5% burst cushion instead of unlocking
                    // the whole block limit. High-value candidates override soft pacing
                    // individually during admission.
                    linear.saturating_add(limit / 8).min(limit)
                } else {
                    linear
                }
            }
            _ => limit,
        };
        if !bypass_active {
            // Quiet queues have little option value. Valuable bursts can use capacity early.
            let c = &self.metrics.counters;
            let valuable = candidates.iter().any(|tx| {
                c.committed_cost_units != 0
                    && u128::from(tx.reward) * u128::from(c.committed_cost_units)
                        > u128::from(c.committed_reward_lamports) * u128::from(tx.expected_cost)
            });
            if queue_size < self.config.lookahead || valuable {
                target = limit;
            }
        }
        if self.inflight.is_empty() && used == 0 {
            target = target.max(
                candidates
                    .iter()
                    .map(|c| c.expected_cost)
                    .max()
                    .unwrap_or(0),
            );
        }
        target.saturating_sub(used)
    }

    fn schedule_at<S: StateContainer<Tx>>(
        &mut self,
        container: &mut S,
        slot: Slot,
        now: Instant,
    ) -> Result<SchedulingSummary, SchedulerError> {
        let started = Instant::now();
        let result = self.schedule_inner(container, slot, now, started);
        if self
            .context
            .as_ref()
            .is_some_and(|ctx| ctx.bank.slot() == slot)
        {
            count!(
                self,
                scheduling_us,
                started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64
            );
            self.metrics.maybe_report(now);
        }
        result
    }

    fn schedule_inner<S: StateContainer<Tx>>(
        &mut self,
        container: &mut S,
        slot: Slot,
        now: Instant,
        started: Instant,
    ) -> Result<SchedulingSummary, SchedulerError> {
        let summary = SchedulingSummary {
            starting_queue_size: container.queue_size(),
            starting_buffer_size: container.buffer_size(),
            ..SchedulingSummary::default()
        };
        let Some(ctx) = &self.context else {
            return Ok(summary);
        };
        if ctx.bank.slot() != slot || !can_schedule(&ctx.bank) {
            return Ok(summary);
        }
        let bank = ctx.bank.clone();
        let deadline = ctx.deadline;
        // Record local exposure even when no candidate qualifies. Preserve it through drain.
        match self.active_cold_arm() {
            ColdArm::Control => self.metrics.counters.final_slot_cold_arm = 1,
            ColdArm::Treatment => self.metrics.counters.final_slot_cold_arm = 2,
            ColdArm::Off => (),
        }
        count!(self, passes, 1);
        self.wake(container, None, now);
        let current = now + started.elapsed();
        let remaining = deadline
            .saturating_duration_since(current)
            .saturating_sub(self.config.recording_margin);
        let tail = remaining <= self.config.tail_window;
        if remaining.is_zero() {
            return Ok(summary);
        }
        let bypass_active = self.auction_bypass_active();
        let nonce_dwell_ready = self
            .earliest_nonce_dwell
            .is_some_and(|ready_at| now >= ready_at);
        let auction_waiting = !tail
            && self.last_auction.is_some_and(|last| {
                now.saturating_duration_since(last) < self.config.auction_interval
            });
        let mut woke_for_pacing_exception = false;
        if auction_waiting {
            let (queue_changed, exception_only_wake) =
                if let Some((stalled_max, stalled_exceptions)) = self.pacing_stalled {
                    let raised_max = container
                        .get_min_max_priority()
                        .is_some_and(|(_, max_priority)| max_priority > stalled_max);
                    let exception_arrived = container.pacing_exception_arrivals()
                        != stalled_exceptions
                        && self.unproductive_pacing_exception_wakes
                            < MAX_UNPRODUCTIVE_PACING_EXCEPTION_WAKES;
                    (
                        raised_max || exception_arrived,
                        !raised_max && exception_arrived,
                    )
                } else {
                    (
                        self.stalled_queue.is_none_or(|state| {
                            state != (container.queue_size(), container.get_min_max_priority())
                        }),
                        false,
                    )
                };
            let elapsed_since_auction = self
                .last_auction
                .map_or(self.config.auction_interval, |last| {
                    now.saturating_duration_since(last)
                });
            let busy_coalesced = elapsed_since_auction >= self.busy_coalesce
                || container.queue_size() >= self.config.batch_transactions;
            let has_idle = self.has_idle_worker();
            let bypass = !container.is_empty()
                && bypass_active
                && (self.budget_exhausted_prev_pass
                    || (nonce_dwell_ready && (has_idle || busy_coalesced))
                    || (has_idle && (self.completion_ready || self.work_woken || queue_changed))
                    || (busy_coalesced && (self.completion_ready || self.work_woken)));
            if bypass {
                woke_for_pacing_exception = exception_only_wake
                    && has_idle
                    && !self.budget_exhausted_prev_pass
                    && !nonce_dwell_ready
                    && !self.completion_ready
                    && !self.work_woken;
                count!(self, auction_bypasses, 1);
            } else {
                count!(self, auction_waits, 1);
                return Ok(summary);
            }
        } else {
            self.unproductive_pacing_exception_wakes = 0;
        }
        self.completion_ready = false;
        self.work_woken = false;
        self.budget_exhausted_prev_pass = false;
        self.earliest_nonce_dwell = None;
        self.pacing_stalled = None;
        self.last_auction = Some(now);
        let mut budget_exhausted = false;
        let mut candidates = Vec::with_capacity(self.config.lookahead);
        let mut dwell_requeue = Vec::new();
        let dwell_enabled = !tail && bypass_active && !self.nonce_dwell.is_zero();
        let max_dwell_scan = self.config.lookahead.max(MAX_NONCE_DWELL_SCAN);
        let queue_before_scan = container.queue_size();
        while candidates.len() < self.config.lookahead && !container.is_empty() {
            // Leave time for planning and admission. Spending the entire budget
            // extracting candidates would systematically dispatch only one per pass.
            if started.elapsed() >= self.config.planning_time / 3 {
                count!(self, planning_budget_exhausted, 1);
                budget_exhausted = true;
                break;
            }
            let Some(id) = container.pop() else {
                break;
            };
            if dwell_enabled
                && let Some(state) = container.get_mut_transaction_state(id.id)
                && state.arrival_order() == id.arrival_order
                && state.priority() == id.priority
                && state.nonce_address().is_some()
            {
                state.packing_nonce_dwell_in_hold = false;
                let ready_at = *state
                    .packing_nonce_dwell_until
                    .get_or_insert_with(|| now + self.nonce_dwell);
                if now < ready_at {
                    count!(self, nonce_dwell_deferrals, 1);
                    self.earliest_nonce_dwell = Some(
                        self.earliest_nonce_dwell
                            .map_or(ready_at, |old| old.min(ready_at)),
                    );
                    dwell_requeue.push(id);
                    if dwell_requeue.len() >= max_dwell_scan {
                        break;
                    }
                    continue;
                }
            }
            count!(self, scanned, 1);
            if let Some(candidate) = self.candidate(container, id) {
                candidates.push(candidate);
            }
        }
        let own_bytes: u64 = self.inflight.values().map(|w| w.bytes).sum();
        let bytes_remaining = bank
            .entry_bytes_budget()
            .slot_limit()
            .saturating_sub(bank.entry_bytes_budget().consumed())
            .saturating_sub(own_bytes);
        let (block_limit, cost_remaining, initial_refund_generation) = {
            let tracker = bank.read_cost_tracker().unwrap();
            let generation = self
                .context
                .as_ref()
                .unwrap()
                .refunds
                .load(Ordering::Acquire);
            let limit = tracker.get_block_limit();
            (
                limit,
                limit.saturating_sub(tracker.block_cost()),
                generation,
            )
        };
        let mut budget = self.pacing_budget(
            &bank,
            &candidates,
            summary.starting_queue_size,
            now,
            bypass_active,
        );
        let remaining_us = remaining.as_micros().min(u128::from(u64::MAX)) as u64;
        let limits = PlanLimits {
            cost: cost_remaining,
            bytes: bytes_remaining,
            execution_us: remaining_us.saturating_mul(self.available_at.len() as u64),
        };
        let plan = plan::plan(&candidates, limits, tail);
        count!(self, planned, plan.indices.len());
        count!(self, pair_replacements, plan.swaps);
        count!(
            self,
            planned_reward_lamports,
            plan.reward.min(u128::from(u64::MAX)) as u64
        );
        let mut order = plan.indices;
        let chosen: AHashSet<_> = order.iter().copied().collect();
        // Backfill candidates outside the initial plan if reservations or locks changed its fit.
        order.extend((0..candidates.len()).filter(|i| !chosen.contains(i)));
        let mut scheduled = 0;
        let mut conflicts = 0;
        let mut workers = 0;
        let mut requeue = Vec::new();
        let mut pacing_deferred = false;
        let mut cached_remaining_cost = Some((cost_remaining, initial_refund_generation));
        let mut local_bytes = bytes_remaining;
        let mut attempted = false;
        for index in order {
            let c = candidates[index].clone();
            let current = now + started.elapsed();
            let remaining = deadline
                .saturating_duration_since(current)
                .saturating_sub(self.config.recording_margin);
            let remaining_us = remaining.as_micros().min(u128::from(u64::MAX)) as u64;
            if started.elapsed() >= self.config.planning_time && attempted {
                requeue.push(c.id);
                count!(self, planning_budget_exhausted, 1);
                budget_exhausted = true;
                continue;
            }
            attempted = true;
            if !Self::live(container, c.id) {
                count!(self, stale_ids, 1);
                continue;
            }
            let mut cold_us = None;
            if c.execution_us > remaining_us
                && c.priority_fee >= MIN_PRIORITY_FEE
                && let Some(estimate) = c.shadow_execution_us.filter(|&us| us <= remaining_us)
            {
                let arm = self.active_cold_arm();
                if arm != ColdArm::Off {
                    count!(self, final_slot_cold_fit_attempts, 1);
                    let idle = (0..self.pending_candidates.len())
                        .any(|thread| self.worker_is_idle_for_cold_trial(thread));
                    count!(self, final_slot_cold_fit_idle_attempts, idle);
                    count!(
                        self,
                        final_slot_cold_fit_priority_fee_lamports,
                        c.priority_fee
                    );
                }
                if arm == ColdArm::Treatment {
                    cold_us = Some(estimate);
                }
            }
            if cold_us.is_none() && c.execution_us > remaining_us {
                if c.shadow_time() <= remaining_us {
                    count!(self, shadow_deadline_fit_attempts, 1);
                    count!(
                        self,
                        shadow_deadline_fit_priority_fee_lamports,
                        c.priority_fee
                    );
                }
                count!(self, deadline_deferral_attempts, 1);
                count!(
                    self,
                    deadline_deferred_priority_fee_lamports,
                    c.priority_fee
                );
                self.park(container, c, Wait::UntilBank, now);
                continue;
            }
            if c.bytes > local_bytes {
                count!(self, bytes_deferral_attempts, 1);
                self.park(container, c, Wait::Worker, current);
                continue;
            }
            if c.expected_cost > budget {
                // Pacing must not disguise a temporary hard-limit shortfall as
                // ordinary queued work and repeatedly rescan it until a refund.
                let read_remaining_cost = || {
                    let tracker = bank.read_cost_tracker().unwrap();
                    let generation = self
                        .context
                        .as_ref()
                        .unwrap()
                        .refunds
                        .load(Ordering::Acquire);
                    (
                        tracker
                            .get_block_limit()
                            .saturating_sub(tracker.block_cost()),
                        generation,
                    )
                };
                let was_cached = cached_remaining_cost.is_some();
                let (mut remaining_cost, mut generation) =
                    *cached_remaining_cost.get_or_insert_with(read_remaining_cost);
                if was_cached && c.requested_cost > remaining_cost {
                    // Refresh once before parking so a concurrent refund is not missed.
                    (remaining_cost, generation) = read_remaining_cost();
                    cached_remaining_cost = Some((remaining_cost, generation));
                }
                if c.requested_cost > remaining_cost {
                    count!(self, cost_deferral_attempts, 1);
                    count!(self, block_cost_deferral_attempts, 1);
                    count!(self, cost_deferred_priority_fee_lamports, c.priority_fee);
                    self.park(container, c, Wait::Refund(generation), now);
                    continue;
                }
                if !(bypass_active && (tail || self.bypasses_soft_pacing(&c, block_limit))) {
                    count!(self, pacing_deferral_attempts, 1);
                    pacing_deferred = true;
                    requeue.push(c.id);
                    continue;
                }
            }
            let locks = Locks::new(container.get_transaction(c.id.id).unwrap());
            // A lower-ranked conflicting transaction must not extend a blocked valuable chain.
            if self.blocked.iter().take(self.config.lookahead).any(|b| {
                matches!(b.wait, Wait::Locks)
                    && b.candidate.density_cmp(&c, tail).is_gt()
                    && b.locks.conflicts(&locks)
            }) {
                count!(self, priority_guard_deferral_attempts, 1);
                self.park(container, c, Wait::Worker, current);
                continue;
            }
            let mut allowed = ThreadSet::any(self.available_at.len());
            let mut worker_rejections = 0;
            let mut shadow_fit = false;
            let mut shadow_idle_fit = false;
            for thread in 0..self.available_at.len() {
                let batches = self
                    .inflight
                    .values()
                    .filter(|w| w.thread == thread)
                    .count();
                let queued = self.available_at[thread].saturating_duration_since(current);
                let finish = self.available_at[thread].max(current)
                    + Duration::from_micros(
                        self.pending_us[thread].saturating_add(cold_us.unwrap_or(c.execution_us)),
                    );
                // A trial has one exclusive batch credit. Never append it to staged work.
                let credit_exhausted = batches >= self.config.max_batches_per_worker
                    || (cold_us.is_some() && !self.worker_is_idle_for_cold_trial(thread));
                let mut rejected = (u8::from(credit_exhausted) * WORKER_CREDIT)
                    | (u8::from(queued >= self.config.queue_horizon) * WORKER_HORIZON)
                    | (u8::from(finish > current + remaining) * WORKER_FINISH);
                if rejected == 0 && self.common.consume_work_senders[thread].is_full() {
                    rejected = WORKER_CHANNEL;
                }
                if rejected != 0 {
                    allowed.remove(thread);
                    worker_rejections |= rejected;
                    if rejected & (WORKER_CREDIT | WORKER_CHANNEL) == 0 {
                        let shadow_queued =
                            self.shadow_available_at[thread].saturating_duration_since(current);
                        let shadow_finish = self.shadow_available_at[thread].max(current)
                            + Duration::from_micros(
                                self.pending_shadow_us[thread].saturating_add(c.shadow_time()),
                            );
                        if shadow_queued < self.config.queue_horizon
                            && shadow_finish <= current + remaining
                            && !self.common.consume_work_senders[thread].is_full()
                        {
                            shadow_fit = true;
                            shadow_idle_fit |= batches == 0;
                        }
                    }
                }
            }
            if allowed.is_empty() {
                workers += 1;
                count!(self, worker_deferral_attempts, 1);
                count!(
                    self,
                    worker_credit_deferral_attempts,
                    worker_rejections & WORKER_CREDIT != 0
                );
                count!(
                    self,
                    worker_horizon_deferral_attempts,
                    worker_rejections & WORKER_HORIZON != 0
                );
                count!(
                    self,
                    worker_finish_deferral_attempts,
                    worker_rejections & WORKER_FINISH != 0
                );
                count!(
                    self,
                    worker_channel_deferral_attempts,
                    worker_rejections & WORKER_CHANNEL != 0
                );
                if shadow_fit {
                    count!(self, shadow_worker_fit_attempts, 1);
                    count!(
                        self,
                        shadow_worker_fit_priority_fee_lamports,
                        c.priority_fee
                    );
                    count!(
                        self,
                        shadow_worker_fit_idle_paying_attempts,
                        shadow_idle_fit && c.priority_fee != 0
                    );
                }
                self.park(container, c, Wait::Worker, current);
                continue;
            }
            let bundle_generation = self.bundle_locker.release_watch().generation();
            let bundle = self.bundle_locker.account_locks();
            let hash_conflict = bundle
                .contains_pending_tx(container.get_transaction(c.id.id).unwrap().message_hash());
            let bundle_conflict = hash_conflict
                || locks.writes.iter().any(|k| {
                    bundle.write_locks().contains_key(k) || bundle.read_locks().contains_key(k)
                })
                || locks
                    .reads
                    .iter()
                    .any(|k| bundle.write_locks().contains_key(k));
            if bundle_conflict {
                drop(bundle);
                conflicts += 1;
                count!(self, bundle_conflict_deferral_attempts, 1);
                if hash_conflict {
                    count!(self, bundle_hash_conflict_deferral_attempts, 1);
                }
                self.park(container, c, Wait::Bundle(bundle_generation), now);
                continue;
            }
            let available = &self.available_at;
            let pending_us = &self.pending_us;
            let thread =
                self.common
                    .account_locks
                    .try_lock_accounts(locks.iter(), allowed, |set| {
                        set.contained_threads_iter()
                            .min_by_key(|&thread| {
                                (
                                    available[thread].max(now)
                                        + Duration::from_micros(pending_us[thread]),
                                    thread,
                                )
                            })
                            .unwrap()
                    });
            drop(bundle);
            let thread = match thread {
                Ok(thread) => thread,
                Err(error) => {
                    match error {
                        TryLockError::MultipleConflicts => {
                            conflicts += 1;
                            count!(self, conflict_deferral_attempts, 1);
                        }
                        TryLockError::ThreadNotAllowed => {
                            workers += 1;
                            count!(self, worker_deferral_attempts, 1);
                            count!(self, worker_affinity_deferral_attempts, 1);
                        }
                    }
                    self.park(
                        container,
                        c,
                        if matches!(error, TryLockError::MultipleConflicts) {
                            Wait::Locks
                        } else {
                            Wait::Worker
                        },
                        current,
                    );
                    continue;
                }
            };
            let bytes = c.bytes - SERIALIZED_BATCH_OVERHEAD;
            let flush_bytes = self.common.batches.entry_bytes()[thread].saturating_add(bytes) + 8
                > self.config.batch_bytes;
            let flush_time = self.pending_us[thread].saturating_add(c.execution_us)
                > self.config.queue_horizon.as_micros() as u64;
            if !self.pending_candidates[thread].is_empty() && (flush_bytes || flush_time) {
                if flush_bytes {
                    count!(self, batch_flush_bytes, 1);
                } else {
                    count!(self, batch_flush_time, 1);
                }
                scheduled -=
                    self.flush(container, thread, slot, now + started.elapsed(), tail, None)?;
                if self
                    .inflight
                    .values()
                    .filter(|w| w.thread == thread)
                    .count()
                    >= self.config.max_batches_per_worker
                {
                    self.common
                        .account_locks
                        .unlock_accounts(locks.iter(), thread);
                    count!(self, worker_deferral_attempts, 1);
                    count!(self, worker_credit_deferral_attempts, 1);
                    count!(self, worker_post_flush_credit_deferral_attempts, 1);
                    self.park(container, c, Wait::Worker, current);
                    continue;
                }
            }
            let tx = container.get_transaction(c.id.id).unwrap();
            let cost = reservation_cost(&bank, tx);
            let (admitted, generation) = {
                let mut tracker = bank.write_cost_tracker().unwrap();
                let generation = self
                    .context
                    .as_ref()
                    .unwrap()
                    .refunds
                    .load(Ordering::Acquire);
                (
                    tracker
                        .try_add(&cost, locks.writes.iter())
                        .map(|_| tracker.add_transactions_in_flight(1)),
                    generation,
                )
            };
            if let Err(error) = admitted {
                self.common
                    .account_locks
                    .unlock_accounts(locks.iter(), thread);
                count!(self, cost_deferral_attempts, 1);
                count!(self, cost_deferred_priority_fee_lamports, c.priority_fee);
                match error {
                    CostTrackerError::WouldExceedBlockMaxLimit => {
                        cached_remaining_cost = None;
                        count!(self, block_cost_deferral_attempts, 1);
                    }
                    CostTrackerError::WouldExceedAccountMaxLimit => {
                        count!(self, account_cost_deferral_attempts, 1)
                    }
                    _ => count!(self, data_cost_deferral_attempts, 1),
                }
                self.park(container, c, Wait::Refund(generation), now);
                continue;
            }
            cached_remaining_cost = None;
            let state = container.get_mut_transaction_state(c.id.id).unwrap();
            let deferrals = state.packing_deferrals();
            let wake_reason = state.packing_wake_reason.take();
            if c.priority_fee != 0
                && self.common.in_flight_tracker.num_in_flight_per_thread()[thread] == 0
            {
                // This candidate passed the real lock and capacity checks.
                let staged_at = Instant::now();
                count!(self, idle_paying_admissions, 1);
                self.pending_idle_paying_since[thread].get_or_insert(staged_at);
                if wake_reason.is_some() {
                    self.pending_paying_wake_since[thread].get_or_insert(staged_at);
                }
            }
            if let Some(reason) = wake_reason {
                match reason {
                    WakeReason::Lock => count!(self, wake_lock_admissions, 1),
                    WakeReason::Worker => count!(self, wake_worker_admissions, 1),
                    WakeReason::Refund => count!(self, wake_refund_admissions, 1),
                    WakeReason::Bundle => count!(self, wake_bundle_admissions, 1),
                    WakeReason::BankLock => count!(self, wake_bank_lock_admissions, 1),
                    WakeReason::Deadline => count!(self, wake_deadline_admissions, 1),
                    WakeReason::Bank => count!(self, wake_bank_admissions, 1),
                }
            }
            let (tx, age) = state.take_transaction_for_scheduling();
            let guard = self.pending_reservations[thread]
                .get_or_insert_with(|| PackingWork::new(bank.clone(), now));
            guard.push(cost, locks.writes);
            self.common.batches.add_transaction_to_batch(
                thread,
                c.id.id,
                tx,
                age,
                c.requested_cost,
                bytes,
            );
            self.pending_us[thread] = self.pending_us[thread].saturating_add(c.execution_us);
            self.pending_shadow_us[thread] =
                self.pending_shadow_us[thread].saturating_add(c.shadow_time());
            self.pending_deferrals[thread].push(deferrals);
            self.pending_candidates[thread].push(c.clone());
            scheduled += 1;
            count!(self, admitted, 1);
            count!(
                self,
                shadow_cold_admissions,
                c.shadow_execution_us.is_some()
            );
            count!(self, admitted_reward_lamports, c.reward);
            count!(self, admitted_priority_fee_lamports, c.priority_fee);
            count!(self, requested_cost_units, c.requested_cost);
            count!(self, predicted_cost_units, c.expected_cost);
            if c.learned {
                count!(self, learned_estimates, 1);
            } else {
                count!(self, fallback_estimates, 1);
            }
            if tail {
                count!(self, tail_admitted, 1);
            }
            if cold_us.is_some() {
                let cancelled = self.flush(
                    container,
                    thread,
                    slot,
                    now + started.elapsed(),
                    tail,
                    cold_us,
                )?;
                if cancelled != 0 {
                    // This singleton was refunded. Backfill can use both its cost
                    // and its bytes in this pass, even if no worker will finish.
                    debug_assert_eq!(cancelled, 1);
                    scheduled -= cancelled;
                    continue;
                }
            } else if self.pending_candidates[thread].len() >= self.config.batch_transactions {
                count!(self, batch_flush_full, 1);
                scheduled -=
                    self.flush(container, thread, slot, now + started.elapsed(), tail, None)?;
            } else if self.common.batches.entry_bytes()[thread] + 8 >= self.config.batch_bytes {
                count!(self, batch_flush_bytes, 1);
                scheduled -=
                    self.flush(container, thread, slot, now + started.elapsed(), tail, None)?;
            }
            budget = budget.saturating_sub(c.expected_cost);
            local_bytes = local_bytes.saturating_sub(c.bytes);
            self.metrics.counters.max_worker_queue_us =
                self.metrics.counters.max_worker_queue_us.max(
                    self.available_at[thread]
                        .saturating_duration_since(now)
                        .as_micros()
                        .min(u128::from(u64::MAX)) as u64
                        + self.pending_us[thread],
                );
        }
        for thread in 0..self.available_at.len() {
            if !self.pending_candidates[thread].is_empty() {
                count!(self, batch_flush_pass, 1);
                scheduled -=
                    self.flush(container, thread, slot, now + started.elapsed(), tail, None)?;
            }
        }
        let only_deferred_left =
            (!requeue.is_empty() || !dwell_requeue.is_empty()) && container.is_empty();
        container.push_ids_into_queue(requeue.into_iter().chain(dwell_requeue));
        let made_progress = scheduled > 0 || container.queue_size() < queue_before_scan;
        self.budget_exhausted_prev_pass =
            budget_exhausted && made_progress && !container.is_empty();
        let stalled = (!made_progress
            || (!budget_exhausted && (scheduled == 0 || only_deferred_left)))
            && !container.is_empty();
        self.stalled_queue =
            stalled.then(|| (container.queue_size(), container.get_min_max_priority()));
        self.pacing_stalled = if stalled && pacing_deferred {
            container
                .get_min_max_priority()
                .map(|(_, max_priority)| (max_priority, container.pacing_exception_arrivals()))
        } else {
            None
        };
        if scheduled > 0 {
            self.unproductive_pacing_exception_wakes = 0;
        } else if woke_for_pacing_exception {
            self.unproductive_pacing_exception_wakes =
                self.unproductive_pacing_exception_wakes.saturating_add(1);
        }
        self.metrics.counters.model_profiles = self.model.len() as u64;
        self.refresh_gauges();
        Ok(SchedulingSummary {
            num_scheduled: scheduled,
            num_unschedulable_conflicts: conflicts,
            num_unschedulable_threads: workers,
            ..summary
        })
    }
}

impl<Tx: TransactionWithMeta> Scheduler<Tx> for PackingScheduler<Tx> {
    fn set_scheduling_context(&mut self, bank: &Arc<Bank>, now: Instant, deadline: Instant) {
        if let Some(ctx) = &mut self.context {
            if u64::from(ctx.bank.bank_id()) == u64::from(bank.bank_id()) {
                if deadline < ctx.deadline
                    && let Some(trial) = &ctx.cold_trial_bank
                {
                    trial.tighten_cutoff(
                        deadline
                            .checked_sub(self.config.recording_margin)
                            .unwrap_or(now),
                    );
                }
                ctx.deadline = ctx.deadline.min(deadline);
                // A newly observed earlier cutoff must also advance pacing;
                // otherwise its fill target could still lie beyond recording.
                ctx.start = ctx
                    .deadline
                    .checked_sub(Duration::from_nanos_u128(bank.ns_per_slot))
                    .unwrap_or(ctx.start);
                return;
            }
            // Controller drains before switching banks. A direct caller gets the same guard.
            if !self.inflight.is_empty() {
                return;
            }
            if ctx.bank.epoch() != bank.epoch()
                || bank.slot() <= ctx.bank.slot()
                || !Arc::ptr_eq(&ctx.bank.feature_set, &bank.feature_set)
            {
                self.model.clear();
            }
        } else if self
            .last_cold_model_epoch
            .is_some_and(|epoch| epoch != bank.epoch())
            || self.last_model_slot.is_some_and(|slot| bank.slot() <= slot)
            || self
                .last_model_feature_set
                .as_ref()
                .is_some_and(|fs| !Arc::ptr_eq(fs, &bank.feature_set))
        {
            self.model.clear();
        }
        self.last_cold_model_epoch = Some(bank.epoch());
        self.last_model_slot = Some(bank.slot());
        self.last_model_feature_set = Some(bank.feature_set.clone());
        self.refresh_gauges();
        self.metrics
            .set_bank(bank.slot(), u64::from(bank.bank_id()));
        let duration = Duration::from_nanos_u128(bank.ns_per_slot);
        let refunds = bank.read_cost_tracker().unwrap().shared_refund_generation();
        let cold_trial_bank = self
            .final_slot_cold_estimator
            .as_ref()
            .filter(|_| {
                self.latest_cold_bam_bank
                    .is_none_or(|latest| u64::from(bank.bank_id()) > latest)
            })
            .and_then(|(bam, mode)| {
                ColdTrialBank::for_slot_with_mode(
                    bank.slot(),
                    now,
                    deadline
                        .checked_sub(self.config.recording_margin)
                        .unwrap_or(now),
                    bam,
                    *mode,
                )
            })
            .map(Arc::new);
        self.context = Some(BankContext {
            cold_trial_bank,
            bank: bank.clone(),
            deadline,
            start: deadline.checked_sub(duration).unwrap_or(now),
            refunds,
        });
        self.bank_changed = true;
        self.available_at.fill(now);
        self.shadow_available_at.fill(now);
        self.last_auction = None;
        self.completion_ready = false;
        self.work_woken = false;
        self.budget_exhausted_prev_pass = false;
        self.stalled_queue = None;
        self.pacing_stalled = None;
        self.unproductive_pacing_exception_wakes = 0;
        self.earliest_nonce_dwell = None;
        self.refresh_gauges();
    }

    fn clear_scheduling_context<S: StateContainer<Tx>>(&mut self, container: &mut S) {
        if self.context.is_none() || !self.inflight.is_empty() {
            return;
        }
        self.bank_changed = true;
        self.wake(container, None, Instant::now());
        self.refresh_gauges();
        self.metrics.finish();
        if self.calibrated_cold_model.is_some()
            && let Some(ctx) = &self.context
        {
            self.last_cold_model_epoch = Some(ctx.bank.epoch());
            self.last_model_slot = Some(ctx.bank.slot());
            self.last_model_feature_set = Some(ctx.bank.feature_set.clone());
        }
        self.context = None;
        self.completion_ready = false;
        self.work_woken = false;
        self.budget_exhausted_prev_pass = false;
        self.stalled_queue = None;
        self.pacing_stalled = None;
        self.unproductive_pacing_exception_wakes = 0;
        self.earliest_nonce_dwell = None;
        if self.calibrated_cold_model.is_none() {
            self.model.clear();
        }
        self.sync_bank_lock_waiter();
    }

    fn manages_cost_budget(&self) -> bool {
        true
    }

    fn schedule<S: StateContainer<Tx>>(
        &mut self,
        container: &mut S,
        slot: Slot,
        _budget: u64,
    ) -> Result<SchedulingSummary, SchedulerError> {
        self.schedule_at(container, slot, Instant::now())
    }

    fn has_in_flight_transactions(&self) -> bool {
        !self.inflight.is_empty()
    }
    fn scheduling_common_mut(&mut self) -> &mut SchedulingCommon<Tx> {
        &mut self.common
    }

    fn receive_completed(
        &mut self,
        container: &mut impl StateContainer<Tx>,
        decision: &BufferedPacketsDecision,
    ) -> Result<(usize, usize), SchedulerError> {
        self.observe_cold_bam(decision);
        if self.bam_connected() && self.bank_lock_parked > 0 {
            self.release_bank_lock_parked(container);
        }
        let mut finished = 0;
        let mut retried = 0;
        loop {
            let mut result = match self.common.finished_consume_work_receiver.try_recv() {
                Ok(result) => result,
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    return Err(SchedulerError::DisconnectedRecvChannel(
                        "packing completion disconnected",
                    ));
                }
            };
            let Some(info) = self.inflight.remove(&result.work.batch_id) else {
                continue;
            };
            let mut released = Locks::default();
            for tx in &result.work.transactions {
                let keys = Locks::new(tx);
                released.writes.extend(keys.writes);
                released.reads.extend(keys.reads);
            }
            self.common
                .complete_batch(result.work.batch_id, &result.work.transactions);
            // A worker returning unopened work still owns the original reservation.
            // Dropping its guard releases it before any retry can be admitted.
            let execution_us = result
                .work
                .packing
                .as_ref()
                .map(|p| p.service_us)
                .unwrap_or(0);
            let execution_started = result.work.packing.as_ref().is_some_and(|p| p.started);
            if let Some(p) = &mut result.work.packing {
                p.finish_queue_wait();
                if info.cold_trial && p.started {
                    count!(self, final_slot_cold_started, 1);
                    count!(self, final_slot_cold_estimated_us, info.shadow_predicted_us);
                    count!(self, final_slot_cold_service_us, p.service_us);
                    count!(
                        self,
                        final_slot_cold_service_underestimates,
                        p.service_us > info.shadow_predicted_us
                    );
                }
                count!(self, execution_us, p.execution_us);
                count!(self, queue_us, p.queue_us);
                count!(self, record_us, p.record_us);
                count!(self, service_us, p.service_us);
                if p.started && info.predicted_us != info.shadow_predicted_us {
                    count!(self, shadow_service_samples, 1);
                    count!(self, shadow_actual_service_us, p.service_us);
                    count!(
                        self,
                        shadow_live_service_error_us,
                        info.predicted_us.abs_diff(p.service_us)
                    );
                    count!(
                        self,
                        shadow_service_error_us,
                        info.shadow_predicted_us.abs_diff(p.service_us)
                    );
                    count!(
                        self,
                        shadow_live_service_underestimates,
                        info.predicted_us < p.service_us
                    );
                    count!(
                        self,
                        shadow_service_underestimates,
                        info.shadow_predicted_us < p.service_us
                    );
                }
                if p.started && info.predicted_finish_us != info.shadow_finish_us {
                    let actual = p.queue_us.saturating_add(p.service_us);
                    count!(self, shadow_finish_samples, 1);
                    count!(self, shadow_actual_finish_us, actual);
                    count!(
                        self,
                        shadow_live_finish_error_us,
                        info.predicted_finish_us.abs_diff(actual)
                    );
                    count!(
                        self,
                        shadow_finish_error_us,
                        info.shadow_finish_us.abs_diff(actual)
                    );
                    count!(
                        self,
                        shadow_live_finish_underestimates,
                        info.predicted_finish_us < actual
                    );
                    count!(
                        self,
                        shadow_finish_underestimates,
                        info.shadow_finish_us < actual
                    );
                }
                self.metrics.counters.max_service_us =
                    self.metrics.counters.max_service_us.max(p.service_us);
                self.metrics.counters.max_queue_us =
                    self.metrics.counters.max_queue_us.max(p.queue_us);
                self.metrics.counters.max_record_us =
                    self.metrics.counters.max_record_us.max(p.record_us);
            }
            let work_bank_id = result.work.packing.as_ref().map(|work| work.bank_id());
            result.work.packing.take();
            result.work.admission = None;
            let has_worker_feedback = result.extra_info.is_some();
            let details = result.extra_info.take().unwrap_or_else(|| {
                vec![
                    TransactionResult::NotCommitted(NotCommittedReason::PohTimeout);
                    info.candidates.len()
                ]
            });
            let mut actual_costs = Vec::with_capacity(details.len());
            for (tx, detail) in result.work.transactions.iter().zip(&details) {
                let cost = match detail {
                    TransactionResult::Committed(c) => {
                        CostModel::calculate_cost_for_executed_transaction(
                            tx,
                            u64::from(c.cus_consumed),
                            c.loaded_accounts_data_size,
                            &self.context.as_ref().unwrap().bank.feature_set,
                        )
                        .sum()
                    }
                    _ => 0,
                };
                actual_costs.push(cost);
            }
            let total_actual: u64 = actual_costs.iter().sum();
            for (index, ((id, tx), c)) in result
                .work
                .ids
                .drain(..)
                .zip(result.work.transactions.drain(..))
                .zip(&info.candidates)
                .enumerate()
            {
                finished += 1;
                match details.get(index) {
                    Some(TransactionResult::Committed(committed)) => {
                        let actual = actual_costs[index];
                        let time = if total_actual == 0 {
                            0
                        } else {
                            (u128::from(execution_us) * u128::from(actual)
                                / u128::from(total_actual)) as u64
                        };
                        self.model
                            .observe(c.profile, actual, time, result.work.target_slot);
                        if !c.learned && execution_started {
                            self.model.observe_cold_time(
                                c.requested_cost,
                                time,
                                result.work.target_slot,
                            );
                        }
                        if info.cold_trial {
                            count!(self, final_slot_cold_committed, 1);
                            count!(
                                self,
                                final_slot_cold_committed_priority_fee_lamports,
                                c.priority_fee
                            );
                        }
                        count!(self, committed, 1);
                        count!(self, committed_cost_units, actual);
                        count!(self, committed_requested_cost_units, c.requested_cost);
                        count!(self, committed_predicted_cost_units, c.expected_cost);
                        count!(self, committed_reward_lamports, c.reward);
                        count!(self, committed_priority_fee_lamports, c.priority_fee);
                        if !committed.execution_success {
                            count!(self, committed_failed, 1);
                        }
                        if info.deferrals[index] & COST_DEFERRED != 0 {
                            count!(self, committed_after_cost_deferral, 1);
                            count!(self, priority_fees_after_cost_deferral, c.priority_fee);
                        }
                        if info.deferrals[index] & TIME_DEFERRED != 0 {
                            count!(self, committed_after_time_deferral, 1);
                            count!(self, priority_fees_after_time_deferral, c.priority_fee);
                        }
                        if info.tail {
                            count!(self, tail_committed, 1);
                        }
                        if actual > c.expected_cost {
                            count!(self, prediction_underestimates, 1);
                        }
                        count!(
                            self,
                            prediction_error_units,
                            actual.abs_diff(c.expected_cost)
                        );
                        count!(
                            self,
                            prediction_time_error_us,
                            time.abs_diff(c.execution_us)
                        );
                        // Program deployment/upgrade paths invalidate hints immediately.
                        if committed.execution_success && tx_may_mutate_program_code(&tx) {
                            if self.calibrated_cold_model.is_some() {
                                self.model.clear_profiles();
                            } else {
                                self.model.clear();
                            }
                        }
                        container.remove_by_id(id);
                    }
                    detail => {
                        if info.cold_trial {
                            count!(self, final_slot_cold_uncommitted, 1);
                            count!(
                                self,
                                final_slot_cold_returned_before_execution,
                                !execution_started
                            );
                            count!(
                                self,
                                final_slot_cold_recording_failures,
                                has_worker_feedback
                                    && execution_started
                                    && matches!(
                                        detail,
                                        Some(TransactionResult::NotCommitted(
                                            NotCommittedReason::PohTimeout
                                        ))
                                    )
                            );
                        }
                        count!(self, uncommitted, 1);
                        count!(self, uncommitted_priority_fee_lamports, c.priority_fee);
                        if matches!(
                            detail,
                            Some(TransactionResult::NotCommitted(
                                NotCommittedReason::PohTimeout
                            ))
                        ) {
                            if execution_started {
                                count!(self, recording_failures, 1);
                                count!(
                                    self,
                                    recording_failure_priority_fee_lamports,
                                    c.priority_fee
                                );
                            } else {
                                count!(self, expired_bank_returns, 1);
                                count!(self, expired_bank_priority_fee_lamports, c.priority_fee);
                            }
                        }
                        if matches!(
                            detail,
                            Some(TransactionResult::NotCommitted(NotCommittedReason::Error(
                                TransactionError::AlreadyProcessed
                            )))
                        ) {
                            count!(self, already_processed, 1);
                        }
                        if let Some(retry) =
                            result.retryable_indexes.iter().find(|r| r.index == index)
                        {
                            retried += 1;
                            if retry.immediately_retryable {
                                let tx = if matches!(
                                    detail,
                                    Some(TransactionResult::NotCommitted(
                                        NotCommittedReason::Error(TransactionError::AccountInUse)
                                    ))
                                ) {
                                    self.try_park_account_in_use(
                                        container,
                                        id,
                                        tx,
                                        c,
                                        result.work.target_slot,
                                        work_bank_id,
                                    )
                                } else {
                                    Some(tx)
                                };
                                if let Some(tx) = tx {
                                    container.retry_transaction(id, tx, true);
                                    if matches!(
                                        detail,
                                        Some(TransactionResult::NotCommitted(
                                            NotCommittedReason::PohTimeout
                                        ))
                                    ) {
                                        container
                                            .get_mut_transaction_state(id)
                                            .unwrap()
                                            .note_packing_deferral(TIME_DEFERRED);
                                    }
                                }
                            } else {
                                // The Consumer has already settled this attempt. Reconsider once,
                                // then wait for a new refund if authoritative admission still fails.
                                container
                                    .get_mut_transaction_state(id)
                                    .unwrap()
                                    .retry_transaction(tx);
                                let generation = self
                                    .context
                                    .as_ref()
                                    .unwrap()
                                    .refunds
                                    .load(Ordering::Acquire);
                                self.park(
                                    container,
                                    c.clone(),
                                    Wait::Refund(generation.wrapping_sub(1)),
                                    Instant::now(),
                                );
                            }
                        } else {
                            container.remove_by_id(id);
                        }
                    }
                }
            }
            self.common.recycle_vectors(
                result.work.ids,
                result.work.transactions,
                result.work.max_ages,
            );
            let now = Instant::now();
            let (remaining_us, shadow_remaining_us) = self
                .inflight
                .values()
                .filter(|w| w.thread == info.thread)
                .fold((0, 0), |(live, shadow), w| {
                    (live + w.predicted_us, shadow + w.shadow_predicted_us)
                });
            self.available_at[info.thread] = now + Duration::from_micros(remaining_us);
            self.shadow_available_at[info.thread] =
                now + Duration::from_micros(shadow_remaining_us);
            self.wake(container, Some(&released), now);
        }
        if finished != 0 {
            self.completion_ready = true;
            self.refresh_gauges();
        }
        Ok((finished, retried))
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::banking_stage::{
            consumer::RetryableIndex,
            scheduler_messages::MaxAge,
            transaction_scheduler::{
                transaction_state::TransactionState,
                transaction_state_container::TransactionStateContainer,
            },
        },
        crossbeam_channel::unbounded,
        jito_protos::proto::bam_types::TransactionCommittedResult,
        solana_compute_budget_interface::ComputeBudgetInstruction,
        solana_cost_model::cost_tracker::CostTrackerLimits,
        solana_fee_calculator::FeeRateGovernor,
        solana_keypair::Keypair,
        solana_leader_schedule::SlotLeader,
        solana_ledger::genesis_utils::create_genesis_config,
        solana_message::Message,
        solana_runtime_transaction::{
            runtime_transaction::RuntimeTransaction, transaction_meta::TransactionMeta,
            transaction_with_meta::StaticTransactionWithMeta,
        },
        solana_signer::Signer,
        solana_svm_transaction::svm_message::SVMStaticMessage,
        solana_system_interface::instruction::transfer,
        solana_transaction::{Transaction, sanitized::SanitizedTransaction},
    };

    type Tx = RuntimeTransaction<SanitizedTransaction>;
    type Container = TransactionStateContainer<Tx>;

    struct Test {
        bank: Arc<Bank>,
        _bank_forks: Arc<std::sync::RwLock<solana_runtime::bank_forks::BankForks>>,
        scheduler: PackingScheduler<Tx>,
        container: Container,
        receivers: Vec<Receiver<ConsumeWork<Tx>>>,
        finished: Sender<FinishedConsumeWork<Tx>>,
        now: Instant,
    }

    impl Test {
        fn new(threads: usize) -> Self {
            Self::with_lock_index(threads, false)
        }

        fn with_lock_index(threads: usize, indexed_lock_wake: bool) -> Self {
            let mut genesis = create_genesis_config(u64::MAX / 2).genesis_config;
            genesis.fee_rate_governor = FeeRateGovernor::new(5000, 0);
            let (bank, bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis);
            let (senders, receivers) = (0..threads).map(|_| unbounded()).unzip();
            let (finished, receiver) = unbounded();
            let config = PackingConfig {
                indexed_lock_wake,
                planning_time: Duration::from_secs(10),
                auction_interval: Duration::ZERO,
                ..PackingConfig::default()
            };
            let mut scheduler = PackingScheduler::new(
                senders,
                receiver,
                config,
                None,
                BundleAccountLocker::default(),
            );
            let now = Instant::now();
            scheduler.set_scheduling_context(&bank, now, now + Duration::from_millis(200));
            Self {
                bank,
                _bank_forks: bank_forks,
                scheduler,
                container: Container::with_capacity(1024),
                receivers,
                finished,
                now,
            }
        }

        fn advance_synthetic_clock(&mut self) {
            self.now = Instant::now() + Duration::from_secs(1);
            let ctx = self.scheduler.context.as_mut().unwrap();
            ctx.start = self.now;
            ctx.deadline = self.now + Duration::from_millis(200);
            self.scheduler.available_at.fill(self.now);
            self.scheduler.shadow_available_at.fill(self.now);
        }

        fn cold_slot(&mut self, slot: Slot, bam: Option<Arc<AtomicU8>>) {
            if let Some(bam) = bam {
                self.scheduler.enable_final_slot_cold_estimator(bam);
            }
            self.bank = Arc::new(Bank::new_from_parent(
                self.bank.clone(),
                SlotLeader::new_unique(),
                slot,
            ));
            self.now = Instant::now() + Duration::from_secs(1);
            self.scheduler.set_scheduling_context(
                &self.bank,
                self.now,
                self.now + Duration::from_millis(20),
            );
        }

        fn train_cold(&mut self, id: TransactionPriorityId, samples: usize) -> Candidate {
            let c = self.scheduler.candidate(&mut self.container, id).unwrap();
            for _ in 0..samples {
                self.scheduler
                    .model
                    .observe_cold_time(c.requested_cost, 80, self.bank.slot());
            }
            c
        }

        fn tx(&self, payer: &Keypair, to: &[Pubkey], units: u32, price: u64) -> Tx {
            let mut instructions: Vec<_> = to
                .iter()
                .map(|key| transfer(&payer.pubkey(), key, 1))
                .collect();
            instructions.extend([
                ComputeBudgetInstruction::set_compute_unit_limit(units),
                ComputeBudgetInstruction::set_compute_unit_price(price),
                ComputeBudgetInstruction::set_loaded_accounts_data_size_limit(64 * 1024),
            ]);
            RuntimeTransaction::from_transaction_for_tests(Transaction::new(
                &[payer],
                Message::new(&instructions, Some(&payer.pubkey())),
                self.bank.last_blockhash(),
            ))
        }

        fn insert(&mut self, tx: Tx) -> TransactionPriorityId {
            let configuration = tx
                .transaction_configuration(&self.bank.feature_set)
                .unwrap();
            let (priority, cost) = crate::transaction_priority::calculate_priority_and_cost(
                &self.bank,
                &tx,
                &configuration,
            );
            let id = self.container.insert_map_only(TransactionState::new(
                tx,
                MaxAge {
                    sanitized_epoch: self.bank.epoch(),
                    alt_invalidation_slot: Slot::MAX,
                },
                priority,
                cost,
            ));
            self.container.push_ids_into_queue(std::iter::once(id));
            id
        }

        fn add(&mut self, units: u32, price: u64) -> TransactionPriorityId {
            self.insert(self.tx(&Keypair::new(), &[Pubkey::new_unique()], units, price))
        }

        fn park_on(&mut self, account: Pubkey, wait: Wait) -> TransactionPriorityId {
            let id = self.insert(self.tx(&Keypair::new(), &[account], 1000, 1_000_000));
            assert_eq!(self.container.pop(), Some(id));
            let candidate = self.scheduler.candidate(&mut self.container, id).unwrap();
            self.scheduler
                .park(&mut self.container, candidate, wait, self.now);
            id
        }

        fn schedule(&mut self) -> SchedulingSummary {
            self.scheduler
                .schedule_at(&mut self.container, self.bank.slot(), self.now)
                .unwrap()
        }

        fn work(&self) -> Vec<ConsumeWork<Tx>> {
            self.receivers.iter().flat_map(|r| r.try_iter()).collect()
        }

        fn complete(&mut self, mut work: ConsumeWork<Tx>, units: u32, success: bool) {
            let owner = work.admission.take().unwrap().0;
            work.packing.as_mut().unwrap().start_execution();
            work.packing.as_mut().unwrap().execution_us = 100;
            work.packing.as_mut().unwrap().service_us = 120;
            let mut tracker = owner.write_cost_tracker().unwrap();
            for tx in &work.transactions {
                let mut requested = CostModel::calculate_cost(tx, &owner.feature_set);
                requested.loaded_accounts_data_size_cost = requested
                    .loaded_accounts_data_size_cost
                    .max(CostModel::calculate_pages_cost(1));
                let old = requested.programs_execution_cost()
                    + requested.loaded_accounts_data_size_cost();
                tracker.update_cost(old, u64::from(units), Locks::new(tx).writes.iter());
            }
            tracker.sub_transactions_in_flight(work.transactions.len());
            drop(tracker);
            let extra_info = Some(
                work.transactions
                    .iter()
                    .map(|_| {
                        TransactionResult::Committed(TransactionCommittedResult {
                            cus_consumed: units,
                            loaded_accounts_data_size: 0,
                            execution_success: success,
                            feepayer_balance_lamports: 1_000_000,
                        })
                    })
                    .collect(),
            );
            self.finished
                .send(FinishedConsumeWork {
                    work,
                    extra_info,
                    retryable_indexes: vec![],
                })
                .unwrap();
            self.scheduler
                .receive_completed(
                    &mut self.container,
                    &BufferedPacketsDecision::Consume(self.bank.clone()),
                )
                .unwrap();
        }
    }

    fn mark_processed(bank: &Bank, tx: &Tx, processed_slot: Slot) {
        bank.status_cache.write().unwrap().insert(
            tx.recent_blockhash(),
            tx.message_hash(),
            processed_slot,
            Ok(()),
        );
    }

    #[test]
    fn already_processed_filter_drops_rooted_hit_and_backfills() {
        let mut test = Test::with_lock_index(1, true);
        let bam = Arc::new(AtomicU8::default());
        test.scheduler.enable_already_processed_filter(bam.clone());
        test.scheduler.config.lookahead = 1;
        let duplicate = test.tx(&Keypair::new(), &[Pubkey::new_unique()], 1000, 2_000_000);
        mark_processed(&test.bank, &duplicate, test.bank.slot());
        let duplicate = test.insert(duplicate);
        let fresh = test.add(1000, 1_000_000);
        let fresh_cost = reservation_cost(
            &test.bank,
            test.container.get_transaction(fresh.id).unwrap(),
        )
        .sum();

        assert_eq!(test.schedule().num_scheduled, 1);
        let work = test.work().pop().unwrap();
        assert_eq!(work.ids, [fresh.id]);
        assert!(
            test.container
                .get_mut_transaction_state(duplicate.id)
                .is_none()
        );
        assert_eq!(
            test.bank.read_cost_tracker().unwrap().block_cost(),
            fresh_cost
        );
        let c = &test.scheduler.metrics.counters;
        assert_eq!(c.already_processed_filter_enabled, 1);
        assert_eq!(c.already_processed_filter_checks, 2);
        assert_eq!(c.already_processed_filter_hits, 1);
        assert_eq!(c.already_processed_filter_same_slot_hits, 1);
        assert_eq!(c.already_processed_filter_rooted_drops, 1);
        assert_eq!(
            c.already_processed_filter_skipped_priority_fee_lamports,
            2_000
        );
        assert_eq!(c.admitted, 1);
        assert_eq!(c.already_processed, 0);
        drop(work);
        drop(test);
    }

    #[test_case::test_case(false; "sibling_ancestor")]
    #[test_case::test_case(true; "purged_slot")]
    fn already_processed_filter_reconsiders_unrooted_hit_on_same_slot_replacement(
        processed_on_replaced_slot: bool,
    ) {
        let mut test = Test::with_lock_index(1, true);
        test.scheduler
            .enable_already_processed_filter(Arc::default());
        let processed_bank = Arc::new(Bank::new_from_parent(
            test.bank.clone(),
            SlotLeader::new_unique(),
            1,
        ));
        let leader = Arc::new(Bank::new_from_parent(
            processed_bank.clone(),
            SlotLeader::new_unique(),
            3,
        ));
        let replacement = Arc::new(Bank::new_from_parent(
            test.bank.clone(),
            SlotLeader::new_unique(),
            3,
        ));
        let tx = test.tx(&Keypair::new(), &[Pubkey::new_unique()], 1000, 1_000_000);
        let processed_slot = if processed_on_replaced_slot {
            leader.slot()
        } else {
            processed_bank.slot()
        };
        mark_processed(&leader, &tx, processed_slot);
        let id = test.insert(tx);

        test.bank = leader;
        test.scheduler.set_scheduling_context(
            &test.bank,
            test.now,
            test.now + Duration::from_millis(200),
        );
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert!(test.work().is_empty());
        assert_eq!(test.container.buffer_size(), 1);
        assert_eq!(test.container.queue_size(), 0);
        assert_eq!(test.bank.read_cost_tracker().unwrap().block_cost(), 0);
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .already_processed_filter_unrooted_holds,
            1
        );
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .already_processed_filter_checks,
            1
        );

        // The controller flushes held work on a bank-ID transition, including
        // when the replacement has the same slot number.
        if processed_on_replaced_slot {
            // Replay purges the obsolete slot's status entries before reuse.
            test.bank.clear_slot_signatures(test.bank.slot());
        }
        test.container.flush_held_transactions();
        assert_eq!(test.bank.slot(), replacement.slot());
        assert_ne!(
            u64::from(test.bank.bank_id()),
            u64::from(replacement.bank_id())
        );
        test.bank = replacement;
        test.scheduler.set_scheduling_context(
            &test.bank,
            test.now,
            test.now + Duration::from_millis(200),
        );
        assert_eq!(test.schedule().num_scheduled, 1);
        let work = test.work().pop().unwrap();
        assert_eq!(work.ids, [id.id]);
        assert_eq!(
            u64::from(work.admission.as_ref().unwrap().0.bank_id()),
            u64::from(test.bank.bank_id())
        );
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .already_processed_filter_checks,
            1
        );
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .already_processed_filter_hits,
            0
        );
    }

    #[test]
    fn already_processed_filter_hold_yields_buffer_space_to_fresh_work() {
        let mut test = Test::with_lock_index(1, true);
        test.container = Container::with_capacity(1);
        test.bank = Arc::new(Bank::new_from_parent(
            test.bank.clone(),
            SlotLeader::new_unique(),
            1,
        ));
        test.scheduler.set_scheduling_context(
            &test.bank,
            test.now,
            test.now + Duration::from_millis(200),
        );
        test.scheduler
            .enable_already_processed_filter(Arc::default());

        let duplicate = test.tx(&Keypair::new(), &[Pubkey::new_unique()], 1000, 2_000_000);
        mark_processed(&test.bank, &duplicate, test.bank.slot());
        let duplicate = test.insert(duplicate);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(test.container.processed_hold_count(), 1);

        let fresh = test.tx(&Keypair::new(), &[Pubkey::new_unique()], 1000, 1_000_000);
        assert!(
            !test
                .container
                .insert_new_transaction(fresh, MaxAge::MAX, 1, 0)
        );
        let fresh = *test.container.recheck_iter(None).next().unwrap();
        assert!(test.container.get_transaction(duplicate.id).is_none());
        assert_eq!(test.container.processed_hold_count(), 0);
        test.container.flush_held_transactions();
        assert_eq!(test.container.queue_size(), 1);
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(test.work().pop().unwrap().ids, [fresh.id]);
    }

    #[test]
    fn already_processed_filter_does_not_wait_for_a_busy_status_cache() {
        let mut test = Test::with_lock_index(1, true);
        test.scheduler
            .enable_already_processed_filter(Arc::default());
        let tx = test.tx(&Keypair::new(), &[Pubkey::new_unique()], 1000, 1_000_000);
        mark_processed(&test.bank, &tx, test.bank.slot());
        let id = test.insert(tx);
        let bank = test.bank.clone();
        let guard = bank.status_cache.write().unwrap();
        assert_eq!(test.schedule().num_scheduled, 1);
        drop(guard);
        assert_eq!(test.work().pop().unwrap().ids, [id.id]);
        let c = &test.scheduler.metrics.counters;
        assert_eq!(c.already_processed_filter_checks, 1);
        assert_eq!(c.already_processed_filter_cache_busy, 1);
        assert_eq!(c.already_processed_filter_hits, 0);
    }

    #[test]
    fn already_processed_filter_is_off_outside_indexed_local_packing() {
        use crate::bam_dependencies::BamConnectionState;

        for (indexed, opt_in, bam_state) in [
            (false, true, BamConnectionState::Disconnected),
            (true, false, BamConnectionState::Disconnected),
            (true, true, BamConnectionState::Connecting),
            (true, true, BamConnectionState::DrainingBlockEngine),
            (true, true, BamConnectionState::BlockEngineDrained),
            (true, true, BamConnectionState::Connected),
        ] {
            let mut test = Test::with_lock_index(1, indexed);
            if opt_in {
                test.scheduler
                    .enable_already_processed_filter(Arc::new(AtomicU8::new(bam_state as u8)));
            }
            let tx = test.tx(&Keypair::new(), &[Pubkey::new_unique()], 1000, 1_000_000);
            mark_processed(&test.bank, &tx, test.bank.slot());
            let id = test.insert(tx);
            // Exercise the filter gate directly. The production controller also
            // suppresses local dispatch once BAM owns scheduling.
            assert_eq!(test.schedule().num_scheduled, 1);
            assert_eq!(test.work().pop().unwrap().ids, [id.id]);
            assert_eq!(
                test.scheduler
                    .metrics
                    .counters
                    .already_processed_filter_checks,
                0
            );
        }
    }

    #[test]
    fn already_processed_filter_falls_through_for_unrooted_nonce_and_full_hold_budget() {
        let mut test = Test::with_lock_index(1, true);
        test.bank = Arc::new(Bank::new_from_parent(
            test.bank.clone(),
            SlotLeader::new_unique(),
            1,
        ));
        test.scheduler.set_scheduling_context(
            &test.bank,
            test.now,
            test.now + Duration::from_millis(200),
        );
        test.scheduler
            .enable_already_processed_filter(Arc::default());
        test.scheduler
            .metrics
            .counters
            .already_processed_filter_unrooted_holds = MAX_UNROOTED_STATUS_HOLDS_PER_BANK;

        let payer = Keypair::new();
        let nonce = RuntimeTransaction::from_transaction_for_tests(Transaction::new(
            &[&payer],
            Message::new(
                &[solana_system_interface::instruction::advance_nonce_account(
                    &Pubkey::new_unique(),
                    &payer.pubkey(),
                )],
                Some(&payer.pubkey()),
            ),
            test.bank.last_blockhash(),
        ));
        assert!(nonce.get_durable_nonce(true).is_some());
        let ordinary = test.tx(&Keypair::new(), &[Pubkey::new_unique()], 1000, 1_000_000);
        for tx in [nonce, ordinary] {
            mark_processed(&test.bank, &tx, test.bank.slot());
            test.insert(tx);
        }

        assert_eq!(test.schedule().num_scheduled, 2);
        let c = &test.scheduler.metrics.counters;
        assert_eq!(c.already_processed_filter_nonce_fallbacks, 1);
        assert_eq!(c.already_processed_filter_hold_limit_fallbacks, 1);
        assert_eq!(c.already_processed_filter_rooted_drops, 0);
        assert_eq!(c.already_processed_filter_skipped_priority_fee_lamports, 0);
    }

    #[test]
    fn already_processed_hit_preserves_dispatch_and_worker_result() {
        use solana_account::AccountSharedData;

        let mut test = Test::with_lock_index(1, true);
        let payer = Keypair::new();
        test.bank.store_account(
            &payer.pubkey(),
            &AccountSharedData::new(1_000_000, 0, &solana_sdk_ids::system_program::id()),
        );
        let recipient = Pubkey::new_unique();
        let tx = test.tx(&payer, &[recipient], 1_000, 1_000_000);
        test.bank.store_account(
            &recipient,
            &AccountSharedData::new(1_000_000, 0, &solana_sdk_ids::system_program::id()),
        );
        let legacy = tx
            .to_versioned_transaction()
            .into_legacy_transaction()
            .unwrap();
        test.bank.process_transaction(&legacy).unwrap();
        let duplicate = test.insert(tx);
        let independent = test.add(1_000, 100_000);
        assert_eq!(test.schedule().num_scheduled, 2);
        let mut work = test.work();
        assert_eq!(work.len(), 1);
        let work = work.pop().unwrap();
        assert_eq!(work.ids, [duplicate.id, independent.id]);
        assert_eq!(
            u64::from(work.admission.as_ref().unwrap().0.bank_id()),
            u64::from(test.bank.bank_id())
        );
        test.finished
            .send(FinishedConsumeWork {
                work,
                extra_info: Some(vec![
                    TransactionResult::NotCommitted(NotCommittedReason::Error(
                        TransactionError::AlreadyProcessed,
                    )),
                    TransactionResult::NotCommitted(NotCommittedReason::Error(
                        TransactionError::AccountNotFound,
                    )),
                ]),
                retryable_indexes: vec![],
            })
            .unwrap();
        test.scheduler
            .receive_completed(
                &mut test.container,
                &BufferedPacketsDecision::Consume(test.bank.clone()),
            )
            .unwrap();
        assert_eq!(test.scheduler.metrics.counters.already_processed, 1);
        assert_eq!(test.bank.read_cost_tracker().unwrap().block_cost(), 0);
        drop(test);
    }

    #[test]
    fn ordinary_transactions_reserve_and_settle_on_the_same_bank() {
        let mut test = Test::new(2);
        for _ in 0..6 {
            test.add(10_000, 1_000_000);
        }
        assert_eq!(test.schedule().num_scheduled, 6);
        assert_eq!(
            test.bank
                .read_cost_tracker()
                .unwrap()
                .in_flight_transaction_count(),
            6
        );
        let works = test.work();
        assert!(
            works
                .iter()
                .all(|w| u64::from(w.admission.as_ref().unwrap().0.bank_id())
                    == u64::from(test.bank.bank_id()))
        );
        for work in works {
            test.complete(work, 100, true);
        }
        assert_eq!(test.container.buffer_size(), 0);
        assert!(!test.scheduler.has_in_flight_transactions());
        assert_eq!(
            test.bank
                .read_cost_tracker()
                .unwrap()
                .in_flight_transaction_count(),
            0
        );
        assert_eq!(test.scheduler.metrics.counters.committed, 6);
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .committed_priority_fee_lamports,
            60_000
        );
        assert!(
            test.scheduler.metrics.counters.committed_cost_units
                < test.scheduler.metrics.counters.requested_cost_units
        );
    }

    #[test]
    fn capacity_refusal_waits_for_a_refund_and_recovers_its_fees() {
        let mut test = Test::new(1);
        test.scheduler.config.batch_transactions = 1;
        test.add(10_000, 2_000_000);
        test.add(10_000, 1_000_000);
        let id = test.container.pop().unwrap();
        let cost = test
            .scheduler
            .candidate(&mut test.container, id)
            .unwrap()
            .requested_cost;
        test.container.push_ids_into_queue(std::iter::once(id));
        let limit = cost * 3 / 2;
        test.bank
            .write_cost_tracker()
            .unwrap()
            .set_limits(CostTrackerLimits::new(limit, limit, 1_000_000));
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(
            test.scheduler.metrics.counters.block_cost_deferral_attempts,
            1
        );
        for _ in 0..10 {
            assert_eq!(test.schedule().num_scheduled, 0);
        }
        assert_eq!(
            test.scheduler.metrics.counters.block_cost_deferral_attempts,
            1
        );
        let work = test.work().pop().unwrap();
        test.complete(work, 100, true);
        assert_eq!(test.scheduler.metrics.counters.cost_wakeups, 1);
        assert_eq!(test.schedule().num_scheduled, 1);
        let work = test.work().pop().unwrap();
        test.complete(work, 100, true);
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .committed_after_cost_deferral,
            1
        );
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .priority_fees_after_cost_deferral,
            10_000
        );
    }

    #[test_case::test_case(false; "scan")]
    #[test_case::test_case(true; "index")]
    fn per_account_refunds_wake_without_waiting_for_the_next_slot(indexed: bool) {
        let mut test = Test::with_lock_index(1, indexed);
        test.scheduler.config.batch_transactions = 1;
        let to = Pubkey::new_unique();
        test.insert(test.tx(&Keypair::new(), &[to], 10_000, 2_000_000));
        test.insert(test.tx(&Keypair::new(), &[to], 10_000, 1_000_000));
        let id = test.container.pop().unwrap();
        let cost = test
            .scheduler
            .candidate(&mut test.container, id)
            .unwrap()
            .requested_cost;
        test.container.push_ids_into_queue(std::iter::once(id));
        test.bank
            .write_cost_tracker()
            .unwrap()
            .set_limits(CostTrackerLimits::new(cost * 3 / 2, cost * 10, 1_000_000));
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .account_cost_deferral_attempts,
            1
        );
        let work = test.work().pop().unwrap();
        test.complete(work, 100, true);
        assert_eq!(test.schedule().num_scheduled, 1);
    }

    #[test]
    fn a_large_head_does_not_prevent_a_smaller_tail_transaction() {
        let mut test = Test::new(1);
        test.scheduler.config.recording_margin = Duration::ZERO;
        let deadline = test.now + Duration::from_millis(8);
        test.scheduler.context.as_mut().unwrap().deadline = deadline;
        let large = test.add(500_000, 100_000_000);
        let small = test.add(1000, 1_000_000);
        assert_eq!(test.schedule().num_scheduled, 1);
        let work = test.work().pop().unwrap();
        assert_eq!(work.ids, [small.id]);
        assert!(
            test.scheduler
                .blocked
                .iter()
                .any(|b| b.candidate.id == large)
        );
        assert_eq!(
            test.scheduler.metrics.counters.deadline_deferral_attempts,
            1
        );
        test.complete(work, 100, true);
        assert_eq!(test.scheduler.metrics.counters.tail_committed, 1);
    }

    #[test]
    fn queues_are_bounded_by_batch_count() {
        let mut test = Test::new(1);
        test.scheduler.config.batch_transactions = 1;
        for _ in 0..12 {
            test.add(1000, 1_000_000);
        }
        assert_eq!(test.schedule().num_scheduled, 2);
        assert_eq!(test.work().len(), 2);
        assert_eq!(test.scheduler.inflight.len(), 2);
        assert_eq!(test.scheduler.metrics.counters.worker_deferral_attempts, 10);
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .worker_credit_deferral_attempts,
            10
        );
        assert_eq!(
            test.scheduler.metrics.counters.shadow_worker_fit_attempts,
            0
        );
    }

    #[test_case::test_case(3, true, true, 100_000, 8, (2, 1, 1); "treatment_at_threshold")]
    #[test_case::test_case(7, true, true, 100_000, 8, (1, 1, 0); "control_records_opportunity")]
    #[test_case::test_case(3, true, true, 99_999, 8, (2, 0, 0); "one_lamport_below_threshold")]
    #[test_case::test_case(3, true, true, 100_000, 7, (2, 0, 0); "immature_bucket")]
    #[test_case::test_case(2, true, true, 100_000, 8, (0, 0, 0); "earlier_slot")]
    #[test_case::test_case(3, false, true, 100_000, 8, (0, 0, 0); "unindexed")]
    #[test_case::test_case(3, true, false, 100_000, 8, (0, 0, 0); "disabled")]
    fn final_slot_cold_admission(
        slot: Slot,
        indexed: bool,
        enabled: bool,
        fee: u64,
        samples: usize,
        (arm, fits, scheduled): (u64, u64, usize),
    ) {
        let mut test = Test::with_lock_index(1, indexed);
        test.cold_slot(slot, enabled.then(Arc::default));
        let id = test.add(1_000_000, fee);
        let baseline = test.train_cold(id, samples);
        assert_eq!(baseline.priority_fee, fee);
        assert!(baseline.execution_us > 20_000);
        assert_eq!(test.schedule().num_scheduled, scheduled);
        let c = &test.scheduler.metrics.counters;
        assert_eq!(c.final_slot_cold_arm, arm);
        assert_eq!(c.final_slot_cold_fit_attempts, fits);
        assert_eq!(c.final_slot_cold_fit_idle_attempts, fits);
        assert_eq!(c.final_slot_cold_fit_priority_fee_lamports, fits * fee);
        assert_eq!(c.final_slot_cold_dispatched, scheduled as u64);
        let mut work = test.work();
        assert_eq!(work.len(), scheduled);
        if let Some(work) = work.pop() {
            assert_eq!(work.ids, [id.id]);
            assert_eq!(
                u64::from(work.admission.as_ref().unwrap().0.bank_id()),
                u64::from(test.bank.bank_id())
            );
            assert_eq!(
                test.bank.read_cost_tracker().unwrap().block_cost(),
                baseline.requested_cost
            );
            assert!(
                test.scheduler.available_at[0]
                    >= test.now + Duration::from_micros(baseline.execution_us)
            );
            test.complete(work, 100, false); // A charged program failure earns its priority fee.
            let c = &test.scheduler.metrics.counters;
            assert_eq!(
                (
                    c.final_slot_cold_started,
                    c.final_slot_cold_committed,
                    c.final_slot_cold_uncommitted
                ),
                (1, 1, 0)
            );
            assert_eq!(c.final_slot_cold_committed_priority_fee_lamports, fee);
            assert_eq!(
                (c.final_slot_cold_estimated_us, c.final_slot_cold_service_us),
                (200, 120)
            );
        } else {
            assert_eq!(test.bank.read_cost_tracker().unwrap().block_cost(), 0);
            assert!(matches!(test.scheduler.blocked[0].wait, Wait::UntilBank));
        }
    }

    #[test]
    fn final_slot_cold_defers_to_bundle_locks_and_existing_worker_work() {
        let mut test = Test::with_lock_index(1, true);
        let bam = Arc::default();
        test.cold_slot(3, Some(bam));
        let tx = test.tx(&Keypair::new(), &[Pubkey::new_unique()], 1_000_000, 200_000);
        test.scheduler
            .bundle_locker
            .lock_bundle(std::slice::from_ref(&tx), &test.bank)
            .unwrap();
        let id = test.insert(tx.clone());
        test.train_cold(id, 8);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert!(matches!(test.scheduler.blocked[0].wait, Wait::Bundle(_)));
        assert_eq!(test.bank.read_cost_tracker().unwrap().block_cost(), 0);
        let ordinary = test.add(1000, 1);
        assert_eq!(test.schedule().num_scheduled, 1);
        let work = test.work().pop().unwrap();
        assert_eq!(work.ids, [ordinary.id]);
        test.scheduler
            .bundle_locker
            .unlock_bundle(&[tx], &test.bank)
            .unwrap();
        assert_eq!(test.schedule().num_scheduled, 0);
        assert!(matches!(test.scheduler.blocked[0].wait, Wait::Worker));
        assert_eq!(
            test.scheduler.metrics.counters.final_slot_cold_fit_attempts,
            2
        );
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .final_slot_cold_fit_idle_attempts,
            1
        );
        test.complete(work, 100, true);
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(test.work()[0].ids, [id.id]);
        assert_eq!(
            test.scheduler.metrics.counters.final_slot_cold_dispatched,
            1
        );
        drop(test);
    }

    #[test_case::test_case(3; "treatment")]
    #[test_case::test_case(7; "control")]
    fn staged_ordinary_work_excludes_an_idle_opportunity_in_both_arms(slot: Slot) {
        let mut test = Test::with_lock_index(1, true);
        test.cold_slot(slot, Some(Arc::default()));
        let ordinary = test.add(1_000, 1_000_000);
        let trial = test.add(1_000_000, 100_000);
        test.train_cold(trial, 8);
        // The one-worker baseline plan can fit only the ordinary transaction.
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(test.work()[0].ids, [ordinary.id]);
        let c = &test.scheduler.metrics.counters;
        assert_eq!(c.final_slot_cold_fit_attempts, 1);
        assert_eq!(c.final_slot_cold_fit_idle_attempts, 0);
        assert_eq!(c.final_slot_cold_dispatched, 0);
    }

    #[test_case::test_case(3, 2; "treatment")]
    #[test_case::test_case(7, 1; "control")]
    fn bam_takeover_marks_an_exposed_bank_even_while_local_dispatch_is_disabled(
        slot: Slot,
        arm: u64,
    ) {
        use crate::bam_dependencies::BamConnectionState::{Connected, Disconnected};
        let mut test = Test::with_lock_index(1, true);
        let bam: Arc<AtomicU8> = Arc::default();
        test.cold_slot(slot, Some(bam.clone()));
        assert_eq!(test.schedule().num_scheduled, 0);
        let decision = BufferedPacketsDecision::Consume(test.bank.clone());
        bam.store(Connected as u8, Ordering::Release);
        test.scheduler
            .receive_completed(&mut test.container, &decision)
            .unwrap();
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .final_slot_cold_bam_interrupted,
            1
        );
        bam.store(Disconnected as u8, Ordering::Release);
        let trial = test.add(1_000_000, 100_000);
        test.train_cold(trial, 8);
        let ordinary = test.add(1_000, 1_000_000);
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(test.work()[0].ids, [ordinary.id]);
        let c = &test.scheduler.metrics.counters;
        assert_eq!(c.final_slot_cold_arm, arm);
        assert_eq!(c.final_slot_cold_bam_interrupted, 1);
        assert_eq!(c.final_slot_cold_fit_attempts, 0);
    }

    #[test]
    fn bank_first_seen_under_bam_is_excluded_and_its_clean_replacement_is_eligible() {
        use crate::bam_dependencies::BamConnectionState::{Connected, Disconnected};
        let mut test = Test::with_lock_index(1, true);
        let parent = test.bank.clone();
        let bam = Arc::new(AtomicU8::new(Connected as u8));
        test.scheduler.enable_final_slot_cold_estimator(bam.clone());
        test.bank = Arc::new(Bank::new_from_parent(
            parent.clone(),
            SlotLeader::new_unique(),
            3,
        ));
        test.scheduler
            .receive_completed(
                &mut test.container,
                &BufferedPacketsDecision::Consume(test.bank.clone()),
            )
            .unwrap();
        bam.store(Disconnected as u8, Ordering::Release);
        test.scheduler.set_scheduling_context(
            &test.bank,
            test.now,
            test.now + Duration::from_millis(20),
        );
        assert!(
            test.scheduler
                .context
                .as_ref()
                .unwrap()
                .cold_trial_bank
                .is_none()
        );
        test.bank = parent;
        test.cold_slot(3, None);
        let trial = test.add(1_000_000, 100_000);
        test.train_cold(trial, 8);
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(
            test.scheduler.metrics.counters.final_slot_cold_dispatched,
            1
        );
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .final_slot_cold_bam_interrupted,
            0
        );
    }

    #[test_case::test_case(false; "cost")]
    #[test_case::test_case(true; "entry_bytes")]
    fn cancelled_cold_trial_leaves_capacity_for_backfill_in_the_same_pass(limit_bytes: bool) {
        let mut test = Test::with_lock_index(2, true);
        test.cold_slot(3, Some(Arc::default()));
        let trial = test.add(1_000_000, 50_000_000);
        let candidate = test.train_cold(trial, 8);
        let ordinary = test.add(1_000, 1_000_000);
        let ordinary_cost = test
            .scheduler
            .candidate(&mut test.container, ordinary)
            .unwrap()
            .requested_cost;

        if limit_bytes {
            let budget = test.bank.entry_bytes_budget();
            budget
                .reserve(budget.slot_limit() - candidate.bytes)
                .unwrap();
        } else {
            test.bank
                .write_cost_tracker()
                .unwrap()
                .set_limits(CostTrackerLimits::new(
                    candidate.requested_cost,
                    candidate.requested_cost,
                    1_000_000,
                ));
        }
        // Two workers give the planner room to select the higher bid. Model a
        // cold trial that loses its handoff check after reserving the last capacity.
        let ctx = test.scheduler.context.as_ref().unwrap();
        ctx.cold_trial_bank
            .as_ref()
            .unwrap()
            .tighten_cutoff(test.now);
        let scheduled = test.schedule().num_scheduled;
        let counters = &test.scheduler.metrics.counters;
        assert_eq!(counters.final_slot_cold_cancelled_before_dispatch, 1);
        assert_eq!(counters.final_slot_cold_dispatched, 0);
        assert_eq!(scheduled, 1);
        let work = test.work();
        assert_eq!(work[0].ids, [ordinary.id]);
        let tracker = test.bank.read_cost_tracker().unwrap();
        assert_eq!(tracker.block_cost(), ordinary_cost);
        assert_eq!(tracker.in_flight_transaction_count(), 1);
    }

    #[test]
    fn final_slot_cold_uses_fresh_feedback_and_keeps_learned_estimates() {
        let mut test = Test::with_lock_index(1, true);
        test.cold_slot(3, Some(Arc::default()));
        let id = test.add(1_000_000, 100_000);
        let c = test.train_cold(id, 7);
        assert_eq!(test.schedule().num_scheduled, 0);
        test.scheduler
            .model
            .observe_cold_time(c.requested_cost, 80, 3);
        test.scheduler
            .wake(&mut test.container, Some(&Locks::default()), test.now);
        assert_eq!(test.schedule().num_scheduled, 1);
        let work = test.work().pop().unwrap();
        test.complete(work, 100, true);
        for _ in 0..4 {
            test.scheduler
                .model
                .observe(c.profile, c.requested_cost, 50_000, 3);
        }
        let next = test.add(1_000_000, 200_000);
        assert!(
            test.scheduler
                .candidate(&mut test.container, next)
                .unwrap()
                .learned
        );
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(
            test.scheduler.metrics.counters.final_slot_cold_fit_attempts,
            1
        );
    }

    #[test]
    fn final_slot_cold_suppressed_on_every_bam_state_after_bank_assignment() {
        use crate::bam_dependencies::BamConnectionState::*;
        for state in [
            Connecting,
            DrainingBlockEngine,
            BlockEngineDrained,
            Connected,
        ] {
            let mut test = Test::with_lock_index(1, true);
            let bam: Arc<AtomicU8> = Arc::default();
            test.cold_slot(3, Some(bam.clone()));
            let id = test.add(1_000_000, 100_000);
            test.train_cold(id, 8);
            bam.store(state as u8, Ordering::Release);
            assert_eq!(test.schedule().num_scheduled, 0);
            assert_eq!(test.scheduler.metrics.counters.final_slot_cold_arm, 0);
            assert_eq!(
                test.scheduler.metrics.counters.final_slot_cold_fit_attempts,
                0
            );
            assert_eq!(test.bank.read_cost_tracker().unwrap().block_cost(), 0);
        }
    }

    #[test]
    fn final_slot_cold_preserves_recording_margin_and_full_cost_admission() {
        let mut test = Test::with_lock_index(1, true);
        test.cold_slot(3, Some(Arc::default()));
        let id = test.add(1_000_000, 100_000);
        let cost = test.train_cold(id, 8).requested_cost;
        test.bank
            .write_cost_tracker()
            .unwrap()
            .set_limits(CostTrackerLimits::new(cost - 1, cost - 1, 1_000_000));
        assert_eq!(test.schedule().num_scheduled, 0);
        assert!(matches!(test.scheduler.blocked[0].wait, Wait::Refund(_)));
        assert_eq!(test.bank.read_cost_tracker().unwrap().block_cost(), 0);
        let at = test.now;
        // The 200 us calibrated estimate fits before the deadline but does not fit
        // in the 100 us left before the recording margin begins.
        test.scheduler.set_scheduling_context(
            &test.bank,
            at,
            at + test.scheduler.config.recording_margin + Duration::from_micros(100),
        );
        let another = test.add(1_000_000, 200_000);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert!(
            test.scheduler
                .blocked
                .iter()
                .any(|b| b.candidate.id == another && matches!(b.wait, Wait::UntilBank))
        );
        assert_eq!(
            test.scheduler.metrics.counters.final_slot_cold_fit_attempts,
            1
        );
        assert_eq!(
            test.scheduler.metrics.counters.final_slot_cold_dispatched,
            0
        );
    }

    #[test_case::test_case(false; "earlier_cutoff")]
    #[test_case::test_case(true; "worker_observed_bam")]
    fn final_slot_cold_queued_trial_refunds_on_worker_veto(bam_takeover: bool) {
        use crate::bam_dependencies::BamConnectionState::{Connected, Disconnected};
        let mut test = Test::with_lock_index(1, true);
        let bam: Arc<AtomicU8> = Arc::default();
        test.cold_slot(3, Some(bam.clone()));
        let id = test.add(1_000_000, 100_000);
        test.train_cold(id, 8);
        assert_eq!(test.schedule().num_scheduled, 1);
        let work = test.work().pop().unwrap();
        let now = Instant::now();
        if bam_takeover {
            // Only the worker sees the transition before BAM disconnects again.
            bam.store(Connected as u8, Ordering::Release);
        } else {
            test.scheduler.set_scheduling_context(
                &test.bank,
                now,
                now + test.scheduler.config.recording_margin,
            );
            test.scheduler
                .set_scheduling_context(&test.bank, now, now + Duration::from_secs(10));
        }
        assert!(work.packing.as_ref().unwrap().cold_trial_expired());
        bam.store(Disconnected as u8, Ordering::Release);
        test.finished
            .send(FinishedConsumeWork {
                work,
                retryable_indexes: vec![RetryableIndex::new(0, true)],
                extra_info: Some(vec![TransactionResult::NotCommitted(
                    NotCommittedReason::Error(TransactionError::CommitCancelled),
                )]),
            })
            .unwrap();
        test.scheduler
            .receive_completed(&mut test.container, &BufferedPacketsDecision::Hold)
            .unwrap();
        assert_eq!(test.container.queue_size(), 1);
        let c = &test.scheduler.metrics.counters;
        assert_eq!(c.final_slot_cold_uncommitted, 1);
        assert_eq!(c.final_slot_cold_returned_before_execution, 1);
        assert_eq!(c.final_slot_cold_recording_failures, 0);
        assert_eq!(c.final_slot_cold_committed_priority_fee_lamports, 0);
        assert_eq!(c.expired_bank_returns, 0);
        assert_eq!(c.final_slot_cold_bam_interrupted, u64::from(bam_takeover));
        if bam_takeover {
            test.scheduler.clear_scheduling_context(&mut test.container);
            test.scheduler
                .set_scheduling_context(&test.bank, now, now + Duration::from_millis(20));
            assert!(
                test.scheduler
                    .context
                    .as_ref()
                    .unwrap()
                    .cold_trial_bank
                    .is_none()
            );
        }
        let tracker = test.bank.read_cost_tracker().unwrap();
        assert_eq!(tracker.block_cost(), 0);
        assert_eq!(tracker.in_flight_transaction_count(), 0);
    }

    #[test]
    fn final_slot_cold_same_slot_replacement_starts_without_old_samples() {
        let mut test = Test::with_lock_index(1, true);
        let parent = test.bank.clone();
        let bam = Arc::default();
        test.cold_slot(3, Some(bam));
        let id = test.add(1_000_000, 100_000);
        test.train_cold(id, 8);
        assert_eq!(test.schedule().num_scheduled, 1);
        let work = test.work().pop().unwrap();
        assert_eq!(
            work.packing.as_ref().unwrap().bank_id(),
            u64::from(test.bank.bank_id())
        );
        test.complete(work, 100, true);
        test.bank = parent;
        test.cold_slot(3, None);
        let id = test.add(1_000_000, 100_000);
        assert!(
            test.scheduler
                .candidate(&mut test.container, id)
                .unwrap()
                .shadow_execution_us
                .is_none()
        );
        assert_eq!(test.schedule().num_scheduled, 0);
        let c = &test.scheduler.metrics.counters;
        assert_eq!(c.final_slot_cold_arm, 2);
        assert_eq!(c.final_slot_cold_fit_attempts, 0);
        assert_eq!(c.final_slot_cold_committed, 0);
    }

    #[test]
    fn shadow_deadline_fit_keeps_live_candidate_parked() {
        let mut test = Test::new(1);
        let id = test.add(1_200_000, 1_000_000);
        let cost = test
            .scheduler
            .candidate(&mut test.container, id)
            .unwrap()
            .requested_cost;
        for _ in 0..8 {
            test.scheduler
                .model
                .observe_cold_time(cost, 80, test.bank.slot());
        }
        test.scheduler.context.as_mut().unwrap().deadline = test.now + Duration::from_millis(20);

        assert_eq!(test.schedule().num_scheduled, 0);
        assert!(test.work().is_empty());
        assert_eq!(test.scheduler.blocked[0].candidate.id, id);
        assert!(matches!(test.scheduler.blocked[0].wait, Wait::UntilBank));
        let counters = &test.scheduler.metrics.counters;
        assert_eq!(counters.deadline_deferral_attempts, 1);
        assert_eq!(counters.shadow_deadline_fit_attempts, 1);
        assert_eq!(
            counters.shadow_deadline_fit_priority_fee_lamports,
            1_200_000
        );
        assert_eq!(counters.shadow_cold_admissions, 0);
        assert_eq!(
            test.bank
                .read_cost_tracker()
                .unwrap()
                .in_flight_transaction_count(),
            0
        );
    }

    #[test]
    fn shadow_tracks_worker_backlog_and_scores_the_live_batch() {
        let mut test = Test::new(1);
        let first = test.add(1_200_000, 1_000_000);
        let cost = test
            .scheduler
            .candidate(&mut test.container, first)
            .unwrap()
            .requested_cost;
        for _ in 0..8 {
            test.scheduler
                .model
                .observe_cold_time(cost, 80, test.bank.slot());
        }
        assert_eq!(test.schedule().num_scheduled, 1);
        let work = test.work().pop().unwrap();
        assert_eq!(work.ids, [first.id]);
        let live_service = test.scheduler.inflight[&work.batch_id].predicted_us;
        let shadow_service = test.scheduler.inflight[&work.batch_id].shadow_predicted_us;

        test.now += Duration::from_millis(1);
        let second = test.add(1_200_000, 1_000_000);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert!(test.work().is_empty());
        assert_eq!(test.scheduler.blocked[0].candidate.id, second);
        let counters = &test.scheduler.metrics.counters;
        assert_eq!(counters.worker_horizon_deferral_attempts, 1);
        assert_eq!(counters.worker_credit_deferral_attempts, 0);
        assert_eq!(counters.shadow_worker_fit_attempts, 1);
        assert_eq!(counters.shadow_worker_fit_idle_paying_attempts, 0);
        assert_eq!(counters.idle_paying_admissions, 1);
        assert_eq!(counters.idle_paying_batches, 1);

        test.complete(work, 100, true);
        let counters = &test.scheduler.metrics.counters;
        assert_eq!(counters.shadow_service_samples, 1);
        assert_eq!(counters.shadow_actual_service_us, 120);
        assert_eq!(
            counters.shadow_live_service_error_us,
            live_service.abs_diff(120)
        );
        assert_eq!(
            counters.shadow_service_error_us,
            shadow_service.abs_diff(120)
        );
        assert_eq!(counters.shadow_finish_samples, 1);
        assert_eq!(counters.shadow_actual_finish_us, counters.queue_us + 120);
        assert_eq!(
            test.scheduler.available_at,
            test.scheduler.shadow_available_at
        );
        assert!(test.container.get_transaction(second.id).is_some());
    }

    #[test]
    fn worker_finish_and_channel_deferrals_are_separate() {
        let mut test = Test::new(1);
        test.scheduler.config.queue_horizon = Duration::from_secs(1);
        test.scheduler.context.as_mut().unwrap().deadline = test.now + Duration::from_millis(20);
        test.scheduler.available_at[0] = test.now + Duration::from_millis(30);
        test.add(1_000, 1_000_000);
        assert_eq!(test.schedule().num_scheduled, 0);
        let counters = &test.scheduler.metrics.counters;
        assert_eq!(counters.worker_finish_deferral_attempts, 1);
        assert_eq!(counters.worker_horizon_deferral_attempts, 0);
        assert_eq!(counters.shadow_worker_fit_idle_paying_attempts, 1);

        test.scheduler.available_at[0] = test.now;
        let (sender, _receiver) = crossbeam_channel::bounded(0);
        test.scheduler.common.consume_work_senders[0] = sender;
        test.add(1_000, 1_000_000);
        assert_eq!(test.schedule().num_scheduled, 0);
        let counters = &test.scheduler.metrics.counters;
        assert_eq!(counters.worker_channel_deferral_attempts, 1);
        assert_eq!(counters.worker_finish_deferral_attempts, 1);
        assert_eq!(counters.shadow_worker_fit_attempts, 1);
    }

    #[test]
    fn a_full_worker_batch_does_not_flush_another_partial_batch() {
        let mut test = Test::new(2);
        test.scheduler.config.batch_transactions = 2;
        let a = Keypair::new();
        let b = Keypair::new();
        for (payer, fee) in [
            (&a, 4_000_000),
            (&b, 3_000_000),
            (&a, 2_000_000),
            (&b, 1_000_000),
        ] {
            test.insert(test.tx(payer, &[Pubkey::new_unique()], 1000, fee));
        }
        assert_eq!(test.schedule().num_scheduled, 4);
        let work = test.work();
        assert_eq!(work.len(), 2);
        assert!(work.iter().all(|w| w.transactions.len() == 2));
        assert_eq!(test.scheduler.metrics.counters.batch_flush_full, 2);
        assert_eq!(test.scheduler.metrics.counters.batch_flush_pass, 0);
    }

    #[test]
    fn failed_send_releases_all_reservations() {
        let mut test = Test::with_lock_index(1, true);
        test.add(1000, 1_000_000);
        test.receivers.clear();
        // A disconnected (but not full) channel is discovered at dispatch.
        assert!(
            test.scheduler
                .schedule_at(&mut test.container, test.bank.slot(), test.now)
                .is_err()
        );
        {
            let tracker = test.bank.read_cost_tracker().unwrap();
            assert_eq!(tracker.block_cost(), 0);
            assert_eq!(tracker.in_flight_transaction_count(), 0);
        }
        drop(test);
    }

    #[test_case::test_case(false; "feedback")]
    #[test_case::test_case(true; "missing_feedback")]
    fn returned_unopened_work_releases_before_readmission(missing_feedback: bool) {
        let mut test = Test::with_lock_index(1, true);
        test.add(1000, 1_000_000);
        assert_eq!(test.schedule().num_scheduled, 1);
        let mut work = test.work().pop().unwrap();
        work.packing.as_mut().unwrap().dispatched_at = Instant::now() - Duration::from_millis(2);
        test.finished
            .send(FinishedConsumeWork {
                work,
                retryable_indexes: vec![RetryableIndex {
                    index: 0,
                    immediately_retryable: true,
                }],
                extra_info: (!missing_feedback).then(|| {
                    vec![TransactionResult::NotCommitted(
                        NotCommittedReason::PohTimeout,
                    )]
                }),
            })
            .unwrap();
        test.scheduler
            .receive_completed(&mut test.container, &BufferedPacketsDecision::Hold)
            .unwrap();
        assert_eq!(test.bank.read_cost_tracker().unwrap().block_cost(), 0);
        assert_eq!(
            test.bank
                .read_cost_tracker()
                .unwrap()
                .in_flight_transaction_count(),
            0
        );
        assert_eq!(test.scheduler.metrics.counters.expired_bank_returns, 1);
        assert_eq!(test.scheduler.metrics.counters.recording_failures, 0);
        assert!(test.scheduler.metrics.counters.queue_us >= 2000);
        assert!(test.scheduler.metrics.counters.max_queue_us >= 2000);
        assert_eq!(test.schedule().num_scheduled, 1);
        let work = test.work().pop().unwrap();
        test.complete(work, 100, true);
        drop(test);
    }

    #[test]
    fn fee_paying_failures_count_as_committed_revenue() {
        let mut test = Test::new(1);
        test.add(10_000, 1_000_000);
        test.schedule();
        let work = test.work().pop().unwrap();
        test.complete(work, 100, false);
        assert_eq!(test.scheduler.metrics.counters.committed, 1);
        assert_eq!(test.scheduler.metrics.counters.committed_failed, 1);
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .committed_priority_fee_lamports,
            10_000
        );
    }

    #[test]
    fn byte_budget_backfills_a_smaller_transaction() {
        let mut test = Test::new(1);
        let small_tx = test.tx(&Keypair::new(), &[Pubkey::new_unique()], 1000, 1_000_000);
        let small_bytes = small_tx.serialized_size() as u64 + SERIALIZED_BATCH_OVERHEAD;
        let large = test.insert(test.tx(
            &Keypair::new(),
            &[Pubkey::new_unique(); 16],
            10_000,
            10_000_000,
        ));
        let small = test.insert(small_tx);
        let limit = test.bank.entry_bytes_budget().slot_limit();
        test.bank
            .entry_bytes_budget()
            .reserve(limit - small_bytes)
            .unwrap();
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(test.work().pop().unwrap().ids, [small.id]);
        assert!(
            test.scheduler
                .blocked
                .iter()
                .any(|b| b.candidate.id == large)
        );
    }

    #[test_case::test_case(false; "scan")]
    #[test_case::test_case(true; "index")]
    fn bundle_unlock_wakes_without_polling_or_worker_completions(indexed: bool) {
        let mut test = Test::with_lock_index(1, indexed);
        let payer = Keypair::new();
        let to = Pubkey::new_unique();
        let tx = test.tx(&payer, &[to], 1000, 1_000_000);
        test.scheduler
            .bundle_locker
            .lock_bundle(std::slice::from_ref(&tx), &test.bank)
            .unwrap();
        test.insert(tx);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .bundle_conflict_deferral_attempts,
            1
        );
        let tx = test.tx(&payer, &[to], 1000, 1_000_000);
        test.scheduler
            .bundle_locker
            .unlock_bundle(&[tx], &test.bank)
            .unwrap();
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(test.scheduler.metrics.counters.bundle_rechecks, 1);
    }

    #[test_case::test_case(false; "scan")]
    #[test_case::test_case(true; "index")]
    fn implicit_programdata_writer_waits_for_reader_completion(indexed: bool) {
        let mut test = Test::with_lock_index(2, indexed);
        test.scheduler.config.batch_transactions = 1;
        test.scheduler.config.max_batches_per_worker = 1;
        let program = Pubkey::new_unique();
        let programdata = solana_loader_v3_interface::get_program_data_address(&program);
        let reader = test.insert(test.tx(&Keypair::new(), &[program], 1000, 2_000_000));
        assert_eq!(test.schedule().num_scheduled, 1);
        let work = test.work().pop().unwrap();
        assert_eq!(work.ids, [reader.id]);
        let writer = test.insert(test.tx(&Keypair::new(), &[programdata], 1000, 1_000_000));
        assert_eq!(test.schedule().num_scheduled, 0);
        assert!(test.work().is_empty());
        test.complete(work, 100, true);
        assert_eq!(test.schedule().num_scheduled, 1);
        let work = test.work().pop().unwrap();
        assert_eq!(work.ids, [writer.id]);
        test.complete(work, 100, true);
        assert!(!test.scheduler.has_in_flight_transactions());
    }

    #[test]
    fn parked_ids_cannot_resurrect_evicted_slab_entries() {
        let mut test = Test::new(1);
        test.scheduler.context.as_mut().unwrap().deadline = test.now + Duration::from_micros(100);
        let old = test.add(100_000, 1_000_000);
        assert_eq!(test.schedule().num_scheduled, 0);
        test.container.remove_by_id(old.id);
        let new = test.add(1000, 2_000_000);
        assert_eq!(old.id, new.id);
        assert_ne!(old.arrival_order, new.arrival_order);
        test.scheduler.bank_changed = true;
        test.scheduler.wake(&mut test.container, None, test.now);
        assert!(test.scheduler.blocked.is_empty());
        assert_eq!(test.container.queue_size(), 1);
        assert_eq!(test.container.pop().unwrap(), new);
    }

    #[test]
    fn the_same_bank_never_extends_its_deadline() {
        let mut test = Test::new(1);
        let original = test.scheduler.context.as_ref().unwrap().deadline;
        test.scheduler.set_scheduling_context(
            &test.bank,
            test.now,
            original + Duration::from_secs(1),
        );
        assert_eq!(test.scheduler.context.as_ref().unwrap().deadline, original);
        let original_start = test.scheduler.context.as_ref().unwrap().start;
        test.scheduler.set_scheduling_context(
            &test.bank,
            test.now,
            original - Duration::from_millis(10),
        );
        assert_eq!(
            test.scheduler.context.as_ref().unwrap().start,
            original_start - Duration::from_millis(10)
        );
        test.add(1000, 1_000_000);
        test.now = original;
        assert_eq!(test.schedule().num_scheduled, 0);
    }

    #[test]
    fn old_bank_work_must_drain_before_a_replacement_bank() {
        let mut test = Test::new(1);
        test.add(1000, 1_000_000);
        test.schedule();
        let old_id = u64::from(test.bank.bank_id());
        let replacement = Arc::new(Bank::new_from_parent(
            test.bank.clone(),
            SlotLeader::new_unique(),
            1,
        ));
        test.scheduler.set_scheduling_context(
            &replacement,
            test.now,
            test.now + Duration::from_millis(200),
        );
        assert_eq!(
            u64::from(test.scheduler.context.as_ref().unwrap().bank.bank_id()),
            old_id
        );
        let work = test.work().pop().unwrap();
        test.complete(work, 100, true);
        test.scheduler.set_scheduling_context(
            &replacement,
            test.now,
            test.now + Duration::from_millis(200),
        );
        assert_eq!(
            u64::from(test.scheduler.context.as_ref().unwrap().bank.bank_id()),
            u64::from(replacement.bank_id())
        );
        assert_eq!(test.scheduler.metrics.counters.committed, 0);
    }

    #[test_case::test_case(false; "scan")]
    #[test_case::test_case(true; "index")]
    fn blocked_valuable_chain_does_not_block_independent_backfill(indexed: bool) {
        let mut test = Test::with_lock_index(2, indexed);
        test.scheduler.config.batch_transactions = 1;
        let x = Pubkey::new_unique();
        let y = Pubkey::new_unique();
        let z = Pubkey::new_unique();
        for (keys, fee) in [
            (vec![x], 5_000_000),
            (vec![y], 4_000_000),
            (vec![x, y, z], 3_000_000),
            (vec![z], 2_000_000),
            (vec![Pubkey::new_unique()], 1_000_000),
        ] {
            test.insert(test.tx(&Keypair::new(), &keys, 10_000, fee));
        }
        assert_eq!(test.schedule().num_scheduled, 3);
        assert_eq!(
            test.scheduler.metrics.counters.conflict_deferral_attempts,
            1
        );
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .priority_guard_deferral_attempts,
            1
        );
        let conflicts = test.scheduler.metrics.counters.conflict_deferral_attempts;
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(
            test.scheduler.metrics.counters.conflict_deferral_attempts,
            conflicts
        );

        let waiter = test
            .scheduler
            .blocked
            .iter()
            .find(|blocked| matches!(blocked.wait, Wait::Locks))
            .unwrap()
            .candidate
            .id;
        let mut work = test.work();
        let blocker = work
            .iter()
            .position(|batch| {
                batch
                    .transactions
                    .iter()
                    .any(|tx| Locks::new(tx).writes.contains(&x))
            })
            .unwrap();
        test.complete(work.swap_remove(blocker), 100, true);
        assert!(test.container.is_queued(&waiter));
        assert_eq!(test.scheduler.metrics.counters.lock_wakeups, 1);

        test.schedule();
        assert!(
            test.work()
                .iter()
                .any(|batch| batch.ids.contains(&waiter.id))
        );
        assert_eq!(test.scheduler.metrics.counters.wake_lock_admissions, 1);
    }

    #[test]
    fn lookahead_packs_more_transactions_and_fees_than_density_greedy() {
        use crate::banking_stage::qos_service::QosService;
        let mut test = Test::new(1);
        let transactions = [
            test.tx(&Keypair::new(), &[Pubkey::new_unique()], 60_000, 1_666_666),
            test.tx(&Keypair::new(), &[Pubkey::new_unique()], 50_000, 1_600_000),
            test.tx(&Keypair::new(), &[Pubkey::new_unique()], 50_000, 1_600_000),
        ];
        let costs = QosService::compute_transaction_costs(
            &test.bank.feature_set,
            transactions.iter(),
            std::iter::repeat(Ok(())),
        );
        let limit = 2 * costs[1].as_ref().unwrap().sum();
        test.bank
            .write_cost_tracker()
            .unwrap()
            .set_limits(CostTrackerLimits::new(limit, limit, 1_000_000));
        let priority: Vec<_> = transactions
            .iter()
            .map(|tx| {
                let config = tx
                    .transaction_configuration(&test.bank.feature_set)
                    .unwrap();
                crate::transaction_priority::calculate_priority_and_cost(&test.bank, tx, &config).0
            })
            .collect();
        assert!(priority[0] > priority[1]);
        let (greedy, rejected) = QosService::select_and_accumulate_transaction_costs(
            &test.bank,
            &transactions,
            std::iter::repeat(Ok(())),
        );
        assert_eq!(rejected, 2);
        QosService::remove_or_update_costs(transactions.iter(), greedy.iter(), None, &test.bank);
        for tx in transactions {
            test.insert(tx);
        }
        assert_eq!(test.schedule().num_scheduled, 2);
        assert_eq!(test.scheduler.metrics.counters.pair_replacements, 1);
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .admitted_priority_fee_lamports,
            160_000
        );
        assert_eq!(test.bank.read_cost_tracker().unwrap().block_cost(), limit);
    }

    #[test]
    fn clearing_context_releases_bank_and_requeues_parked_work() {
        let mut test = Test::new(1);
        test.scheduler.context.as_mut().unwrap().deadline = test.now;
        let id = test.add(1000, 1_000_000);
        let candidate = test.scheduler.candidate(&mut test.container, id).unwrap();
        test.container.pop();
        test.scheduler
            .park(&mut test.container, candidate, Wait::UntilBank, test.now);
        let references = Arc::strong_count(&test.bank);
        test.scheduler.clear_scheduling_context(&mut test.container);
        assert!(test.scheduler.context.is_none());
        assert_eq!(Arc::strong_count(&test.bank), references - 1);
        assert_eq!(test.container.pop().unwrap(), id);
        assert!(test.scheduler.blocked.is_empty());
    }

    #[test]
    fn idle_generation_checks_do_not_rescan_blocked_work() {
        let mut test = Test::new(1);
        let id = test.add(1000, 1_000_000);
        let candidate = test.scheduler.candidate(&mut test.container, id).unwrap();
        test.container.pop();
        test.scheduler.bank_changed = false;
        test.scheduler
            .park(&mut test.container, candidate, Wait::Refund(0), test.now);
        for _ in 0..100 {
            test.scheduler.wake(&mut test.container, None, test.now);
        }
        assert_eq!(test.container.queue_size(), 0);
        assert_eq!(test.scheduler.metrics.counters.cost_wakeups, 0);
    }

    #[test_case::test_case(false; "scan")]
    #[test_case::test_case(true; "index")]
    fn mixed_wake_keeps_swap_remove_order_for_priority_guard(indexed: bool) {
        let mut test = Test::with_lock_index(1, indexed);
        test.scheduler.wake(&mut test.container, None, test.now);
        let accounts = std::array::from_fn::<_, 5, _>(|_| Pubkey::new_unique());
        let [a, b, c, d, e] = accounts.map(|account| {
            let wait = if account == accounts[1] {
                Wait::Worker
            } else {
                Wait::Locks
            };
            test.park_on(account, wait)
        });
        test.scheduler.wake(
            &mut test.container,
            Some(&Locks {
                writes: vec![accounts[0], accounts[4], accounts[4]],
                reads: Vec::new(),
            }),
            test.now,
        );
        // Removing A first moves E to its place. E then moves D, and removing
        // B moves C. The priority guard observes the surviving prefix [D, C].
        let survivors: Vec<_> = test
            .scheduler
            .blocked
            .iter()
            .map(|blocked| blocked.candidate.id)
            .collect();
        assert_eq!(survivors, [d, c]);
        for id in [a, b, e] {
            assert!(test.container.is_queued(&id));
        }
        let metrics = &test.scheduler.metrics.counters;
        assert_eq!(metrics.wake_calls, 1);
        assert_eq!(metrics.lock_wakeups, 2);
        assert_eq!(metrics.worker_wakeups, 1);
        assert_eq!(metrics.wake_worker_entries_visited, 1);
        assert_eq!(metrics.wake_entries_visited, if indexed { 3 } else { 5 });
        assert_eq!(
            metrics.wake_lock_conflict_checks,
            if indexed { 0 } else { 4 }
        );
        assert_eq!(
            metrics.wake_index_bucket_visits,
            if indexed { 2 } else { 0 }
        );
        assert_eq!(
            metrics.wake_index_unique_matches,
            if indexed { 2 } else { 0 }
        );
        assert_eq!(metrics.wake_ns, metrics.wake_completion_ns);

        // A later release must find the relocated lock waiter.
        test.scheduler.wake(
            &mut test.container,
            Some(&Locks {
                writes: Vec::new(),
                reads: vec![accounts[3]],
            }),
            test.now,
        );
        assert_eq!(test.scheduler.blocked.len(), 1);
        assert_eq!(test.scheduler.blocked[0].candidate.id, c);
        assert!(test.container.is_queued(&d));
        assert_eq!(test.schedule().num_scheduled, 4);
        assert_eq!(test.scheduler.metrics.counters.wake_lock_admissions, 3);
        assert_eq!(test.scheduler.metrics.counters.wake_worker_admissions, 1);
        assert!(test.scheduler.metrics.counters.wake_idle_paying_batches > 0);
    }

    #[test]
    fn indexed_wake_prunes_an_evicted_waiter_without_a_matching_release() {
        let mut test = Test::with_lock_index(1, true);
        test.scheduler.wake(&mut test.container, None, test.now);
        let parked = test.park_on(Pubkey::new_unique(), Wait::Locks);
        test.container.remove_by_id(parked.id);
        let replacement = test.add(1000, 1_000_000);
        assert_eq!(parked.id, replacement.id);
        assert_ne!(parked.arrival_order, replacement.arrival_order);

        test.scheduler.wake(
            &mut test.container,
            Some(&Locks {
                writes: vec![Pubkey::new_unique()],
                reads: Vec::new(),
            }),
            test.now,
        );
        assert!(test.scheduler.blocked.is_empty());
        assert!(
            test.scheduler
                .indexed_wake
                .as_ref()
                .unwrap()
                .lock_positions
                .is_empty()
        );
        assert_eq!(test.scheduler.metrics.counters.wake_index_stale_sweeps, 1);
        assert_eq!(test.scheduler.metrics.counters.wake_stale_entries, 1);
        assert_eq!(test.scheduler.metrics.counters.lock_wakeups, 0);
        assert_eq!(test.container.pop(), Some(replacement));
        assert!(test.container.is_empty());
    }

    #[test]
    fn indexed_wake_bounds_parked_entries_and_drains_on_bank_change() {
        let mut test = Test::with_lock_index(1, true);
        test.scheduler.config.max_blocked = 1;
        test.scheduler.wake(&mut test.container, None, test.now);
        let parked = test.park_on(Pubkey::new_unique(), Wait::Locks);
        let overflow = test.park_on(Pubkey::new_unique(), Wait::Locks);
        assert_eq!(test.scheduler.blocked.len(), 1);
        assert_eq!(test.scheduler.metrics.counters.wake_park_overflows, 1);
        assert_eq!(
            test.scheduler
                .indexed_wake
                .as_ref()
                .unwrap()
                .lock_positions
                .len(),
            1
        );
        assert!(test.container.is_queued(&overflow));

        test.scheduler.bank_changed = true;
        test.scheduler.wake(&mut test.container, None, test.now);
        assert!(test.scheduler.blocked.is_empty());
        assert!(
            test.scheduler
                .indexed_wake
                .as_ref()
                .unwrap()
                .lock_positions
                .is_empty()
        );
        assert!(test.container.is_queued(&parked));
        assert_eq!(test.scheduler.metrics.counters.bank_wakeups, 1);
        assert_eq!(test.schedule().num_scheduled, 2);
        assert_eq!(test.scheduler.metrics.counters.wake_bank_admissions, 1);
    }

    #[test]
    fn auction_interval_limits_dispatch_but_does_not_delay_tail_backfill() {
        let mut test = Test::new(1);
        test.scheduler.config.auction_interval = Duration::from_millis(1);
        test.add(1000, 1_000_000);
        assert_eq!(test.schedule().num_scheduled, 1);
        let work = test.work().pop().unwrap();
        test.complete(work, 100, true);
        test.add(1000, 1_000_000);
        test.now = test.scheduler.available_at[0];
        test.scheduler.last_auction = Some(test.now - Duration::from_micros(100));
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(test.scheduler.metrics.counters.auction_waits, 1);
        test.scheduler.context.as_mut().unwrap().deadline = test.now + Duration::from_millis(8);
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(test.scheduler.metrics.counters.tail_admitted, 1);
    }

    #[test]
    fn auction_bypass_dispatches_on_idle_completion_and_budget_exhaustion() {
        use crate::bam_dependencies::BamConnectionState::{Connecting, Disconnected};
        let bam: Arc<AtomicU8> = Arc::default();
        let mut test = Test::with_lock_index(2, true);
        test.advance_synthetic_clock();
        test.scheduler.config.auction_interval = Duration::from_millis(1);
        test.scheduler.enable_auction_bypass(bam.clone());

        // Fresh arrival with an idle worker bypasses auction_interval.
        test.add(1000, 1_000_000);
        assert_eq!(test.schedule().num_scheduled, 1);
        let first = test.work().pop().unwrap();
        test.now += Duration::from_micros(100);
        test.add(1000, 1_000_000);
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(test.scheduler.metrics.counters.auction_bypasses, 1);
        let second = test.work().pop().unwrap();

        // Worker completion wakes and dispatches immediately within auction_interval.
        test.add(1000, 1_000_000);
        test.complete(first, 100, true);
        test.now += Duration::from_micros(100);
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(test.scheduler.metrics.counters.auction_bypasses, 2);
        let third = test.work().pop().unwrap();

        // Previous planning-budget exhaustion bypasses even with no idle workers.
        test.add(1000, 1_000_000);
        test.scheduler.budget_exhausted_prev_pass = true;
        test.now += Duration::from_micros(100);
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(test.scheduler.metrics.counters.auction_bypasses, 3);
        let fourth = test.work().pop().unwrap();

        // BAM connection fences bypass off.
        test.complete(second, 100, true);
        test.complete(third, 100, true);
        test.complete(fourth, 100, true);
        bam.store(Connecting as u8, Ordering::Release);
        test.add(1000, 1_000_000);
        test.now += Duration::from_micros(100);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(test.scheduler.metrics.counters.auction_waits, 1);
        bam.store(Disconnected as u8, Ordering::Release);
        assert_eq!(test.schedule().num_scheduled, 1);
    }

    #[test]
    fn auction_bypass_does_not_spin_when_queue_stalls() {
        let mut test = Test::with_lock_index(1, true);
        test.scheduler.config.auction_interval = Duration::from_millis(1);
        test.scheduler.config.max_blocked = 1;
        test.scheduler.enable_auction_bypass(Arc::default());
        test.bank
            .write_cost_tracker()
            .unwrap()
            .set_limits(CostTrackerLimits::new(0, 0, 0));
        // First tx parks in `blocked` (fills max_blocked=1); second overflows back to queue.
        test.add(1000, 1_000_000);
        test.add(1000, 500_000);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert!(!test.container.is_empty());
        // Unchanged stalled queue must wait for auction_interval instead of spinning.
        test.now += Duration::from_micros(100);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(test.scheduler.metrics.counters.auction_waits, 1);
        assert_eq!(test.scheduler.metrics.counters.auction_bypasses, 0);
        // After a new higher-priority arrival mutates the queue, one bypass is permitted.
        test.add(1000, 2_000_000);
        test.now += Duration::from_micros(100);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(test.scheduler.metrics.counters.auction_bypasses, 1);
    }

    #[test]
    fn auction_bypass_dwells_durable_nonce_without_delaying_blockhash_or_tail() {
        let bam: Arc<AtomicU8> = Arc::default();
        let mut test = Test::with_lock_index(2, true);
        test.advance_synthetic_clock();
        test.scheduler.config.auction_interval = Duration::from_millis(1);
        test.scheduler.enable_auction_bypass(bam);
        assert_eq!(test.scheduler.metrics.counters.nonce_dwell_us, 1_000);

        // First durable-nonce arrival dwells in priority_queue (available for ReplaceQueued).
        let nonce_addr = Pubkey::new_unique();
        let low_nonce = test.add(1_000, 10_000);
        test.container
            .set_nonce_transaction_priority_id(&nonce_addr, low_nonce);
        let t0 = test.now;
        assert_eq!(test.schedule().num_scheduled, 0);
        assert!(test.container.is_queued(&low_nonce));
        assert_eq!(test.scheduler.metrics.counters.nonce_dwell_deferrals, 1);
        let anchored = test
            .container
            .get_mut_transaction_state(low_nonce.id)
            .unwrap()
            .packing_nonce_dwell_until
            .expect("expected dwell deadline stamped");
        assert_eq!(anchored, t0 + Duration::from_millis(1));

        // Unchanged dwelling nonce must not spin.
        test.now = t0 + Duration::from_micros(200);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(test.scheduler.metrics.counters.auction_waits, 1);
        assert_eq!(test.scheduler.metrics.counters.auction_bypasses, 0);

        // Higher-priority challenger replaces low_nonce while queued and inherits its anchor.
        let high_nonce = test.add(1_000, 1_000_000);
        test.container.remove_by_id(low_nonce.id);
        test.container
            .get_mut_transaction_state(high_nonce.id)
            .unwrap()
            .packing_nonce_dwell_until = Some(anchored);
        test.container
            .set_nonce_transaction_priority_id(&nonce_addr, high_nonce);
        test.now = t0 + Duration::from_micros(300);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert!(test.container.is_queued(&high_nonce));

        // An ordinary lower-priority blockhash tx still bypasses and dispatches immediately
        // mid-dwell without resetting or extending high_nonce's dwell anchor.
        let bh = test.add(1_000, 500);
        test.now = t0 + Duration::from_micros(600);
        assert_eq!(test.schedule().num_scheduled, 1);
        assert!(test.container.is_queued(&high_nonce));
        let bh_work = test.work().pop().unwrap();
        assert_eq!(bh_work.ids, vec![bh.id]);

        // Even with only 400 us since the blockhash pass (< 1 ms auction_interval),
        // maturing the original 1 ms anchor dispatches high_nonce immediately.
        test.now = t0 + Duration::from_millis(1);
        assert_eq!(test.schedule().num_scheduled, 1);
        let nonce_work = test.work().pop().unwrap();
        assert_eq!(nonce_work.ids, vec![high_nonce.id]);
        test.complete(bh_work, 100, true);
        test.complete(nonce_work, 100, true);

        // Inside tail_window, a fresh durable-nonce tx skips dwell completely.
        let deadline = test.scheduler.context.as_ref().unwrap().deadline;
        test.now =
            deadline - test.scheduler.config.recording_margin - test.scheduler.config.tail_window;
        let tail_nonce = test.add(1_000, 50_000);
        test.container
            .set_nonce_transaction_priority_id(&Pubkey::new_unique(), tail_nonce);
        assert_eq!(test.schedule().num_scheduled, 1);
        let _ = test.work();

        // Explicit zero dwell disables deferral outside tail_window.
        let mut zero_test = Test::with_lock_index(1, true);
        zero_test.scheduler.enable_auction_bypass_with_options(
            Arc::default(),
            Duration::ZERO,
            Duration::from_micros(DEFAULT_BUSY_COALESCE_US),
        );
        let immediate_nonce = zero_test.add(1_000, 10_000);
        zero_test
            .container
            .set_nonce_transaction_priority_id(&Pubkey::new_unique(), immediate_nonce);
        assert_eq!(zero_test.schedule().num_scheduled, 1);
        assert_eq!(
            zero_test.scheduler.metrics.counters.nonce_dwell_deferrals,
            0
        );
    }

    #[test]
    fn auction_bypass_skips_nonce_burst_with_small_lookahead_and_respects_admission_anchors() {
        let mut test = Test::with_lock_index(2, true);
        test.advance_synthetic_clock();
        test.scheduler.config.lookahead = 1;
        test.scheduler.config.auction_interval = Duration::from_millis(1);
        test.scheduler.enable_auction_bypass(Arc::default());
        let t0 = test.now;
        let anchor = t0 + Duration::from_millis(1);

        // Two higher-priority dwelling nonces exceed lookahead=1; an ordinary lower-priority
        // blockhash tx behind them must still dispatch immediately on the first pass.
        let n1 = test.add(1_000, 2_000_000);
        let n2 = test.add(1_000, 1_500_000);
        for id in [n1, n2] {
            test.container
                .set_nonce_transaction_priority_id(&Pubkey::new_unique(), id);
            test.container
                .get_mut_transaction_state(id.id)
                .unwrap()
                .packing_nonce_dwell_until = Some(anchor);
        }
        let bh = test.add(1_000, 1_000);

        assert_eq!(test.schedule().num_scheduled, 1);
        let work = test.work().pop().unwrap();
        assert_eq!(work.ids, vec![bh.id]);
        assert!(test.container.is_queued(&n1));
        assert!(test.container.is_queued(&n2));
        test.complete(work, 100, true);

        // Once the shared admission anchor matures at t0 + 1 ms, both nonces dispatch
        // without cascading a second dwell interval.
        test.now = anchor;
        assert_eq!(test.schedule().num_scheduled, 1);
        let w1 = test.work().pop().unwrap();
        assert_eq!(w1.ids, vec![n1.id]);
        assert_eq!(test.schedule().num_scheduled, 1);
        let w2 = test.work().pop().unwrap();
        assert_eq!(w2.ids, vec![n2.id]);
        test.complete(w1, 100, true);
        test.complete(w2, 100, true);

        // A burst exceeding MAX_NONCE_DWELL_SCAN stays bounded per pass while still maturing
        // together on the single admission-time anchor (no cascading fresh dwells).
        let mut burst = Test::with_lock_index(1, true);
        burst.advance_synthetic_clock();
        burst.scheduler.config.lookahead = 1;
        burst.scheduler.config.auction_interval = Duration::from_millis(1);
        burst.scheduler.enable_auction_bypass(Arc::default());
        let burst_t0 = burst.now;
        let burst_anchor = burst_t0 + Duration::from_millis(1);
        for i in 0..(MAX_NONCE_DWELL_SCAN + 2) {
            let id = burst.add(1_000, 10_000 + i as u64);
            burst
                .container
                .set_nonce_transaction_priority_id(&Pubkey::new_unique(), id);
            burst
                .container
                .get_mut_transaction_state(id.id)
                .unwrap()
                .packing_nonce_dwell_until = Some(burst_anchor);
        }
        assert_eq!(burst.schedule().num_scheduled, 0);
        assert_eq!(
            burst.scheduler.metrics.counters.nonce_dwell_deferrals,
            MAX_NONCE_DWELL_SCAN as u64
        );
        // At burst_anchor, even the nonces beyond MAX_NONCE_DWELL_SCAN are already mature.
        burst.now = burst_anchor;
        assert_eq!(burst.schedule().num_scheduled, 1);
        let _ = burst.work();
        assert_eq!(
            burst.scheduler.metrics.counters.nonce_dwell_deferrals,
            MAX_NONCE_DWELL_SCAN as u64
        );
    }

    #[test]
    fn auction_bypass_coalesces_when_all_workers_busy_until_interval_or_full_batch() {
        let mut test = Test::with_lock_index(1, true);
        test.advance_synthetic_clock();
        test.scheduler.config.auction_interval = Duration::from_millis(1);
        test.scheduler.enable_auction_bypass(Arc::default());
        assert_eq!(
            test.scheduler.metrics.counters.busy_coalesce_us,
            DEFAULT_BUSY_COALESCE_US
        );

        // Fill both batch credits on the single worker so completing one keeps it busy.
        test.add(1_000, 1_000_000);
        assert_eq!(test.schedule().num_scheduled, 1);
        let w1 = test.work().pop().unwrap();
        test.now += Duration::from_millis(1);
        test.add(1_000, 1_000_000);
        assert_eq!(test.schedule().num_scheduled, 1);
        let w2 = test.work().pop().unwrap();

        // Completion while the worker still has w2 in flight coalesces for busy_coalesce (300 us).
        test.complete(w1, 100, true);
        test.add(1_000, 1_000_000);
        test.now += Duration::from_micros(100);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(test.scheduler.metrics.counters.auction_waits, 1);
        assert_eq!(test.scheduler.metrics.counters.auction_bypasses, 0);

        test.now += Duration::from_micros(200);
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(test.scheduler.metrics.counters.auction_bypasses, 1);
        let w3 = test.work().pop().unwrap();

        // A full batch bypasses immediately even before busy_coalesce elapses.
        test.scheduler.config.batch_transactions = 2;
        test.complete(w2, 100, true);
        test.add(1_000, 1_000_000);
        test.add(1_000, 1_000_000);
        test.now += Duration::from_micros(50);
        assert_eq!(test.schedule().num_scheduled, 2);
        assert_eq!(test.scheduler.metrics.counters.auction_bypasses, 2);
        let w4 = test.work().pop().unwrap();

        // Once the worker becomes completely idle, dispatch is immediate again (< 300 us).
        test.complete(w3, 100, true);
        test.complete(w4, 100, true);
        test.add(1_000, 1_000_000);
        test.now += Duration::from_micros(50);
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(test.scheduler.metrics.counters.auction_bypasses, 3);
    }

    #[test]
    fn auction_bypass_enforces_pacing_cushion_and_admits_high_value_per_candidate() {
        let mut test = Test::with_lock_index(2, true);
        test.advance_synthetic_clock();
        test.scheduler.config.auction_interval = Duration::from_millis(1);
        test.scheduler.fill_time = Some(Duration::from_millis(100));
        let start = test.now;

        let first = test.add(1_000, 1_000_000); // priority_fee = 1_000 lamports (< MIN_PRIORITY_FEE)
        let unit_cost = test
            .scheduler
            .candidate(&mut test.container, first)
            .unwrap()
            .expected_cost;
        let limit = unit_cost * 8;
        test.bank
            .write_cost_tracker()
            .unwrap()
            .set_limits(CostTrackerLimits::new(limit, limit, 1_000_000));

        // Baseline (auction bypass off) still unlocks full block limit for shallow queues.
        assert_eq!(
            test.scheduler
                .pacing_budget(&test.bank, &[], 1, start, false),
            limit
        );

        // With auction bypass on, quiet early traffic gets a 12.5% (limit / 8) burst cushion.
        test.scheduler.enable_auction_bypass(Arc::default());
        assert_eq!(
            test.scheduler
                .pacing_budget(&test.bank, &[], 1, start, true),
            unit_cost
        );
        assert_eq!(test.schedule().num_scheduled, 1);
        let w1 = test.work().pop().unwrap();

        // Once the cushion is consumed, a low-fee tx is soft-paced even with queue_size == 1.
        let low = test.add(1_000, 1_000_000);
        test.now = start + Duration::from_micros(100);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert!(test.container.is_queued(&low));
        assert_eq!(test.scheduler.metrics.counters.pacing_deferral_attempts, 1);
        // Unchanged soft-paced queue does not spin.
        test.now = start + Duration::from_micros(200);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(test.scheduler.metrics.counters.auction_waits, 1);

        // A high-value tx (>= MIN_PRIORITY_FEE) overrides soft pacing individually without
        // unlocking the low-fee tx behind it in the same pass.
        let high = test.add(1_000, 200_000_000); // priority_fee = 200_000 lamports
        test.now = start + Duration::from_micros(300);
        assert_eq!(test.schedule().num_scheduled, 1);
        let high_work = test.work().pop().unwrap();
        assert_eq!(high_work.ids, vec![high.id]);
        assert!(test.container.is_queued(&low));
        assert_eq!(test.scheduler.metrics.counters.pacing_deferral_attempts, 2);
        // Leaving only the soft-paced tx queued marks the queue stalled immediately.
        test.now = start + Duration::from_micros(400);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(test.scheduler.metrics.counters.auction_waits, 2);

        // A 2x-density mid-fee candidate (< MIN_PRIORITY_FEE) also overrides soft pacing alone.
        test.complete(high_work, 100, true);
        test.scheduler.metrics.counters.committed_cost_units = unit_cost;
        test.scheduler.metrics.counters.committed_reward_lamports = 6_000;
        let dense = test.add(1_000, 20_000_000); // priority_fee = 20_000, reward >= 2 * 6_000
        test.now = start + Duration::from_micros(500);
        assert_eq!(test.schedule().num_scheduled, 1);
        let dense_work = test.work().pop().unwrap();
        assert_eq!(dense_work.ids, vec![dense.id]);
        assert!(test.container.is_queued(&low));

        // Advancing time releases the low-fee tx once linear + cushion covers another unit.
        test.complete(dense_work, 100, true);
        test.now = start + Duration::from_millis(50);
        assert_eq!(test.schedule().num_scheduled, 1);
        let low_work = test.work().pop().unwrap();
        assert_eq!(low_work.ids, vec![low.id]);
        test.complete(low_work, 100, true);
        test.complete(w1, 100, true);

        // Inside tail_window, low-fee work skips soft pacing so remaining capacity stays usable.
        let mut tail_test = Test::with_lock_index(2, true);
        tail_test.advance_synthetic_clock();
        tail_test.scheduler.fill_time = Some(Duration::from_millis(100));
        tail_test
            .bank
            .write_cost_tracker()
            .unwrap()
            .set_limits(CostTrackerLimits::new(limit, limit, 1_000_000));
        tail_test.scheduler.enable_auction_bypass(Arc::default());
        tail_test.add(1_000, 1_000_000);
        assert_eq!(tail_test.schedule().num_scheduled, 1);
        let _tw1 = tail_test.work().pop().unwrap();
        let deadline = tail_test.now
            + tail_test.scheduler.config.recording_margin
            + tail_test.scheduler.config.tail_window;
        tail_test.scheduler.context.as_mut().unwrap().deadline = deadline;
        tail_test.add(1_000, 1_000_000);
        assert_eq!(tail_test.schedule().num_scheduled, 1);
    }

    #[test]
    fn auction_bypass_pacing_density_floor_warmup_and_no_spam_spin() {
        let mut test = Test::with_lock_index(2, true);
        test.advance_synthetic_clock();
        test.scheduler.config.auction_interval = Duration::from_millis(1);
        test.scheduler.fill_time = Some(Duration::from_millis(100));
        let start = test.now;

        // Low-density >= MIN_PRIORITY_FEE (150k lamports on 600k CU = ~0.25 lam/CU).
        let big_low = test.add(600_000, 250_000);
        let big_cost = test
            .scheduler
            .candidate(&mut test.container, big_low)
            .unwrap()
            .expected_cost;
        // Limit = 8 * big_cost -> 12.5% burst cushion = big_cost.
        let limit = big_cost * 8;
        test.bank
            .write_cost_tracker()
            .unwrap()
            .set_limits(CostTrackerLimits::new(limit, limit, 1_000_000));
        test.scheduler.enable_auction_bypass(Arc::default());

        // Consume the entire 12.5% cushion with the first large tx.
        assert_eq!(test.schedule().num_scheduled, 1);
        let _w1 = test.work().pop().unwrap();

        // A second giant low-density >= 100k tx is soft-paced (< 1.0 lam/CU).
        let big_low2 = test.add(600_000, 250_000);
        test.now = start + Duration::from_micros(100);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert!(test.container.is_queued(&big_low2));
        assert_eq!(test.scheduler.metrics.counters.pacing_deferral_attempts, 1);

        // Additional lower-or-equal-priority spam arrivals do NOT trigger bypass rescans.
        let _spam = test.add(600_000, 100_000);
        test.now = start + Duration::from_micros(200);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(test.scheduler.metrics.counters.auction_waits, 1);
        assert_eq!(test.scheduler.metrics.counters.pacing_deferral_attempts, 1);

        // 2x committed-density rule stays off before block_limit / 16 warmup, and never
        // admits zero-priority-fee transactions even after warmup.
        test.scheduler.metrics.counters.committed_cost_units = (limit / 16).saturating_sub(1);
        test.scheduler.metrics.counters.committed_reward_lamports = 1;
        let mid_cold = test.add(50_000, 400_000); // priority_fee = 20_000, higher priority than big_low2, > linear budget at +300 us
        test.now = start + Duration::from_micros(300);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert!(test.container.is_queued(&mid_cold));
        test.container.remove_by_id(mid_cold.id);

        test.scheduler.metrics.counters.committed_cost_units = limit / 16;
        test.scheduler.metrics.counters.committed_reward_lamports = 1;
        let zero_fee = test.add(1_000, 0);
        let zero_cand = test
            .scheduler
            .candidate(&mut test.container, zero_fee)
            .unwrap();
        assert!(!test.scheduler.bypasses_soft_pacing(&zero_cand, limit));
        test.container.remove_by_id(zero_fee.id);

        // Reset committed stats high so 2x density cannot trigger; HIGH_FEE (>= 1M lamports)
        // still overrides soft pacing unconditionally even when < 1.0 lam/CU.
        test.scheduler.metrics.counters.committed_cost_units = 0;
        test.scheduler.metrics.counters.committed_reward_lamports = 0;
        let big_high = test.add(1_200_000, 900_000); // priority_fee = 1_080_000 (< 1.0 lam/CU)
        let big_high_cand = test
            .scheduler
            .candidate(&mut test.container, big_high)
            .unwrap();
        assert!(test.scheduler.bypasses_soft_pacing(&big_high_cand, limit));
        test.now = start + Duration::from_millis(2);
        assert_eq!(test.schedule().num_scheduled, 1);
        let high_work = test.work().pop().unwrap();
        assert_eq!(high_work.ids, vec![big_high.id]);
        assert!(test.container.is_queued(&big_low2));

        // Exhausting planning_time with zero forward progress must NOT set
        // budget_exhausted_prev_pass or spin on the next call.
        test.scheduler.config.planning_time = Duration::ZERO;
        let waits_before = test.scheduler.metrics.counters.auction_waits;
        let bypasses_before = test.scheduler.metrics.counters.auction_bypasses;
        test.now += Duration::from_millis(1);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert!(!test.scheduler.budget_exhausted_prev_pass);
        test.now += Duration::from_micros(100);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(
            test.scheduler.metrics.counters.auction_waits,
            waits_before + 1
        );
        assert_eq!(
            test.scheduler.metrics.counters.auction_bypasses,
            bypasses_before
        );
    }

    #[test]
    fn auction_bypass_wakes_for_lower_priority_pacing_exception_and_bounds_unproductive_rescans() {
        let mut test = Test::with_lock_index(4, true);
        test.advance_synthetic_clock();
        test.scheduler.config.auction_interval = Duration::from_millis(1);
        test.scheduler.fill_time = Some(Duration::from_millis(100));
        let start = test.now;

        let seed = test.add(1_200_000, 100_000);
        let seed_cost = test
            .scheduler
            .candidate(&mut test.container, seed)
            .unwrap()
            .expected_cost;
        let limit = seed_cost * 8;
        test.bank
            .write_cost_tracker()
            .unwrap()
            .set_limits(CostTrackerLimits::new(limit, limit, 1_000_000));
        test.scheduler.enable_auction_bypass(Arc::default());

        // Consume the entire 12.5% cushion with worker 0; workers 1..3 stay idle.
        assert_eq!(test.schedule().num_scheduled, 1);
        let _w0 = test.work().pop().unwrap();

        // A high-density, low-fee (1,000-lamport) bid stalls pacing at t = start (budget == 0).
        let low = test.add(1_000, 1_000_000); // priority_fee = 1_000, priority ~ 1.49M
        assert_eq!(test.schedule().num_scheduled, 0);
        assert!(test.container.is_queued(&low));

        // Giant low-density spam (150k lamports on 600k CU, < 1.0 lam/CU) does NOT wake.
        let low_dens = test.add(600_000, 250_000);
        assert!(low_dens.priority < low.priority);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(test.scheduler.metrics.counters.auction_waits, 1);

        // A 1.08M-lamport bid has LOWER density priority than `low` (~901k < ~1.49M),
        // yet qualifies for HIGH_FEE and must wake and dispatch immediately at the same timestamp.
        let big_high = test.add(1_200_000, 900_000); // priority_fee = 1_080_000
        assert!(big_high.priority < low.priority);
        assert_eq!(test.schedule().num_scheduled, 1);
        let high_work = test.work().pop().unwrap();
        assert_eq!(high_work.ids, vec![big_high.id]);
        assert!(test.container.is_queued(&low));

        // A >= MIN_PRIORITY_FEE && >= 1.0 lam/CU bid with lower priority than `low`
        // (180k lamports on 150k CU, priority ~ 1.21M < ~1.49M) also wakes immediately.
        let dense_mid = test.add(150_000, 1_200_000); // priority_fee = 180_000
        assert!(dense_mid.priority < low.priority);
        assert_eq!(test.schedule().num_scheduled, 1);
        let mid_work = test.work().pop().unwrap();
        assert_eq!(mid_work.ids, vec![dense_mid.id]);
        assert!(test.container.is_queued(&low));

        // Unproductive exception wakes (buried behind lookahead=1) are bounded per auction_interval.
        test.scheduler.config.lookahead = 1;
        let bypasses_before = test.scheduler.metrics.counters.auction_bypasses;
        let waits_before = test.scheduler.metrics.counters.auction_waits;
        for _ in 0..MAX_UNPRODUCTIVE_PACING_EXCEPTION_WAKES {
            let buried = test.add(1_200_000, 900_000);
            assert!(buried.priority < low.priority);
            assert_eq!(test.schedule().num_scheduled, 0);
        }
        assert_eq!(
            test.scheduler.metrics.counters.auction_bypasses,
            bypasses_before + u64::from(MAX_UNPRODUCTIVE_PACING_EXCEPTION_WAKES)
        );
        let capped = test.add(1_200_000, 900_000);
        assert!(capped.priority < low.priority);
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(
            test.scheduler.metrics.counters.auction_waits,
            waits_before + 1
        );

        // Lifting the auction wait resets the unproductive wake counter.
        test.now = start + Duration::from_millis(1);
        let _ = test.schedule();
        assert_eq!(test.scheduler.unproductive_pacing_exception_wakes, 0);
    }

    #[test]
    fn parked_work_is_bounded_and_overflow_stays_in_the_container() {
        let mut test = Test::new(1);
        test.scheduler.config.max_blocked = 1;
        test.bank
            .write_cost_tracker()
            .unwrap()
            .set_limits(CostTrackerLimits::new(0, 0, 0));
        for _ in 0..3 {
            test.add(1000, 1_000_000);
        }
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(test.scheduler.blocked.len(), 1);
        assert_eq!(test.container.queue_size(), 2);
        assert_eq!(test.container.buffer_size(), 3);
        test.scheduler.clear_scheduling_context(&mut test.container);
        assert_eq!(test.container.queue_size(), 3);
    }

    #[test]
    fn pacing_uses_predicted_outstanding_work_without_lowering_reservations() {
        let mut test = Test::new(1);
        let id = test.add(10_000, 1_000_000);
        let candidate = test.scheduler.candidate(&mut test.container, id).unwrap();
        for _ in 0..4 {
            test.scheduler
                .model
                .observe(candidate.profile, 1000, 100, test.bank.slot());
        }
        assert_eq!(test.schedule().num_scheduled, 1);
        let reserved = test.bank.read_cost_tracker().unwrap().block_cost();
        let predicted = test
            .scheduler
            .inflight
            .values()
            .next()
            .unwrap()
            .expected_cost;
        let limit = test.bank.read_cost_tracker().unwrap().get_block_limit();
        assert!(predicted < reserved);
        assert_eq!(
            test.scheduler
                .pacing_budget(&test.bank, &[], 128, test.now, false),
            limit - predicted
        );
        assert_eq!(
            test.bank.read_cost_tracker().unwrap().block_cost(),
            reserved
        );
    }

    #[test]
    fn pacing_ramps_but_quiet_queues_can_use_available_capacity() {
        let mut test = Test::new(1);
        test.scheduler.fill_time = Some(Duration::from_millis(100));
        test.scheduler.context.as_mut().unwrap().start = test.now;
        let limit = test.bank.read_cost_tracker().unwrap().get_block_limit();
        assert_eq!(
            test.scheduler
                .pacing_budget(&test.bank, &[], 128, test.now, false),
            0
        );
        assert_eq!(
            test.scheduler.pacing_budget(
                &test.bank,
                &[],
                128,
                test.now + Duration::from_millis(50),
                false,
            ),
            limit / 2
        );
        assert_eq!(
            test.scheduler
                .pacing_budget(&test.bank, &[], 127, test.now, false),
            limit
        );
    }

    #[test]
    fn learned_ordering_never_overrides_requested_cost_admission() {
        let mut test = Test::new(1);
        let large = test.add(60_000, 1_000_000);
        let candidate = test
            .scheduler
            .candidate(&mut test.container, large)
            .unwrap();
        for _ in 0..4 {
            test.scheduler
                .model
                .observe(candidate.profile, 1000, 100, test.bank.slot());
        }
        test.insert(test.tx(
            &Keypair::new(),
            &[Pubkey::new_unique(), Pubkey::new_unique()],
            10_000,
            2_000_000,
        ));
        let limit = candidate.requested_cost;
        test.bank
            .write_cost_tracker()
            .unwrap()
            .set_limits(CostTrackerLimits::new(limit, limit, 1_000_000));
        assert_eq!(test.schedule().num_scheduled, 1);
        let work = test.work().pop().unwrap();
        assert_eq!(work.ids, [large.id]);
        assert_eq!(test.bank.read_cost_tracker().unwrap().block_cost(), limit);
        assert_eq!(test.scheduler.metrics.counters.learned_estimates, 1);
        assert_eq!(
            test.scheduler.metrics.counters.block_cost_deferral_attempts,
            1
        );
    }

    #[test]
    fn bank_replacement_and_feature_changes_invalidate_hints() {
        let mut test = Test::new(1);
        let initial = Arc::new(Bank::new_from_parent(
            test.bank.clone(),
            SlotLeader::new_unique(),
            1,
        ));
        test.scheduler.set_scheduling_context(
            &initial,
            test.now,
            test.now + Duration::from_millis(200),
        );
        test.scheduler.model.observe(1, 100, 100, 0);
        let replacement = Arc::new(Bank::new_from_parent(
            test.bank.clone(),
            SlotLeader::new_unique(),
            1,
        ));
        assert_ne!(
            u64::from(initial.bank_id()),
            u64::from(replacement.bank_id())
        );
        test.scheduler.set_scheduling_context(
            &replacement,
            test.now,
            test.now + Duration::from_millis(200),
        );
        assert_eq!(test.scheduler.model.len(), 0);
        test.scheduler.model.observe(1, 100, 100, 0);
        let mut child = Bank::new_from_parent(test.bank.clone(), SlotLeader::new_unique(), 2);
        child.feature_set = Arc::new((*child.feature_set).clone());
        test.scheduler.set_scheduling_context(
            &Arc::new(child),
            test.now,
            test.now + Duration::from_millis(200),
        );
        assert_eq!(test.scheduler.model.len(), 0);
    }

    #[test]
    fn time_threshold_flushes_just_the_selected_worker_batch() {
        let mut test = Test::new(1);
        let id = test.add(1000, 1_000_000);
        let estimate = test
            .scheduler
            .candidate(&mut test.container, id)
            .unwrap()
            .execution_us;
        test.scheduler.config.queue_horizon = Duration::from_micros(estimate * 2);
        for _ in 0..4 {
            test.add(1000, 1_000_000);
        }
        assert_eq!(test.schedule().num_scheduled, 4);
        let work = test.work();
        assert_eq!(work.iter().map(|w| w.ids.len()).collect::<Vec<_>>(), [2, 2]);
        assert!(test.scheduler.metrics.counters.batch_flush_time >= 1);
        assert_eq!(
            test.scheduler.metrics.counters.batch_flush_time
                + test.scheduler.metrics.counters.batch_flush_pass,
            2
        );
        assert_eq!(test.scheduler.metrics.counters.worker_deferral_attempts, 1);
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .worker_post_flush_credit_deferral_attempts,
            1
        );
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .worker_credit_deferral_attempts,
            1
        );
    }

    #[test_case::test_case(false; "ordinary")]
    #[test_case::test_case(true; "final_slot_cold")]
    fn recording_failure_is_reported_separately_and_retried_fees_are_matched(cold_trial: bool) {
        use crate::banking_stage::qos_service::QosService;
        let mut test = Test::with_lock_index(1, cold_trial);
        let fee = if cold_trial {
            test.cold_slot(3, Some(Arc::default()));
            let id = test.add(1_000_000, 100_000);
            test.train_cold(id, 8);
            100_000
        } else {
            test.add(1000, 1_000_000);
            1000
        };
        test.schedule();
        let mut work = test.work().pop().unwrap();
        work.admission.take();
        work.packing.as_mut().unwrap().start_execution();
        let costs = QosService::compute_transaction_costs(
            &test.bank.feature_set,
            work.transactions.iter(),
            std::iter::repeat(Ok(())),
        );
        QosService::remove_or_update_costs(
            work.transactions.iter(),
            costs.iter(),
            None,
            &test.bank,
        );
        test.finished
            .send(FinishedConsumeWork {
                work,
                retryable_indexes: vec![RetryableIndex::new(0, true)],
                extra_info: Some(vec![TransactionResult::NotCommitted(
                    NotCommittedReason::PohTimeout,
                )]),
            })
            .unwrap();
        test.scheduler
            .receive_completed(&mut test.container, &BufferedPacketsDecision::Hold)
            .unwrap();
        assert_eq!(test.scheduler.metrics.counters.recording_failures, 1);
        assert_eq!(test.scheduler.metrics.counters.expired_bank_returns, 0);
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .recording_failure_priority_fee_lamports,
            fee
        );
        assert_eq!(test.schedule().num_scheduled, 1);
        let work = test.work().pop().unwrap();
        test.complete(work, 100, true);
        let c = &test.scheduler.metrics.counters;
        assert_eq!(c.committed_after_time_deferral, 1);
        assert_eq!(c.priority_fees_after_time_deferral, fee);
        assert_eq!(c.final_slot_cold_recording_failures, u64::from(cold_trial));
        assert_eq!(c.final_slot_cold_returned_before_execution, 0);
        assert_eq!(c.final_slot_cold_dispatched, 2 * u64::from(cold_trial));
        assert_eq!(c.final_slot_cold_uncommitted, u64::from(cold_trial));
        assert_eq!(
            c.final_slot_cold_committed_priority_fee_lamports,
            fee * u64::from(cold_trial)
        );
        assert_eq!(c.admitted, 2);
        assert_eq!(c.committed, 1);
        assert_eq!(c.requested_cost_units, c.committed_requested_cost_units * 2);
        assert_eq!(c.predicted_cost_units, c.committed_predicted_cost_units * 2);
    }

    #[test_case::test_case(false; "scan")]
    #[test_case::test_case(true; "index")]
    fn non_immediate_returns_reconsider_once_without_duplicate_queue_entries(indexed: bool) {
        let mut test = Test::with_lock_index(1, indexed);
        let id = test.add(1000, 1_000_000);
        test.schedule();
        let work = test.work().pop().unwrap();
        let unrelated = test.park_on(Pubkey::new_unique(), Wait::Locks);
        test.finished
            .send(FinishedConsumeWork {
                work,
                retryable_indexes: vec![RetryableIndex::new(0, false)],
                extra_info: Some(vec![TransactionResult::NotCommitted(
                    NotCommittedReason::Error(TransactionError::WouldExceedMaxBlockCostLimit),
                )]),
            })
            .unwrap();
        test.scheduler
            .receive_completed(&mut test.container, &BufferedPacketsDecision::Hold)
            .unwrap();
        assert_eq!(test.container.queue_size(), 1);
        assert_eq!(test.container.pop().unwrap(), id);
        assert_eq!(test.scheduler.blocked.len(), 1);
        assert_eq!(test.scheduler.blocked[0].candidate.id, unrelated);
        assert_eq!(test.scheduler.metrics.counters.cost_wakeups, 1);
        assert_eq!(
            test.scheduler.metrics.counters.wake_lock_entries_visited,
            u64::from(!indexed)
        );
        assert_eq!(test.bank.read_cost_tracker().unwrap().block_cost(), 0);
    }

    #[test]
    fn a_warmed_model_can_recover_previously_oversized_tail_work() {
        let mut test = Test::new(1);
        test.scheduler.context.as_mut().unwrap().deadline = test.now + Duration::from_millis(20);
        let id = test.add(1_400_000, 1_000_000);
        let candidate = test.scheduler.candidate(&mut test.container, id).unwrap();
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(test.scheduler.blocked.len(), 1);
        test.scheduler
            .wake(&mut test.container, Some(&Locks::default()), test.now);
        assert_eq!(test.container.queue_size(), 0);
        for _ in 0..4 {
            test.scheduler
                .model
                .observe(candidate.profile, 1000, 100, test.bank.slot());
        }
        test.scheduler
            .wake(&mut test.container, Some(&Locks::default()), test.now);
        assert_eq!(test.container.queue_size(), 1);
        assert_eq!(test.scheduler.metrics.counters.time_wakeups, 1);
        assert_eq!(test.schedule().num_scheduled, 1);
    }

    #[test]
    fn elapsed_planning_time_cannot_extend_the_recording_window() {
        let mut test = Test::new(1);
        test.add(1000, 1_000_000);
        test.scheduler.context.as_mut().unwrap().deadline = test.now + Duration::from_millis(20);
        let summary = test
            .scheduler
            .schedule_inner(
                &mut test.container,
                test.bank.slot(),
                test.now,
                Instant::now() - Duration::from_millis(30),
            )
            .unwrap();
        assert_eq!(summary.num_scheduled, 0);
        assert_eq!(test.container.queue_size(), 1);
        assert_eq!(test.bank.read_cost_tracker().unwrap().block_cost(), 0);
        assert!(test.work().is_empty());
    }

    #[test]
    fn completed_or_frozen_banks_are_not_readmitted_before_the_estimated_deadline() {
        for frozen in [false, true] {
            let mut test = Test::new(1);
            test.add(1000, 1_000_000);
            if frozen {
                test.bank.freeze();
            } else {
                test.bank.fill_bank_with_ticks_for_tests();
            }
            assert_eq!(test.schedule().num_scheduled, 0);
            assert_eq!(test.container.queue_size(), 1);
            assert_eq!(test.bank.read_cost_tracker().unwrap().block_cost(), 0);
        }
    }

    #[test_case::test_case(false, false; "deadline")]
    #[test_case::test_case(true, false; "bank_unavailable")]
    #[test_case::test_case(false, true; "cold_deadline_after_reservation")]
    fn a_partial_batch_that_no_longer_fits_is_restored_and_refunded(
        unavailable: bool,
        trial: bool,
    ) {
        let mut test = Test::with_lock_index(1, true);
        if trial {
            test.cold_slot(3, Some(Arc::default()));
        }
        let id = if trial {
            let id = test.add(1_000_000, 100_000);
            test.train_cold(id, 8);
            id
        } else {
            test.add(1000, 1_000_000)
        };
        let candidate = test.scheduler.candidate(&mut test.container, id).unwrap();
        assert_eq!(test.container.pop().unwrap(), id);
        let (tx, age) = test
            .container
            .get_mut_transaction_state(id.id)
            .unwrap()
            .take_transaction_for_scheduling();
        let locks = Locks::new(&tx);
        test.scheduler
            .common
            .account_locks
            .try_lock_accounts(locks.iter(), ThreadSet::any(1), |_| 0)
            .unwrap();
        let cost = reservation_cost(&test.bank, &tx);
        {
            let mut tracker = test.bank.write_cost_tracker().unwrap();
            tracker.try_add(&cost, locks.writes.iter()).unwrap();
            tracker.add_transactions_in_flight(1);
        }
        let mut guard = PackingWork::new(test.bank.clone(), test.now);
        guard.push(cost, locks.writes);
        test.scheduler.pending_reservations[0] = Some(guard);
        test.scheduler.pending_us[0] = candidate.execution_us;
        test.scheduler.pending_deferrals[0].push(0);
        test.scheduler.pending_candidates[0].push(candidate.clone());
        test.scheduler.common.batches.add_transaction_to_batch(
            0,
            id.id,
            tx,
            age,
            candidate.requested_cost,
            candidate.bytes - SERIALIZED_BATCH_OVERHEAD,
        );
        let deadline = test.scheduler.context.as_ref().unwrap().deadline;
        if unavailable {
            test.bank.fill_bank_with_ticks_for_tests();
        }
        let at = if unavailable { test.now } else { deadline };
        assert_eq!(
            test.scheduler
                .flush(
                    &mut test.container,
                    0,
                    test.bank.slot(),
                    at,
                    true,
                    candidate.shadow_execution_us
                )
                .unwrap(),
            1
        );
        assert!(test.work().is_empty());
        assert_eq!(test.bank.read_cost_tracker().unwrap().block_cost(), 0);
        assert_eq!(
            test.bank
                .read_cost_tracker()
                .unwrap()
                .in_flight_transaction_count(),
            0
        );
        assert_eq!(test.scheduler.metrics.counters.cancelled_before_dispatch, 1);
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .cancelled_priority_fee_lamports,
            candidate.priority_fee
        );
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .final_slot_cold_cancelled_before_dispatch,
            u64::from(trial)
        );
        assert_eq!(
            test.scheduler.metrics.counters.final_slot_cold_dispatched,
            0
        );
        assert_eq!(test.scheduler.blocked.len(), 1);
        assert_eq!(test.container.buffer_size(), 1);
        if !unavailable {
            // A new observation makes the restored transaction eligible again.
            test.scheduler.bank_changed = true;
            test.scheduler.wake(&mut test.container, None, test.now);
            assert_eq!(test.schedule().num_scheduled, 1);
        }
        drop(test);
    }
    #[test]
    fn evicted_parked_nonce_is_purged_from_blocked_index_and_priority_guard() {
        let mut test = Test::with_lock_index(1, true);
        test.scheduler.wake(&mut test.container, None, test.now);
        let shared = Pubkey::new_unique();
        let incumbent = test.insert(test.tx(&Keypair::new(), &[shared], 1_000, 10_000_000));
        assert_eq!(test.container.pop(), Some(incumbent));
        let candidate = test
            .scheduler
            .candidate(&mut test.container, incumbent)
            .unwrap();
        test.scheduler
            .park(&mut test.container, candidate, Wait::Locks, test.now);
        let state = test
            .container
            .get_mut_transaction_state(incumbent.id)
            .unwrap();
        assert!(state.packing_parked);
        assert!(state.packing_lock_indexed);
        assert!(test.container.is_replaceably_parked(&incumbent));

        // While the high-priority incumbent is parked, a lower-priority conflicting tx
        // is deferred by priority_guard.
        let lower = test.insert(test.tx(&Keypair::new(), &[shared], 1_000, 1_000));
        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .priority_guard_deferral_attempts,
            1
        );

        // Simulate exact-bank parked nonce eviction and wake a new lower-priority tx
        // on the same account without any lock release event.
        test.container.remove_parked_nonce_by_id(incumbent.id);
        let second_lower = test.insert(test.tx(&Keypair::new(), &[shared], 1_000, 1_000));
        test.now += test.scheduler.config.auction_interval;
        assert_eq!(test.schedule().num_scheduled, 1);
        assert!(
            test.scheduler
                .indexed_wake
                .as_ref()
                .unwrap()
                .lock_positions
                .is_empty()
        );
        assert_eq!(test.scheduler.metrics.counters.parked_evictions_purged, 1);
        assert_eq!(test.scheduler.metrics.counters.stale_ids, 0);
        assert_eq!(test.scheduler.metrics.counters.wake_stale_entries, 0);
        assert_eq!(test.scheduler.metrics.counters.wake_index_stale_sweeps, 0);
        // The first lower tx remains parked on Wait::Worker; second_lower was scheduled.
        assert_eq!(test.scheduler.blocked.len(), 1);
        assert_eq!(test.scheduler.blocked[0].candidate.id, lower);
        assert_eq!(test.work().len(), 1);
        let _ = second_lower;
    }

    #[test]
    fn evicted_non_lock_parked_nonce_is_purged_and_clears_parked_flag_on_wake() {
        let mut test = Test::with_lock_index(1, true);
        test.scheduler.wake(&mut test.container, None, test.now);
        let bundle_acct = Pubkey::new_unique();
        let a = test.park_on(bundle_acct, Wait::Bundle(0));
        let b = test.park_on(Pubkey::new_unique(), Wait::UntilBank);
        assert!(test.container.is_replaceably_parked(&a));
        assert!(test.container.is_replaceably_parked(&b));

        // Evict `a`; verify swap-remove keeps `b` tracked at position 0 with zero stale_ids.
        test.container.remove_parked_nonce_by_id(a.id);
        test.scheduler.wake(&mut test.container, None, test.now);
        assert_eq!(test.scheduler.blocked.len(), 1);
        assert_eq!(test.scheduler.blocked[0].candidate.id, b);
        assert!(
            test.scheduler
                .indexed_wake
                .as_ref()
                .unwrap()
                .other_positions
                .contains(&0)
        );
        assert_eq!(test.scheduler.metrics.counters.parked_evictions_purged, 1);
        assert_eq!(test.scheduler.metrics.counters.stale_ids, 0);

        // Waking `b` on bank change clears `packing_parked` so it returns as ordinary queued work.
        test.scheduler.bank_changed = true;
        test.scheduler.wake(&mut test.container, None, test.now);
        assert!(test.scheduler.blocked.is_empty());
        assert!(test.container.is_queued(&b));
        assert!(
            !test
                .container
                .get_mut_transaction_state(b.id)
                .unwrap()
                .packing_parked
        );
        assert!(!test.container.is_replaceably_parked(&b));
        assert_eq!(test.scheduler.metrics.counters.stale_ids, 0);
    }

    #[test]
    fn calibrated_cold_model_persists_across_windows_pipelines_and_fences_bam() {
        use crate::bam_dependencies::BamConnectionState::{Connected, Disconnected};
        let mut test = Test::with_lock_index(1, true);
        let bam = Arc::new(AtomicU8::new(Disconnected as u8));
        test.scheduler.enable_calibrated_cold_model(bam.clone());
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .calibrated_cold_model_enabled,
            1
        );

        // Move into a large warmup epoch where slot + 200 (> MAX_AGE_SLOTS=64) stays in-epoch.
        let bank_a = Arc::new(Bank::new_from_parent(
            test.bank.clone(),
            SlotLeader::new_unique(),
            1_000,
        ));
        test.bank = bank_a.clone();
        test.scheduler.set_scheduling_context(
            &test.bank,
            test.now,
            test.now + Duration::from_millis(200),
        );

        let seed = test.add(1_300_000, 100_000);
        let c_seed = test.scheduler.candidate(&mut test.container, seed).unwrap();
        assert!(!c_seed.learned);
        // Calibrated cold prior keeps ~1.3M CU below the 5 ms queue horizon.
        assert!(c_seed.execution_us < 5_000);
        for _ in 0..8 {
            test.scheduler
                .model
                .observe_cold_time(c_seed.requested_cost, 300, test.bank.slot());
        }
        assert_eq!(test.container.pop(), Some(seed));

        // Clear context across leader window gap (200 slots, same epoch): cold_time persists.
        test.scheduler.clear_scheduling_context(&mut test.container);
        let bank_b = Arc::new(Bank::new_from_parent(
            bank_a,
            SlotLeader::new_unique(),
            1_200,
        ));
        assert_eq!(bank_b.epoch(), test.bank.epoch());
        test.bank = bank_b;
        test.now += Duration::from_secs(2);
        // Tight tail deadline (20 ms total -> 10 ms after 10 ms recording margin): baseline
        // 1.3M/30 + 100 = 43.4 ms would be refused, while calibrated warm cold bucket fits.
        test.scheduler.set_scheduling_context(
            &test.bank,
            test.now,
            test.now + Duration::from_millis(20),
        );
        let tx_a = test.add(1_300_000, 100_000);
        let warm = test.scheduler.candidate(&mut test.container, tx_a).unwrap();
        assert_eq!(warm.execution_us, 600); // (300 + 150).max(300) + 150
        assert!(!warm.learned);

        // Two independent 1.3M CU txs pipeline across two sequential passes because
        // available_at increases by 600 us (< 5 ms queue_horizon) with max_batches_per_worker = 2.
        assert_eq!(test.schedule().num_scheduled, 1);
        let tx_b = test.add(1_300_000, 100_000);
        test.now += test.scheduler.config.auction_interval;
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(test.work().len(), 2);
        let _ = tx_b;

        // Under BAM connection, live estimate immediately reverts to conservative baseline
        // without wiping the persisted cold_time bucket.
        let probe = test.add(1_300_000, 100_000);
        bam.store(Connected as u8, Ordering::Release);
        let under_bam = test
            .scheduler
            .candidate(&mut test.container, probe)
            .unwrap();
        assert!(under_bam.execution_us > 40_000);
        bam.store(Disconnected as u8, Ordering::Release);
        let resumed = test
            .scheduler
            .candidate(&mut test.container, probe)
            .unwrap();
        assert_eq!(resumed.execution_us, 600);
    }

    #[test]
    fn final_slot_cold_always_treatment_dispatches_on_control_hashed_slot() {
        use crate::bam_dependencies::BamConnectionState::{Connected, Disconnected};
        let control_slot = (4u64..1_000)
            .find(|&slot| {
                ColdArm::is_final_slot(slot)
                    && ColdTrialBank::for_slot(
                        slot,
                        Instant::now(),
                        Instant::now() + Duration::from_millis(20),
                        &Arc::default(),
                    )
                    .is_some_and(|trial| trial.active_arm() == ColdArm::Control)
            })
            .expect("expected a control-hashed final slot");
        let mut test = Test::with_lock_index(1, true);
        let bam = Arc::new(AtomicU8::new(Disconnected as u8));
        test.scheduler
            .enable_final_slot_cold_estimator_with_mode(bam.clone(), ColdMode::AlwaysTreatment);
        test.cold_slot(control_slot, None);
        let trial = test.add(1_000_000, 100_000);
        test.train_cold(trial, 8);
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(
            test.scheduler.metrics.counters.final_slot_cold_dispatched,
            1
        );
        assert_eq!(test.scheduler.metrics.counters.final_slot_cold_arm, 2);

        // BAM takeover still interrupts the active trial bank.
        bam.store(Connected as u8, Ordering::Release);
        assert_eq!(test.scheduler.active_cold_arm(), ColdArm::Off);
    }

    #[test]
    fn account_in_use_parks_on_bank_lock_skips_unrelated_unlock_wakes_and_drops_waiter() {
        static TEST_RELEASES: AccountLockReleases = AccountLockReleases::new();
        let mut test = Test::with_lock_index(1, true);
        test.scheduler.set_bank_lock_releases(&TEST_RELEASES);

        let shared = Pubkey::new_unique();
        let unrelated = Pubkey::new_unique();
        let holder = test.tx(&Keypair::new(), &[shared], 10_000, 1_000);
        let id = test.insert(test.tx(&Keypair::new(), &[shared], 10_000, 50_000));

        assert_eq!(test.schedule().num_scheduled, 1);
        let mut work = test.work();
        assert_eq!(work.len(), 1);
        let batch = work.pop().unwrap();

        // External holder (e.g. vault-mev / bundle_stage) holds `shared` on the bank.
        let lock_res = test.bank.try_lock_accounts(std::slice::from_ref(&holder));
        assert_eq!(lock_res, vec![Ok(())]);

        test.finished
            .send(FinishedConsumeWork {
                work: batch,
                extra_info: Some(vec![TransactionResult::NotCommitted(
                    NotCommittedReason::Error(TransactionError::AccountInUse),
                )]),
                retryable_indexes: vec![RetryableIndex::new(0, true)],
            })
            .unwrap();
        test.scheduler
            .receive_completed(
                &mut test.container,
                &BufferedPacketsDecision::Consume(test.bank.clone()),
            )
            .unwrap();

        assert_eq!(test.scheduler.blocked.len(), 1);
        assert!(matches!(test.scheduler.blocked[0].wait, Wait::BankLock(_)));
        assert_eq!(
            test.scheduler.metrics.counters.bank_lock_deferral_attempts,
            1
        );
        assert!(TEST_RELEASES.has_waiters());
        assert!(test.container.is_empty());

        // No spin-dispatch while `shared` remains locked.
        assert_eq!(test.schedule().num_scheduled, 0);
        assert!(test.work().is_empty());

        // An unrelated unlock advances generation, but probing sees `shared` still held so
        // the tx stays parked with zero wasted worker dispatches.
        let other = test.tx(&Keypair::new(), &[unrelated], 10_000, 1_000);
        let other_res = test.bank.try_lock_accounts(std::slice::from_ref(&other));
        assert_eq!(other_res, vec![Ok(())]);
        test.bank
            .unlock_accounts(std::slice::from_ref(&other).iter().zip(&other_res));
        TEST_RELEASES.note_freed(1);

        assert_eq!(test.schedule().num_scheduled, 0);
        assert_eq!(test.scheduler.blocked.len(), 1);
        assert!(TEST_RELEASES.has_waiters());
        assert_eq!(test.scheduler.metrics.counters.bank_lock_rechecks, 0);

        // Once the holder unlocks `shared`, the next schedule wakes, dispatches, and drops waiter.
        test.bank
            .unlock_accounts(std::slice::from_ref(&holder).iter().zip(&lock_res));
        TEST_RELEASES.note_freed(1);

        assert_eq!(test.schedule().num_scheduled, 1);
        assert!(test.scheduler.blocked.is_empty());
        assert!(
            !TEST_RELEASES.has_waiters(),
            "watcher must unregister as soon as the last Wait::BankLock entry wakes"
        );
        assert_eq!(test.scheduler.metrics.counters.bank_lock_rechecks, 1);
        assert_eq!(test.scheduler.metrics.counters.wake_bank_lock_admissions, 1);
        let retried = test.work();
        assert_eq!(retried.len(), 1);
        assert_eq!(retried[0].ids, vec![id.id]);
    }

    #[test]
    fn account_in_use_wakes_end_to_end_via_bank_unlock_accounts() {
        let mut test = Test::with_lock_index(1, true);
        let shared = Pubkey::new_unique();
        let holder = test.tx(&Keypair::new(), &[shared], 10_000, 1_000);
        let id = test.insert(test.tx(&Keypair::new(), &[shared], 10_000, 50_000));

        assert_eq!(test.schedule().num_scheduled, 1);
        let batch = test.work().pop().unwrap();
        let lock_res = test.bank.try_lock_accounts(std::slice::from_ref(&holder));
        assert_eq!(lock_res, vec![Ok(())]);

        test.finished
            .send(FinishedConsumeWork {
                work: batch,
                extra_info: Some(vec![TransactionResult::NotCommitted(
                    NotCommittedReason::Error(TransactionError::AccountInUse),
                )]),
                retryable_indexes: vec![RetryableIndex::new(0, true)],
            })
            .unwrap();
        test.scheduler
            .receive_completed(
                &mut test.container,
                &BufferedPacketsDecision::Consume(test.bank.clone()),
            )
            .unwrap();
        assert!(matches!(test.scheduler.blocked[0].wait, Wait::BankLock(_)));

        // Real `Bank::unlock_accounts` moves process-wide `ACCOUNT_LOCK_RELEASES`.
        test.bank
            .unlock_accounts(std::slice::from_ref(&holder).iter().zip(&lock_res));
        assert_eq!(test.schedule().num_scheduled, 1);
        assert!(test.scheduler.blocked.is_empty());
        assert_eq!(test.scheduler.bank_lock_parked, 0);
        assert!(test.scheduler.bank_lock_waiter.is_none());
        assert_eq!(test.work()[0].ids, vec![id.id]);
    }

    #[test]
    fn account_in_use_already_unlocked_retries_immediately_without_leaking_waiter() {
        static TEST_RELEASES: AccountLockReleases = AccountLockReleases::new();
        let mut test = Test::with_lock_index(1, true);
        test.scheduler.set_bank_lock_releases(&TEST_RELEASES);

        let shared = Pubkey::new_unique();
        let id = test.insert(test.tx(&Keypair::new(), &[shared], 10_000, 50_000));
        assert_eq!(test.schedule().num_scheduled, 1);
        let batch = test.work().pop().unwrap();

        // No lock is held by the time `receive_completed` runs -> immediate retry, no waiter.
        test.finished
            .send(FinishedConsumeWork {
                work: batch,
                extra_info: Some(vec![TransactionResult::NotCommitted(
                    NotCommittedReason::Error(TransactionError::AccountInUse),
                )]),
                retryable_indexes: vec![RetryableIndex::new(0, true)],
            })
            .unwrap();
        test.scheduler
            .receive_completed(
                &mut test.container,
                &BufferedPacketsDecision::Consume(test.bank.clone()),
            )
            .unwrap();

        assert!(test.scheduler.blocked.is_empty());
        assert_eq!(
            test.scheduler.metrics.counters.bank_lock_deferral_attempts,
            0
        );
        assert!(!TEST_RELEASES.has_waiters());
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(test.work()[0].ids, vec![id.id]);
    }

    #[test]
    fn account_in_use_bundle_conflict_parks_on_bundle_waiter_without_bank_waiter() {
        static TEST_RELEASES: AccountLockReleases = AccountLockReleases::new();
        let mut test = Test::with_lock_index(1, true);
        test.scheduler.set_bank_lock_releases(&TEST_RELEASES);

        let shared = Pubkey::new_unique();
        let bundle_tx = test.tx(&Keypair::new(), &[shared], 10_000, 1_000);
        let id = test.insert(test.tx(&Keypair::new(), &[shared], 10_000, 50_000));
        assert_eq!(test.schedule().num_scheduled, 1);
        let batch = test.work().pop().unwrap();

        test.scheduler
            .bundle_locker
            .lock_bundle(std::slice::from_ref(&bundle_tx), &test.bank)
            .unwrap();
        test.finished
            .send(FinishedConsumeWork {
                work: batch,
                extra_info: Some(vec![TransactionResult::NotCommitted(
                    NotCommittedReason::Error(TransactionError::AccountInUse),
                )]),
                retryable_indexes: vec![RetryableIndex::new(0, true)],
            })
            .unwrap();
        test.scheduler
            .receive_completed(
                &mut test.container,
                &BufferedPacketsDecision::Consume(test.bank.clone()),
            )
            .unwrap();

        assert_eq!(test.scheduler.blocked.len(), 1);
        assert!(matches!(test.scheduler.blocked[0].wait, Wait::Bundle(_)));
        assert!(!TEST_RELEASES.has_waiters());
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .bundle_conflict_deferral_attempts,
            1
        );

        test.scheduler
            .bundle_locker
            .unlock_bundle(std::slice::from_ref(&bundle_tx), &test.bank)
            .unwrap();
        assert_eq!(test.schedule().num_scheduled, 1);
        assert_eq!(test.work()[0].ids, vec![id.id]);
    }

    #[test]
    fn account_in_use_bank_lock_waiter_is_fenced_and_dropped_on_bam_takeover() {
        use crate::bam_dependencies::BamConnectionState::{Connected, Disconnected};
        static TEST_RELEASES: AccountLockReleases = AccountLockReleases::new();
        let mut test = Test::with_lock_index(1, true);
        let bam = Arc::new(AtomicU8::new(Disconnected as u8));
        test.scheduler.set_bam_state(bam.clone());
        test.scheduler.set_bank_lock_releases(&TEST_RELEASES);

        let shared = Pubkey::new_unique();
        let holder = test.tx(&Keypair::new(), &[shared], 10_000, 1_000);
        let id = test.insert(test.tx(&Keypair::new(), &[shared], 10_000, 50_000));
        assert_eq!(test.schedule().num_scheduled, 1);
        let batch = test.work().pop().unwrap();

        let lock_res = test.bank.try_lock_accounts(std::slice::from_ref(&holder));
        assert_eq!(lock_res, vec![Ok(())]);
        test.finished
            .send(FinishedConsumeWork {
                work: batch,
                extra_info: Some(vec![TransactionResult::NotCommitted(
                    NotCommittedReason::Error(TransactionError::AccountInUse),
                )]),
                retryable_indexes: vec![RetryableIndex::new(0, true)],
            })
            .unwrap();
        test.scheduler
            .receive_completed(
                &mut test.container,
                &BufferedPacketsDecision::Consume(test.bank.clone()),
            )
            .unwrap();
        assert!(TEST_RELEASES.has_waiters());
        assert_eq!(test.scheduler.blocked.len(), 1);

        // BAM takeover releases parked Wait::BankLock entries and drops the watcher immediately.
        bam.store(Connected as u8, Ordering::Release);
        test.scheduler
            .receive_completed(
                &mut test.container,
                &BufferedPacketsDecision::Consume(test.bank.clone()),
            )
            .unwrap();
        assert!(test.scheduler.blocked.is_empty());
        assert!(!TEST_RELEASES.has_waiters());
        assert_eq!(test.container.pop(), Some(id));

        // New AccountInUse while BAM is connected does not re-register the watcher.
        let id2 = test.insert(test.tx(&Keypair::new(), &[shared], 10_000, 60_000));
        assert_eq!(test.schedule().num_scheduled, 1);
        let batch2 = test.work().pop().unwrap();
        test.finished
            .send(FinishedConsumeWork {
                work: batch2,
                extra_info: Some(vec![TransactionResult::NotCommitted(
                    NotCommittedReason::Error(TransactionError::AccountInUse),
                )]),
                retryable_indexes: vec![RetryableIndex::new(0, true)],
            })
            .unwrap();
        test.scheduler
            .receive_completed(
                &mut test.container,
                &BufferedPacketsDecision::Consume(test.bank.clone()),
            )
            .unwrap();
        assert!(test.scheduler.blocked.is_empty());
        assert!(!TEST_RELEASES.has_waiters());
        assert_eq!(test.container.pop(), Some(id2));

        test.bank
            .unlock_accounts(std::slice::from_ref(&holder).iter().zip(&lock_res));
    }

    #[test]
    fn calibrated_model_persists_per_shape_profiles_across_leader_windows_and_clears_on_epoch_or_regression()
     {
        use crate::bam_dependencies::BamConnectionState::{Connected, Disconnected};
        let mut test = Test::with_lock_index(1, true);
        let bam = Arc::new(AtomicU8::new(Disconnected as u8));
        test.scheduler.enable_calibrated_cold_model(bam.clone());

        let bank_a = Arc::new(Bank::new_from_parent(
            test.bank.clone(),
            SlotLeader::new_unique(),
            1_000,
        ));
        test.bank = bank_a.clone();
        test.now = Instant::now();
        test.scheduler.set_scheduling_context(
            &test.bank,
            test.now,
            test.now + Duration::from_millis(200),
        );

        // Train a 1-transfer shape with 4 commits (actual 5_000 CU vs requested 200_000 CU).
        for _ in 0..4 {
            let _ = test.add(200_000, 100_000);
            test.now = Instant::now();
            assert_eq!(test.schedule().num_scheduled, 1);
            let batch = test.work().pop().unwrap();
            test.complete(batch, 5_000, true);
        }

        // Cross a multi-window gap (200 slots > MAX_AGE_SLOTS=64, same epoch).
        test.scheduler.clear_scheduling_context(&mut test.container);
        let bank_b = Arc::new(Bank::new_from_parent(
            bank_a.clone(),
            SlotLeader::new_unique(),
            1_200,
        ));
        assert_eq!(bank_b.epoch(), bank_a.epoch());
        test.bank = bank_b.clone();
        test.now += Duration::from_secs(2);
        test.scheduler.set_scheduling_context(
            &test.bank,
            test.now,
            test.now + Duration::from_millis(200),
        );

        let next_window = test.add(200_000, 100_000);
        let learned = test
            .scheduler
            .candidate(&mut test.container, next_window)
            .unwrap();
        assert!(learned.learned);
        assert!(learned.expected_cost < learned.requested_cost);

        // BAM takeover dynamically fences off the >64-slot profile without wiping it.
        bam.store(Connected as u8, Ordering::Release);
        let fenced = test
            .scheduler
            .candidate(&mut test.container, next_window)
            .unwrap();
        assert!(!fenced.learned);
        assert_eq!(fenced.expected_cost, fenced.requested_cost);

        bam.store(Disconnected as u8, Ordering::Release);
        let resumed = test
            .scheduler
            .candidate(&mut test.container, next_window)
            .unwrap();
        assert!(resumed.learned);
        assert_eq!(test.container.pop(), Some(next_window));

        // Slot regression across `clear_scheduling_context` clears persisted profiles.
        test.scheduler.clear_scheduling_context(&mut test.container);
        let bank_regressed = Arc::new(Bank::new_from_parent(
            bank_a,
            SlotLeader::new_unique(),
            1_150,
        ));
        test.bank = bank_regressed;
        test.now += Duration::from_secs(2);
        test.scheduler.set_scheduling_context(
            &test.bank,
            test.now,
            test.now + Duration::from_millis(200),
        );
        let after_regression = test.add(200_000, 100_000);
        let reset = test
            .scheduler
            .candidate(&mut test.container, after_regression)
            .unwrap();
        assert!(!reset.learned);
    }

    #[test]
    fn loader_v3_and_v4_opcode_gating_preserves_profiles_on_writes_and_invalidates_on_upgrades() {
        use solana_instruction::{AccountMeta, Instruction};

        // Verify zero-alloc fast-path tags match the wire encoding of loader instructions.
        assert_eq!(
            &wincode::serialize(&UpgradeableLoaderInstruction::Write {
                offset: 0,
                bytes: vec![1, 2, 3],
            })
            .unwrap()[..4],
            &LOADER_V3_WRITE_TAG
        );
        assert!(
            solana_loader_v4_interface::instruction::is_write_instruction(
                &LOADER_V4_WRITE_TAG.to_le_bytes()
            )
        );
        assert!(
            solana_loader_v4_interface::instruction::is_copy_instruction(
                &LOADER_V4_COPY_TAG.to_le_bytes()
            )
        );
        assert!(
            solana_loader_v4_interface::instruction::is_set_program_length_instruction(
                &LOADER_V4_SET_PROGRAM_LENGTH_TAG.to_le_bytes()
            )
        );
        assert!(
            solana_loader_v4_interface::instruction::is_deploy_instruction(&3u32.to_le_bytes())
        );
        assert!(
            solana_loader_v4_interface::instruction::is_retract_instruction(&4u32.to_le_bytes())
        );
        assert!(
            solana_loader_v4_interface::instruction::is_transfer_authority_instruction(
                &LOADER_V4_TRANSFER_AUTHORITY_TAG.to_le_bytes()
            )
        );
        assert!(
            solana_loader_v4_interface::instruction::is_finalize_instruction(
                &LOADER_V4_FINALIZE_TAG.to_le_bytes()
            )
        );
        assert!(!_assert_loader_v4_variants(&LoaderV4Instruction::Write {
            offset: 0,
            bytes: vec![],
        }));
        assert!(_assert_loader_v4_variants(&LoaderV4Instruction::Deploy));
        assert!(_assert_loader_v4_variants(&LoaderV4Instruction::Retract));

        let mut test = Test::with_lock_index(1, true);
        let bam = Arc::new(AtomicU8::new(
            crate::bam_dependencies::BamConnectionState::Disconnected as u8,
        ));
        test.scheduler.enable_calibrated_cold_model(bam);

        let seed_profile = |t: &mut Test| {
            t.scheduler.model.observe(777, 10_000, 100, t.bank.slot());
            assert_eq!(t.scheduler.model.len(), 1);
        };
        let make_ix_tx = |t: &Test, ixs: Vec<Instruction>| -> Tx {
            let payer = Keypair::new();
            RuntimeTransaction::from_transaction_for_tests(Transaction::new(
                &[&payer],
                Message::new(&ixs, Some(&payer.pubkey())),
                t.bank.last_blockhash(),
            ))
        };
        let commit_tx = |t: &mut Test, tx: Tx, success: bool| {
            let _ = t.insert(tx);
            t.now = Instant::now();
            assert_eq!(t.schedule().num_scheduled, 1);
            let batch = t.work().pop().unwrap();
            t.complete(batch, 5_000, success);
        };

        let loader_v3 = solana_sdk_ids::bpf_loader_upgradeable::id();
        let loader_v4 = solana_sdk_ids::loader_v4::id();

        seed_profile(&mut test);

        // Non-code-mutating loader v3 instructions must NOT wipe warm profiles.
        let v3_non_mutating: Vec<Vec<Instruction>> = vec![
            vec![
                ComputeBudgetInstruction::set_compute_unit_limit(50_000),
                Instruction::new_with_bytes(
                    loader_v3,
                    &wincode::serialize(&UpgradeableLoaderInstruction::Write {
                        offset: 0,
                        bytes: vec![0xaa; 32],
                    })
                    .unwrap(),
                    vec![
                        AccountMeta::new(Pubkey::new_unique(), false),
                        AccountMeta::new_readonly(Pubkey::new_unique(), false),
                    ],
                ),
            ],
            vec![Instruction::new_with_bytes(
                loader_v3,
                &wincode::serialize(&UpgradeableLoaderInstruction::ExtendProgram {
                    additional_bytes: 1024,
                })
                .unwrap(),
                vec![
                    AccountMeta::new(Pubkey::new_unique(), false),
                    AccountMeta::new(Pubkey::new_unique(), false),
                ],
            )],
            vec![Instruction::new_with_bytes(
                loader_v3,
                &wincode::serialize(&UpgradeableLoaderInstruction::InitializeBuffer).unwrap(),
                vec![
                    AccountMeta::new(Pubkey::new_unique(), false),
                    AccountMeta::new_readonly(Pubkey::new_unique(), false),
                ],
            )],
            vec![Instruction::new_with_bytes(
                loader_v3,
                &wincode::serialize(&UpgradeableLoaderInstruction::SetAuthority).unwrap(),
                vec![
                    AccountMeta::new(Pubkey::new_unique(), false),
                    AccountMeta::new_readonly(Pubkey::new_unique(), false),
                ],
            )],
            // Closing a buffer uses 3 accounts (< 4) and cannot close a live ProgramData.
            vec![Instruction::new_with_bytes(
                loader_v3,
                &wincode::serialize(&UpgradeableLoaderInstruction::Close).unwrap(),
                vec![
                    AccountMeta::new(Pubkey::new_unique(), false),
                    AccountMeta::new(Pubkey::new_unique(), false),
                    AccountMeta::new_readonly(Pubkey::new_unique(), false),
                ],
            )],
            // Non-mutating loader v4 instructions also preserve profiles.
            vec![Instruction::new_with_bytes(
                loader_v4,
                &[
                    LOADER_V4_WRITE_TAG.to_le_bytes().as_slice(),
                    &0u32.to_le_bytes(),
                ]
                .concat(),
                vec![AccountMeta::new(Pubkey::new_unique(), false)],
            )],
            vec![Instruction::new_with_bytes(
                loader_v4,
                &LOADER_V4_FINALIZE_TAG.to_le_bytes(),
                vec![AccountMeta::new(Pubkey::new_unique(), false)],
            )],
        ];
        for ixs in v3_non_mutating {
            let tx = make_ix_tx(&test, ixs);
            assert!(!tx_may_mutate_program_code(&tx));
            commit_tx(&mut test, tx, true);
            assert!(
                test.scheduler.model.len() >= 1,
                "non-mutating loader instruction must preserve profiles"
            );
        }

        // A failed Upgrade cannot mutate code on-chain and must NOT wipe profiles.
        let upgrade_ix = Instruction::new_with_bytes(
            loader_v3,
            &wincode::serialize(&UpgradeableLoaderInstruction::Upgrade).unwrap(),
            vec![
                AccountMeta::new(Pubkey::new_unique(), false),
                AccountMeta::new(Pubkey::new_unique(), false),
                AccountMeta::new(Pubkey::new_unique(), false),
                AccountMeta::new(Pubkey::new_unique(), false),
            ],
        );
        let failed_upgrade = make_ix_tx(&test, vec![upgrade_ix.clone()]);
        assert!(tx_may_mutate_program_code(&failed_upgrade));
        commit_tx(&mut test, failed_upgrade, false);
        assert!(
            test.scheduler.model.len() >= 1,
            "failed Upgrade must not wipe profiles"
        );

        // Code-mutating instructions (and CPI-capable non-builtin calls referencing a loader)
        // MUST clear profiles when they succeed.
        let mutating_cases: Vec<(&str, Vec<Instruction>)> = vec![
            ("v3_upgrade", vec![upgrade_ix]),
            (
                "v3_deploy",
                vec![Instruction::new_with_bytes(
                    loader_v3,
                    &wincode::serialize(&UpgradeableLoaderInstruction::DeployWithMaxDataLen {
                        max_data_len: 4096,
                    })
                    .unwrap(),
                    vec![AccountMeta::new(Pubkey::new_unique(), false)],
                )],
            ),
            (
                "v3_close_programdata",
                vec![Instruction::new_with_bytes(
                    loader_v3,
                    &wincode::serialize(&UpgradeableLoaderInstruction::Close).unwrap(),
                    vec![
                        AccountMeta::new(Pubkey::new_unique(), false),
                        AccountMeta::new(Pubkey::new_unique(), false),
                        AccountMeta::new_readonly(Pubkey::new_unique(), false),
                        AccountMeta::new(Pubkey::new_unique(), false),
                    ],
                )],
            ),
            (
                "v4_deploy",
                vec![Instruction::new_with_bytes(
                    loader_v4,
                    &3u32.to_le_bytes(),
                    vec![AccountMeta::new(Pubkey::new_unique(), false)],
                )],
            ),
            (
                "v4_retract",
                vec![Instruction::new_with_bytes(
                    loader_v4,
                    &4u32.to_le_bytes(),
                    vec![AccountMeta::new(Pubkey::new_unique(), false)],
                )],
            ),
            (
                "cpi_multisig_with_loader_key",
                vec![Instruction::new_with_bytes(
                    Pubkey::new_unique(),
                    &[1, 2, 3, 4],
                    vec![AccountMeta::new_readonly(loader_v3, false)],
                )],
            ),
        ];
        for (label, ixs) in mutating_cases {
            test.scheduler.model.clear_profiles();
            seed_profile(&mut test);
            let tx = make_ix_tx(&test, ixs);
            assert!(tx_may_mutate_program_code(&tx), "{label} must invalidate");
            commit_tx(&mut test, tx, true);
            assert_eq!(
                test.scheduler.model.len(),
                0,
                "{label} must wipe profiles on successful commit"
            );
        }
    }

    #[test]
    fn pending_bundle_tx_hash_parks_dual_submitted_tpu_copy_and_wakes_on_untrack() {
        let mut test = Test::with_lock_index(1, true);
        let shared = Pubkey::new_unique();
        let payer_a = Keypair::new();
        let payer_b = Keypair::new();
        let dual_tx = test.tx(&payer_a, &[shared], 10_000, 1_000_000);
        let unrelated_tx = test.tx(&payer_b, &[Pubkey::new_unique()], 10_000, 500_000);
        let dual_hash = *dual_tx.message_hash();

        let dual_id = test.insert(dual_tx);
        let unrelated_id = test.insert(unrelated_tx);

        // BundleStage buffered a bundle containing `dual_hash`, without pre-locking accounts yet.
        test.scheduler
            .bundle_locker
            .track_pending_tx_hashes([&dual_hash]);

        // Dual-submitted TPU copy yields onto Wait::Bundle while unrelated TPU work schedules.
        assert_eq!(test.schedule().num_scheduled, 1);
        let work = test.work();
        assert_eq!(work.len(), 1);
        assert_eq!(work[0].ids, vec![unrelated_id.id]);
        assert_eq!(test.scheduler.blocked.len(), 1);
        assert_eq!(test.scheduler.blocked[0].candidate.id, dual_id);
        assert!(matches!(test.scheduler.blocked[0].wait, Wait::Bundle(_)));
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .bundle_conflict_deferral_attempts,
            1
        );
        assert_eq!(
            test.scheduler
                .metrics
                .counters
                .bundle_hash_conflict_deferral_attempts,
            1
        );

        // Once BundleStage destroys/clears the bundle, the release watch moves and the TPU
        // copy wakes immediately to execute (or be filtered if already committed).
        test.scheduler
            .bundle_locker
            .untrack_pending_tx_hashes([&dual_hash]);
        assert_eq!(test.schedule().num_scheduled, 1);
        assert!(test.scheduler.blocked.is_empty());
        assert_eq!(test.scheduler.metrics.counters.bundle_rechecks, 1);
        assert_eq!(test.scheduler.metrics.counters.wake_bundle_admissions, 1);
        let resumed = test.work();
        assert_eq!(resumed.len(), 1);
        assert_eq!(resumed[0].ids, vec![dual_id.id]);
    }
}
