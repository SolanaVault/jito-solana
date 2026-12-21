// Preserve the original Vault implementation while carrying it across Jito releases.
#![allow(
    clippy::collapsible_if,
    clippy::derivable_impls,
    clippy::disallowed_macros,
    clippy::large_enum_variant,
    clippy::manual_inspect,
    clippy::manual_is_multiple_of,
    clippy::single_component_path_imports,
    clippy::too_many_arguments,
    clippy::unnecessary_map_or,
    clippy::unnecessary_sort_by
)]

use {
    agave_geyser_plugin_interface::geyser_plugin_interface::{
        GeyserPlugin, GeyserPluginError, ReplicaBlockInfoVersions,
        ReplicaEntryUpdateParentInfoVersions, Result, SlotStatus as GeyserSlotStatus,
    },
    ahash::{AHashMap, AHashSet},
    arc_swap::{ArcSwap, ArcSwapOption},
    crossbeam_channel::{Receiver, SendTimeoutError, Sender, TryRecvError, TrySendError, bounded},
    ipc_channel::ipc::{IpcSender, TryRecvError as IpcTryRecvError},
    json5,
    lazy_static::lazy_static,
    log::{self, error, info, warn},
    prometheus::{self, Encoder, Histogram, HistogramOpts, IntCounter, TextEncoder},
    serde::{Deserialize, de::DeserializeOwned},
    solana_account::{AccountSharedData, ReadableAccount},
    solana_clock::Slot,
    solana_core::tx_submit_api::{
        AccountLockReleaseWaiter, AccountLockReleases, BundleLockBlocker, BundleLockReleaseWatch,
        LeaderSimulateTransactionResult, LeaderSubmitTransactionResult, MissingBankVerdict,
        SubmitOptions, SubmitTiming, SubmitTransactionStatus, ValidatorSimulationSession,
        ValidatorTxApi, WORKING_BANK_ACCOUNT_ABORT, WORKING_BANK_ACCOUNT_LOAD_DATA,
        WORKING_BANK_ACCOUNT_SKIP_DATA, WorkingBankAccountStatus, WorkingBankAccountView,
        WorkingBankAccountsStatus,
    },
    solana_hash::Hash,
    solana_ledger::blockstore_processor::{
        TransactionAccountInfo, TransactionLeaderStatus, TransactionWithAccountsAccountFilterFn,
        TransactionWithAccountsBatch, TransactionWithAccountsFilterVersionFn,
        TransactionWithAccountsHooks, TransactionWithAccountsNotifyFn,
        TransactionWithAccountsShouldNotifyFn, TxWithAccountsProducerSource,
        install_transaction_with_accounts_hooks,
    },
    solana_pubkey::Pubkey,
    std::{
        collections::{BTreeMap, HashMap, HashSet, VecDeque},
        ffi::c_void,
        fs::File,
        io::Read,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        path::Path,
        ptr,
        sync::{
            Arc, Mutex, OnceLock, RwLock,
            atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        },
        thread::{self, JoinHandle},
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    },
    vault_mev_api::{
        AccountFilter, AccountInfo, AccountsActivatedUpdate, AccountsCompactedUpdate,
        AppliedControlKind, BankContext, BankEvent, BankEventKind, ControlAppliedUpdate,
        ControlMessage, ExecutionClock, MessageContent, SIMULATION_CHANNEL_COUNT,
        STANDING_CANCELLED_STATUS, STANDING_EXPIRED_STATUS, STREAM_PROTOCOL_VERSION,
        SimulateTxRequest, SimulateTxUpdate, SimulationFailureProvenance, SimulationResultMode,
        SimulationStreamMessage, SlotStatus, SlotUpdate, StreamOpenedUpdate, StreamSessionId,
        SubmitTxRequest, SubmitTxResult, TransactionControlChannels, TxWithAccountsUpdate,
        UpdateMessage, validate_protocol_version,
    },
};

mod arber_program_index;
mod control_socket;
mod get_account_socket;
mod standing;
mod submit_queue;

fn wire_clock(c: &solana_clock::Clock) -> ExecutionClock {
    ExecutionClock {
        slot: c.slot,
        epoch_start_timestamp: c.epoch_start_timestamp,
        epoch: c.epoch,
        leader_schedule_epoch: c.leader_schedule_epoch,
        unix_timestamp: c.unix_timestamp,
    }
}

fn wire_bank(
    bank: &solana_ledger::blockstore_processor::TransactionWithAccountsBank,
) -> Option<BankContext> {
    Some(BankContext {
        parent_block_id: bank.parent_block_id,
        bank_id: bank.bank_id,
        parent_bank_id: bank.parent_bank_id,
        parent_slot: bank.parent_slot,
        clock: wire_clock(bank.executing_clock.as_ref()?),
    })
}

/// Pair the legacy timestamp with the same executing Clock used for bank provenance.
/// A producer's separate timestamp read may already observe the child's frozen footer.
fn wire_batch_context(batch: &TransactionWithAccountsBatch) -> (Option<BankContext>, i64) {
    let bank = batch.bank.as_ref().and_then(wire_bank);
    let timestamp = bank.map_or(batch.unix_timestamp, |context| context.clock.unix_timestamp);
    (bank, timestamp)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct BankKey {
    slot: Slot,
    bank_id: Option<u64>,
}
impl BankKey {
    fn new(slot: Slot, bank_id: Option<u64>) -> Self {
        Self { slot, bank_id }
    }
}
impl std::fmt::Display for BankKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{:?}", self.slot, self.bank_id)
    }
}

fn map_slot_status(status: &GeyserSlotStatus) -> SlotStatus {
    match status {
        GeyserSlotStatus::Processed => SlotStatus::Processed,
        GeyserSlotStatus::Rooted => SlotStatus::Rooted,
        GeyserSlotStatus::Confirmed => SlotStatus::Confirmed,
        GeyserSlotStatus::FirstShredReceived => SlotStatus::FirstShredReceived,
        GeyserSlotStatus::Completed => SlotStatus::Completed,
        GeyserSlotStatus::CreatedBank => SlotStatus::CreatedBank,
        GeyserSlotStatus::Dead(err) => SlotStatus::Dead(err.clone()),
        GeyserSlotStatus::PrunedPredicted => SlotStatus::PrunedPredicted,
        GeyserSlotStatus::PrunedConfirmed => SlotStatus::PrunedConfirmed,
    }
}

#[derive(Debug)]
struct MsgError(String);

impl std::fmt::Display for MsgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for MsgError {}

fn err(msg: impl Into<String>) -> GeyserPluginError {
    GeyserPluginError::Custom(Box::new(MsgError(msg.into())))
}

fn record_tx_processing_duration(duration: Duration) {
    NOTIFY_TX_PROCESSING_DURATION_SECONDS.observe(duration.as_secs_f64());
    let duration_ns = duration.as_nanos().min(u64::MAX as u128) as u64;
    TX_PROCESSING_TOTAL_NS.fetch_add(duration_ns, Ordering::Relaxed);

    let mut current_min = TX_PROCESSING_MIN_NS.load(Ordering::Relaxed);
    while duration_ns < current_min {
        match TX_PROCESSING_MIN_NS.compare_exchange_weak(
            current_min,
            duration_ns,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(observed) => current_min = observed,
        }
    }

    let mut current_max = TX_PROCESSING_MAX_NS.load(Ordering::Relaxed);
    while duration_ns > current_max {
        match TX_PROCESSING_MAX_NS.compare_exchange_weak(
            current_max,
            duration_ns,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(observed) => current_max = observed,
        }
    }

    let count = TX_PROCESSING_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count % 5000 == 0 {
        // Reset counters every 5000 transactions after logging this window.
        let window_count = TX_PROCESSING_COUNT.swap(0, Ordering::Relaxed);
        let total_ns = TX_PROCESSING_TOTAL_NS.swap(0, Ordering::Relaxed);
        let min_ns = TX_PROCESSING_MIN_NS.swap(u64::MAX, Ordering::Relaxed);
        let max_ns = TX_PROCESSING_MAX_NS.swap(0, Ordering::Relaxed);
        if window_count == 0 || min_ns == u64::MAX {
            return;
        }
        let mean_ns = total_ns as f64 / window_count as f64;
        info!(
            "vault-mev: notify_transaction_batch_direct tx timing (count={}, mean_us={:.2}, \
             min_us={:.2}, max_us={:.2})",
            window_count,
            mean_ns / 1_000.0,
            min_ns as f64 / 1_000.0,
            max_ns as f64 / 1_000.0
        );
    }
}

fn record_replay_stage_timing(
    commit_to_cost_gate_us: Option<u64>,
    cost_gate_to_notifier_us: Option<u64>,
    notifier_queue_us: u64,
) {
    let (Some(commit_to_cost_gate_us), Some(cost_gate_to_notifier_us)) =
        (commit_to_cost_gate_us, cost_gate_to_notifier_us)
    else {
        return;
    };

    REPLAY_COMMIT_TO_COST_TOTAL_US.fetch_add(commit_to_cost_gate_us, Ordering::Relaxed);
    REPLAY_COMMIT_TO_COST_MAX_US.fetch_max(commit_to_cost_gate_us, Ordering::Relaxed);
    REPLAY_COST_TO_NOTIFIER_TOTAL_US.fetch_add(cost_gate_to_notifier_us, Ordering::Relaxed);
    REPLAY_COST_TO_NOTIFIER_MAX_US.fetch_max(cost_gate_to_notifier_us, Ordering::Relaxed);
    REPLAY_NOTIFIER_QUEUE_TOTAL_US.fetch_add(notifier_queue_us, Ordering::Relaxed);
    REPLAY_NOTIFIER_QUEUE_MAX_US.fetch_max(notifier_queue_us, Ordering::Relaxed);

    let count = REPLAY_STAGE_TIMING_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count % 5_000 != 0 {
        return;
    }

    let window_count = REPLAY_STAGE_TIMING_COUNT.swap(0, Ordering::Relaxed);
    if window_count == 0 {
        return;
    }
    let commit_total = REPLAY_COMMIT_TO_COST_TOTAL_US.swap(0, Ordering::Relaxed);
    let commit_max = REPLAY_COMMIT_TO_COST_MAX_US.swap(0, Ordering::Relaxed);
    let notifier_total = REPLAY_COST_TO_NOTIFIER_TOTAL_US.swap(0, Ordering::Relaxed);
    let notifier_max = REPLAY_COST_TO_NOTIFIER_MAX_US.swap(0, Ordering::Relaxed);
    let queue_total = REPLAY_NOTIFIER_QUEUE_TOTAL_US.swap(0, Ordering::Relaxed);
    let queue_max = REPLAY_NOTIFIER_QUEUE_MAX_US.swap(0, Ordering::Relaxed);
    info!(
        "vault-mev: replay producer stage timing (count={}, commit_to_cost_gate_mean_us={:.2}, \
         commit_to_cost_gate_max_us={}, cost_gate_to_notifier_mean_us={:.2}, \
         cost_gate_to_notifier_max_us={}, notifier_queue_mean_us={:.2}, notifier_queue_max_us={})",
        window_count,
        commit_total as f64 / window_count as f64,
        commit_max,
        notifier_total as f64 / window_count as f64,
        notifier_max,
        queue_total as f64 / window_count as f64,
        queue_max,
    );
}

fn record_delivery_timing(queue_duration: Duration, ipc_send_duration: Duration) {
    let queue_us = u64::try_from(queue_duration.as_micros()).unwrap_or(u64::MAX);
    let ipc_send_ns = u64::try_from(ipc_send_duration.as_nanos()).unwrap_or(u64::MAX);
    DELIVERY_QUEUE_TOTAL_US.fetch_add(queue_us, Ordering::Relaxed);
    DELIVERY_QUEUE_MAX_US.fetch_max(queue_us, Ordering::Relaxed);
    IPC_SEND_TOTAL_NS.fetch_add(ipc_send_ns, Ordering::Relaxed);
    IPC_SEND_MAX_NS.fetch_max(ipc_send_ns, Ordering::Relaxed);
    let count = IPC_SEND_TIMING_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count % 5_000 != 0 {
        return;
    }

    let window_count = IPC_SEND_TIMING_COUNT.swap(0, Ordering::Relaxed);
    if window_count == 0 {
        return;
    }
    let queue_total_us = DELIVERY_QUEUE_TOTAL_US.swap(0, Ordering::Relaxed);
    let queue_max_us = DELIVERY_QUEUE_MAX_US.swap(0, Ordering::Relaxed);
    let total_ns = IPC_SEND_TOTAL_NS.swap(0, Ordering::Relaxed);
    let max_ns = IPC_SEND_MAX_NS.swap(0, Ordering::Relaxed);
    info!(
        "vault-mev: transaction delivery timing (count={}, enqueue_to_ipc_mean_us={:.2}, \
         enqueue_to_ipc_max_us={}, ipc_send_mean_us={:.2}, ipc_send_max_us={:.2})",
        window_count,
        queue_total_us as f64 / window_count as f64,
        queue_max_us,
        total_ns as f64 / window_count as f64 / 1_000.0,
        max_ns as f64 / 1_000.0,
    );
}

static MESSAGES_SENT_SINCE_KEEPALIVE: AtomicU64 = AtomicU64::new(0);
static TX_PROCESSING_COUNT: AtomicU64 = AtomicU64::new(0);
static TX_PROCESSING_TOTAL_NS: AtomicU64 = AtomicU64::new(0);
static TX_PROCESSING_MIN_NS: AtomicU64 = AtomicU64::new(u64::MAX);
static TX_PROCESSING_MAX_NS: AtomicU64 = AtomicU64::new(0);
static REPLAY_STAGE_TIMING_COUNT: AtomicU64 = AtomicU64::new(0);
static REPLAY_COMMIT_TO_COST_TOTAL_US: AtomicU64 = AtomicU64::new(0);
static REPLAY_COMMIT_TO_COST_MAX_US: AtomicU64 = AtomicU64::new(0);
static REPLAY_COST_TO_NOTIFIER_TOTAL_US: AtomicU64 = AtomicU64::new(0);
static REPLAY_COST_TO_NOTIFIER_MAX_US: AtomicU64 = AtomicU64::new(0);
static REPLAY_NOTIFIER_QUEUE_TOTAL_US: AtomicU64 = AtomicU64::new(0);
static REPLAY_NOTIFIER_QUEUE_MAX_US: AtomicU64 = AtomicU64::new(0);
static IPC_SEND_TIMING_COUNT: AtomicU64 = AtomicU64::new(0);
static DELIVERY_QUEUE_TOTAL_US: AtomicU64 = AtomicU64::new(0);
static DELIVERY_QUEUE_MAX_US: AtomicU64 = AtomicU64::new(0);
static IPC_SEND_TOTAL_NS: AtomicU64 = AtomicU64::new(0);
static IPC_SEND_MAX_NS: AtomicU64 = AtomicU64::new(0);

fn simulate_roundtrip_sampled() -> bool {
    static SAMPLE: OnceLock<u64> = OnceLock::new();
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let sample = *SAMPLE.get_or_init(|| {
        std::env::var("VAULT_MEV_SIM_RT_SAMPLE")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(100)
    });
    sample != 0 && SEQ.fetch_add(1, Ordering::Relaxed) % sample == 0
}

const SLOT_UPDATE_QUEUE_CAPACITY: usize = 4096;

/// Counter for dropped batches (when queue is full)
static BATCHES_DROPPED: AtomicUsize = AtomicUsize::new(0);
static RELEVANT_DROPPED_TRANSACTIONS: AtomicU64 = AtomicU64::new(0);
static RELEVANT_DROPPED_MATCHED_ACCOUNTS: AtomicU64 = AtomicU64::new(0);
/// Counter for dropped slot terminal notifications
static SLOT_TERMINALS_DROPPED: AtomicUsize = AtomicUsize::new(0);
/// Counter for dropped slot update notifications
static SLOT_UPDATES_DROPPED: AtomicUsize = AtomicUsize::new(0);
/// Monotonic sequence for preserving arrival order when range_start ties.
static BATCH_ARRIVAL_SEQUENCE: AtomicU64 = AtomicU64::new(0);
/// Reorder metrics
static REORDER_GAP_WAIT_STARTED: AtomicU64 = AtomicU64::new(0);
static REORDER_GAP_TIMEOUT_COUNT: AtomicU64 = AtomicU64::new(0);
static REORDER_TIMEOUT_EMITTED_UPDATES: AtomicU64 = AtomicU64::new(0);
static REORDER_UNORDERED_FALLBACK_COUNT: AtomicU64 = AtomicU64::new(0);
static REORDER_STALE_DROPPED_COUNT: AtomicU64 = AtomicU64::new(0);
static REORDER_LATE_OUT_OF_ORDER_BATCHES: AtomicU64 = AtomicU64::new(0);
static REORDER_LATE_OUT_OF_ORDER_UPDATES: AtomicU64 = AtomicU64::new(0);
static REORDER_DEDUPE_DROPPED_UPDATES: AtomicU64 = AtomicU64::new(0);
static REORDER_COVERAGE_EVENTS_ENQUEUED: AtomicU64 = AtomicU64::new(0);
static REORDER_COVERAGE_EVENTS_DROPPED: AtomicU64 = AtomicU64::new(0);
static REORDER_COVERAGE_EVENTS_DUPLICATE_DROPPED: AtomicU64 = AtomicU64::new(0);
static REORDER_COVERAGE_SKIPPED_FOR_RELEVANT: AtomicU64 = AtomicU64::new(0);
static REORDER_COVERAGE_GRACE_STARTED: AtomicU64 = AtomicU64::new(0);
static REORDER_COVERAGE_GRACE_CANCELED: AtomicU64 = AtomicU64::new(0);
static REORDER_COVERAGE_GRACE_EXPIRED: AtomicU64 = AtomicU64::new(0);
static REORDER_COVERAGE_GRACE_EMITTED_UPDATES: AtomicU64 = AtomicU64::new(0);
static REORDER_COVERAGE_GRACE_BYPASSED_NON_REPLAY: AtomicU64 = AtomicU64::new(0);
static REORDER_REPLAY_START_GRACE_STARTED: AtomicU64 = AtomicU64::new(0);
static REORDER_REPLAY_START_GRACE_CANCELED: AtomicU64 = AtomicU64::new(0);
static REORDER_REPLAY_START_GRACE_EXPIRED: AtomicU64 = AtomicU64::new(0);
static REORDER_REPLAY_START_GRACE_EMITTED_UPDATES: AtomicU64 = AtomicU64::new(0);
static REORDER_EARLY_RELEASE_COUNT: AtomicU64 = AtomicU64::new(0);
static REORDER_EARLY_RELEASE_UPDATES: AtomicU64 = AtomicU64::new(0);
static REORDER_GAP_BLOCKED_COUNT: AtomicU64 = AtomicU64::new(0);
static REORDER_ORDERED_UPDATES_EMITTED: AtomicU64 = AtomicU64::new(0);
static REORDER_ORDER_VIOLATION_COUNT: AtomicU64 = AtomicU64::new(0);
static REORDER_STATS_EVENT_COUNT: AtomicU64 = AtomicU64::new(0);
static NOTIFIER_FAST_DROPPED: AtomicU64 = AtomicU64::new(0);
static NOTIFIER_FAST_DROP_LAST_WARN_MS: AtomicU64 = AtomicU64::new(0);
static NOTIFIER_CALLBACK_BUDGET_EXCEEDED: AtomicU64 = AtomicU64::new(0);
static NOTIFIER_CALLBACK_BUDGET_LAST_WARN_MS: AtomicU64 = AtomicU64::new(0);
static REORDER_TIMEOUT_UPDATES_BY_SOURCE: OnceLock<[AtomicU64; TX_WITH_ACCOUNTS_SOURCE_COUNT]> =
    OnceLock::new();
static REORDER_LATE_UPDATES_BY_SOURCE: OnceLock<[AtomicU64; TX_WITH_ACCOUNTS_SOURCE_COUNT]> =
    OnceLock::new();

lazy_static! {
    static ref TX_RECEIVED_TOTAL: IntCounter = IntCounter::new(
        "tx_received_total",
        "Transactions received by submit_transaction_when_leader",
    )
    .unwrap();
    static ref TX_RESULT_TOTAL: prometheus::IntCounterVec = prometheus::IntCounterVec::new(
        prometheus::Opts::new("tx_result_total", "Transaction results by status"),
        &["status"],
    )
    .unwrap();
    static ref STANDING_REGISTERED_TOTAL: prometheus::IntCounterVec =
        prometheus::IntCounterVec::new(
            prometheus::Opts::new(
                "vault_mev_standing_registered_total",
                "Standing submissions registered for re-execution on touch, by outcome",
            ),
            &["outcome"],
        )
        .unwrap();
    static ref STANDING_EXECUTIONS_TOTAL: prometheus::IntCounterVec =
        prometheus::IntCounterVec::new(
            prometheus::Opts::new(
                "vault_mev_standing_executions_total",
                "Standing re-executions on the leader bank, by status",
            ),
            &["status"],
        )
        .unwrap();
    static ref STANDING_REMOVED_TOTAL: prometheus::IntCounterVec =
        prometheus::IntCounterVec::new(
            prometheus::Opts::new(
                "vault_mev_standing_removed_total",
                "Standing entries removed, by reason",
            ),
            &["reason"],
        )
        .unwrap();
    static ref STANDING_HELD_CANCELS_TOTAL: prometheus::IntCounter = prometheus::IntCounter::new(
        "vault_mev_standing_held_cancels_total",
        "CancelStanding requests that reached a submission while it was held for the leader bank",
    )
    .unwrap();
    static ref STANDING_TOUCHES_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_standing_touches_total",
        "Leader-bank batches that wrote at least one watched account",
    )
    .unwrap();
    static ref STANDING_TOUCHES_FILTERED_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_standing_touches_filtered_total",
        "Standing entries reached by a watched write that moved no token balance by \
         VAULT_MEV_STANDING_MIN_MOVE_BPS",
    )
    .unwrap();
    static ref STANDING_BANK_OPEN_QUEUED_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_standing_bank_open_queued_total",
        "Standing entries watching the Clock sysvar queued to run at the top of one of our \
         leader banks",
    )
    .unwrap();
    static ref STANDING_BUDGET_EXHAUSTED_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_standing_budget_exhausted_total",
        "Slots whose standing execution budget (STANDING_MAX_EXECUTIONS_PER_SLOT) ran out with \
         entries still queued",
    )
    .unwrap();
    static ref STANDING_LOCK_REQUEUES_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_standing_lock_requeues_total",
        "Standing entries queued again after a lock timeout or a cost-limit refusal, without a \
         touch",
    )
    .unwrap();
    static ref STANDING_COST_LIMIT_REFUSALS_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_standing_cost_limit_refusals_total",
        "Standing submissions and re-executions the leader bank's cost tracker refused \
         (WouldExceedMaxBlockCostLimit / WouldExceedMaxAccountCostLimit)",
    )
    .unwrap();
    static ref STANDING_COST_REFUND_TOTAL: prometheus::IntCounterVec = prometheus::IntCounterVec::new(
        prometheus::Opts::new("vault_mev_standing_cost_refund_total", "Bounded capacity probes and standing retries (checked, queued, insufficient, next_bank, bam_disabled)"), &["event"]
    ).unwrap();
    static ref STANDING_ENTRIES: prometheus::IntGauge = prometheus::IntGauge::new(
        "vault_mev_standing_entries",
        "Standing submissions currently registered",
    )
    .unwrap();
    static ref STANDING_BUNDLE_RELEASE_TOTAL: prometheus::IntCounterVec =
        prometheus::IntCounterVec::new(
            prometheus::Opts::new(
                "vault_mev_standing_bundle_release_total",
                "Standing entries refused on a queued bundle's account locks: queued when the \
                 bundle locker released them (queued), taken while still held and put back \
                 unrun (parked), set waiting by their initial submission (initial_wait)",
            ),
            &["event"],
        )
        .unwrap();
    static ref STANDING_BANK_RELEASE_TOTAL: prometheus::IntCounterVec =
        prometheus::IntCounterVec::new(
            prometheus::Opts::new(
                "vault_mev_standing_bank_release_total",
                "Standing entries refused on the leader bank's own account locks: queued when \
                 the bank's locks released them (queued), taken while still held and put back \
                 unrun (parked), set waiting by their initial submission (initial_wait)",
            ),
            &["event"],
        )
        .unwrap();
    static ref STANDING_BANK_RELEASE_EXECUTIONS_TOTAL: prometheus::IntCounterVec =
        prometheus::IntCounterVec::new(
            prometheus::Opts::new(
                "vault_mev_standing_bank_release_executions_total",
                "Standing re-executions queued by a bank-lock release, by status",
            ),
            &["status"],
        )
        .unwrap();
    static ref STANDING_BUNDLE_RELEASE_EXECUTIONS_TOTAL: prometheus::IntCounterVec =
        prometheus::IntCounterVec::new(
            prometheus::Opts::new(
                "vault_mev_standing_bundle_release_executions_total",
                "Standing re-executions queued by a bundle-lock release, by status",
            ),
            &["status"],
        )
        .unwrap();
    static ref STANDING_BUNDLE_RELEASE_WAIT_US: Histogram = Histogram::with_opts(
        HistogramOpts::new(
            "vault_mev_standing_bundle_release_wait_us",
            "Refusal on a queued bundle's account locks to the release that queued the entry \
             again, for the executions that ran, microseconds",
        )
        .buckets(vec![
            10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0, 25000.0,
            50000.0, 100000.0,
        ]),
    )
    .unwrap();
    static ref STANDING_TOUCH_TO_LOCK_ATTEMPT_US: Histogram = Histogram::with_opts(
        HistogramOpts::new(
            "vault_mev_standing_touch_to_lock_attempt_us",
            "Touch (notifier callback on the banking thread) to the standing execution's first \
             account-lock attempt, microseconds",
        )
        .buckets(vec![
            10.0, 25.0, 50.0, 100.0, 150.0, 200.0, 300.0, 500.0, 750.0, 1000.0, 2000.0, 5000.0,
        ]),
    )
    .unwrap();
    static ref STANDING_TOUCH_TO_LOCKED_US: Histogram = Histogram::with_opts(
        HistogramOpts::new(
            "vault_mev_standing_touch_to_locked_us",
            "Touch to the standing execution holding its account locks, microseconds",
        )
        .buckets(vec![
            10.0, 25.0, 50.0, 100.0, 150.0, 200.0, 300.0, 500.0, 750.0, 1000.0, 2000.0, 5000.0,
        ]),
    )
    .unwrap();
    static ref STANDING_PREPARED_TOTAL: prometheus::IntCounterVec =
        prometheus::IntCounterVec::new(
            prometheus::Opts::new(
                "vault_mev_standing_prepared_total",
                "Standing entries whose transaction was prepared (verified once) at registration",
            ),
            &["outcome"],
        )
        .unwrap();
    static ref STANDING_DIRECTION_TOTAL: prometheus::IntCounterVec =
        prometheus::IntCounterVec::new(
            prometheus::Opts::new(
                "vault_mev_standing_direction_total",
                "Standing executions by how their queuing touch bore on the entry's direction",
            ),
            &["direction"],
        )
        .unwrap();
    static ref TX_WITH_ACCOUNTS_BATCHES_SENT_TOTAL: IntCounter = IntCounter::new(
        "tx_with_accounts_batches_sent_total",
        "Batches successfully queued in notify_transaction_batch_direct",
    )
    .unwrap();
    static ref LEADER_SLOTS_TOTAL: IntCounter = IntCounter::new(
        "leader_slots_total",
        "Slots where this validator is leader (counted once per slot)",
    )
    .unwrap();
    static ref NOTIFY_TX_PROCESSING_DURATION_SECONDS: Histogram = Histogram::with_opts(
        HistogramOpts::new(
            "notify_transaction_processing_duration_seconds",
            "Per-tx processing time in notify_transaction_batch_direct",
        )
        .buckets(vec![
            // Microsecond-focused buckets for high-volume fast-path tx processing,
            // with a millisecond tail for outliers.
            0.25e-6, 0.5e-6, 1e-6, 2e-6, 3e-6, 5e-6, 7.5e-6, 10e-6, 15e-6, 20e-6, 30e-6, 50e-6,
            75e-6, 100e-6, 250e-6, 500e-6, 1e-3, 2.5e-3, 5e-3, 10e-3, 25e-3, 50e-3, 100e-3,
        ]),
    )
    .unwrap();
    static ref STREAM_RING_MESSAGES: prometheus::IntGauge = prometheus::IntGauge::new(
        "vault_mev_stream_ring_messages",
        "Serialized frames currently retained for same-session replay",
    )
    .unwrap();
    static ref STREAM_RING_BYTES: prometheus::IntGauge = prometheus::IntGauge::new(
        "vault_mev_stream_ring_bytes",
        "Serialized bytes currently retained for same-session replay",
    )
    .unwrap();
    static ref STREAM_FRAMES_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_stream_frames_total",
        "New sequenced stream frames written to the updates sink",
    )
    .unwrap();
    static ref STREAM_REPLAY_REQUESTS_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_stream_replay_requests_total",
        "Same-session replay requests received",
    )
    .unwrap();
    static ref STREAM_REPLAY_FRAMES_TOTAL: IntCounter = IntCounter::new(
        "vault_mev_stream_replay_frames_total",
        "Retained frames resent for same-session replay",
    )
    .unwrap();
    static ref STREAM_BANK_RETIRED_TOTAL: prometheus::IntCounter = prometheus::IntCounter::new(
        "vault_mev_stream_bank_retired_total",
        "Banks found missing from BankForks off the rooted chain at publication and retired \
         as abandoned instead of poisoning the stream",
    )
    .unwrap();
    static ref STREAM_POISON_TOTAL: prometheus::IntCounterVec = prometheus::IntCounterVec::new(
        prometheus::Opts::new(
            "vault_mev_stream_poison_total",
            "Streams invalidated by loss or a bounded-resource failure",
        ),
        &["reason"],
    )
    .unwrap();
    static ref STREAM_ACTIVATION_DURATION_SECONDS: Histogram = Histogram::with_opts(
        HistogramOpts::new(
            "vault_mev_stream_activation_duration_seconds",
            "Time from an additive subscription request to its completed-bank image",
        )
        .buckets(vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]),
    )
    .unwrap();
    static ref STREAM_ADDITION_ACCOUNTS: Histogram = Histogram::with_opts(
        HistogramOpts::new(
            "vault_mev_stream_addition_accounts",
            "Exact accounts carried by an incremental subscription request",
        )
        .buckets(vec![1.0, 8.0, 32.0, 128.0, 256.0, 512.0, 1024.0, 2048.0]),
    )
    .unwrap();
    static ref STREAM_COMPACTION_ACCOUNTS: Histogram = Histogram::with_opts(
        HistogramOpts::new(
            "vault_mev_stream_compaction_accounts",
            "Physical exact-account membership after compaction",
        )
        .buckets(vec![1_000.0, 4_096.0, 10_000.0, 25_000.0, 50_000.0, 100_000.0]),
    )
    .unwrap();
}

static METRICS_REGISTERED: OnceLock<()> = OnceLock::new();

fn register_prometheus_metrics() {
    METRICS_REGISTERED.get_or_init(|| {
        let registry = prometheus::default_registry();
        for (name, result) in [
            (
                "tx_received_total",
                registry.register(Box::new(TX_RECEIVED_TOTAL.clone())),
            ),
            (
                "tx_result_total",
                registry.register(Box::new(TX_RESULT_TOTAL.clone())),
            ),
            (
                "vault_mev_standing_registered_total",
                registry.register(Box::new(STANDING_REGISTERED_TOTAL.clone())),
            ),
            (
                "vault_mev_standing_executions_total",
                registry.register(Box::new(STANDING_EXECUTIONS_TOTAL.clone())),
            ),
            (
                "vault_mev_standing_removed_total",
                registry.register(Box::new(STANDING_REMOVED_TOTAL.clone())),
            ),
            (
                "vault_mev_standing_held_cancels_total",
                registry.register(Box::new(STANDING_HELD_CANCELS_TOTAL.clone())),
            ),
            (
                "vault_mev_standing_touches_total",
                registry.register(Box::new(STANDING_TOUCHES_TOTAL.clone())),
            ),
            (
                "vault_mev_standing_touches_filtered_total",
                registry.register(Box::new(STANDING_TOUCHES_FILTERED_TOTAL.clone())),
            ),
            (
                "vault_mev_standing_bank_open_queued_total",
                registry.register(Box::new(STANDING_BANK_OPEN_QUEUED_TOTAL.clone())),
            ),
            (
                "vault_mev_standing_lock_requeues_total",
                registry.register(Box::new(STANDING_LOCK_REQUEUES_TOTAL.clone())),
            ),
            (
                "vault_mev_standing_cost_limit_refusals_total",
                registry.register(Box::new(STANDING_COST_LIMIT_REFUSALS_TOTAL.clone())),
            ),
            (
                "vault_mev_standing_budget_exhausted_total",
                registry.register(Box::new(STANDING_BUDGET_EXHAUSTED_TOTAL.clone())),
            ),
            (
                "vault_mev_standing_cost_refund_total",
                registry.register(Box::new(STANDING_COST_REFUND_TOTAL.clone())),
            ),
            (
                "vault_mev_standing_entries",
                registry.register(Box::new(STANDING_ENTRIES.clone())),
            ),
            (
                "vault_mev_standing_bundle_release_total",
                registry.register(Box::new(STANDING_BUNDLE_RELEASE_TOTAL.clone())),
            ),
            (
                "vault_mev_standing_bundle_release_executions_total",
                registry.register(Box::new(STANDING_BUNDLE_RELEASE_EXECUTIONS_TOTAL.clone())),
            ),
            (
                "vault_mev_standing_bank_release_total",
                registry.register(Box::new(STANDING_BANK_RELEASE_TOTAL.clone())),
            ),
            (
                "vault_mev_standing_bank_release_executions_total",
                registry.register(Box::new(STANDING_BANK_RELEASE_EXECUTIONS_TOTAL.clone())),
            ),
            (
                "vault_mev_standing_bundle_release_wait_us",
                registry.register(Box::new(STANDING_BUNDLE_RELEASE_WAIT_US.clone())),
            ),
            (
                "vault_mev_standing_touch_to_lock_attempt_us",
                registry.register(Box::new(STANDING_TOUCH_TO_LOCK_ATTEMPT_US.clone())),
            ),
            (
                "vault_mev_standing_touch_to_locked_us",
                registry.register(Box::new(STANDING_TOUCH_TO_LOCKED_US.clone())),
            ),
            (
                "vault_mev_standing_prepared_total",
                registry.register(Box::new(STANDING_PREPARED_TOTAL.clone())),
            ),
            (
                "vault_mev_standing_direction_total",
                registry.register(Box::new(STANDING_DIRECTION_TOTAL.clone())),
            ),
            (
                "tx_with_accounts_batches_sent_total",
                registry.register(Box::new(TX_WITH_ACCOUNTS_BATCHES_SENT_TOTAL.clone())),
            ),
            (
                "leader_slots_total",
                registry.register(Box::new(LEADER_SLOTS_TOTAL.clone())),
            ),
            (
                "notify_transaction_processing_duration_seconds",
                registry.register(Box::new(NOTIFY_TX_PROCESSING_DURATION_SECONDS.clone())),
            ),
            (
                "vault_mev_stream_ring_messages",
                registry.register(Box::new(STREAM_RING_MESSAGES.clone())),
            ),
            (
                "vault_mev_stream_ring_bytes",
                registry.register(Box::new(STREAM_RING_BYTES.clone())),
            ),
            (
                "vault_mev_stream_frames_total",
                registry.register(Box::new(STREAM_FRAMES_TOTAL.clone())),
            ),
            (
                "vault_mev_stream_replay_requests_total",
                registry.register(Box::new(STREAM_REPLAY_REQUESTS_TOTAL.clone())),
            ),
            (
                "vault_mev_stream_replay_frames_total",
                registry.register(Box::new(STREAM_REPLAY_FRAMES_TOTAL.clone())),
            ),
            (
                "vault_mev_stream_poison_total",
                registry.register(Box::new(STREAM_POISON_TOTAL.clone())),
            ),
            (
                "vault_mev_stream_bank_retired_total",
                registry.register(Box::new(STREAM_BANK_RETIRED_TOTAL.clone())),
            ),
            (
                "vault_mev_stream_activation_duration_seconds",
                registry.register(Box::new(STREAM_ACTIVATION_DURATION_SECONDS.clone())),
            ),
            (
                "vault_mev_stream_addition_accounts",
                registry.register(Box::new(STREAM_ADDITION_ACCOUNTS.clone())),
            ),
            (
                "vault_mev_stream_compaction_accounts",
                registry.register(Box::new(STREAM_COMPACTION_ACCOUNTS.clone())),
            ),
        ] {
            if let Err(e) = result {
                warn!("vault-mev: failed to register metric {}: {}", name, e);
            }
        }
        get_account_socket::register_prometheus_metrics(registry);
    });
}

fn submit_transaction_status_name(status: SubmitTransactionStatus) -> &'static str {
    match status {
        SubmitTransactionStatus::Success => "success",
        SubmitTransactionStatus::NotInitialized => "not_initialized",
        SubmitTransactionStatus::NotLeader => "not_leader",
        SubmitTransactionStatus::DeserializationFailed => "deserialization_failed",
        SubmitTransactionStatus::ExecutionFailed => "execution_failed",
        SubmitTransactionStatus::RecordFailed => "record_failed",
        SubmitTransactionStatus::EntryBytesLimitExceeded => "entry_bytes_limit_exceeded",
        SubmitTransactionStatus::CommitFailed => "commit_failed",
        SubmitTransactionStatus::InvalidArgument => "invalid_argument",
        SubmitTransactionStatus::UnsupportedMode => "unsupported_mode",
        SubmitTransactionStatus::RateLimited => "rate_limited",
        SubmitTransactionStatus::TooCloseToEndOfSlot => "too_close_to_end_of_slot",
        SubmitTransactionStatus::AccountInUse => "account_in_use",
        SubmitTransactionStatus::Enqueued => "enqueued",
        SubmitTransactionStatus::EnqueueFailed => "enqueue_failed",
        // Withdrawn while held for the leader bank: the client's existing cancel outcome.
        SubmitTransactionStatus::Cancelled => STANDING_CANCELLED_STATUS,
    }
}

fn record_tx_result_status(status: SubmitTransactionStatus) {
    let label = submit_transaction_status_name(status);
    TX_RESULT_TOTAL.with_label_values(&[label]).inc();
}

#[derive(Debug)]
struct SimulationResultsSink {
    session_id: StreamSessionId,
    sender: IpcSender<SimulationStreamMessage>,
}

/// Bound the waiting queue so submissions can fail quickly under sustained load.
const SUBMIT_QUEUE_CAPACITY: usize = 64;
/// Held submissions occupy workers until the leader bank opens.
const SUBMIT_WORKERS_DEFAULT: usize = 24;

fn submit_worker_count() -> usize {
    std::env::var("VAULT_MEV_SUBMIT_WORKERS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|count| *count > 0)
        .unwrap_or(SUBMIT_WORKERS_DEFAULT)
}

fn submit_error_result(
    request_id: u64,
    status: SubmitTransactionStatus,
    err: impl Into<String>,
) -> SubmitTxResult {
    SubmitTxResult {
        bank_id: None,
        request_id,
        status: submit_transaction_status_name(status).to_string(),
        slot: 0,
        err: Some(err.into()),
        units_consumed: 0,
        profit_lamports: None,
        priority_fee_payment: None,
        failure_provenance: None,
        signature: None,
        attempt: 0,
        standing: false,
    }
}

/// Final notice for a standing entry the registry removed without executing it.
fn standing_notice_message(notice: &standing::StandingNotice) -> SubmitTxResult {
    let status = match notice.removal {
        standing::StandingRemoval::Expired => STANDING_EXPIRED_STATUS,
        _ => STANDING_CANCELLED_STATUS,
    };
    SubmitTxResult {
        bank_id: None,
        request_id: notice.request_id,
        status: status.to_string(),
        slot: 0,
        err: None,
        units_consumed: 0,
        profit_lamports: None,
        priority_fee_payment: None,
        failure_provenance: None,
        signature: notice.signature.clone(),
        attempt: notice.attempt,
        standing: false,
    }
}

/// Marker of the bundle-lock blocker list appended to a refusal's error text
/// ([`err_with_bundle_lock_blockers`]).
pub const BUNDLE_LOCK_BLOCKERS_MARKER: &str = "bundle_lock_blockers=";
/// At most this many blockers are named in the error text.
const BUNDLE_LOCK_BLOCKERS_IN_ERR: usize = 16;

/// The error text of an `AccountInUse` that ended on a queued bundle's locks, with the accounts
/// those locks held appended as `; bundle_lock_blockers=<base58>:w,<base58>:r` (`w`: we write it,
/// `r`: we read it), at most [`BUNDLE_LOCK_BLOCKERS_IN_ERR`] of them. Protocol v10's
/// `SubmitTxResult` has no field for them and `err` is free text the client already parses (the
/// profit-guard marker rides in it the same way), so the client can route around a pre-locked
/// account without a protocol change; a client that does not parse it reads the same error as
/// before, followed by the suffix.
fn err_with_bundle_lock_blockers(
    err: Option<String>,
    blockers: &[BundleLockBlocker],
) -> Option<String> {
    if blockers.is_empty() {
        return err;
    }
    let mut text = err.unwrap_or_else(|| "account in use".to_string());
    text.push_str("; ");
    text.push_str(BUNDLE_LOCK_BLOCKERS_MARKER);
    for (index, blocker) in blockers
        .iter()
        .take(BUNDLE_LOCK_BLOCKERS_IN_ERR)
        .enumerate()
    {
        if index > 0 {
            text.push(',');
        }
        text.push_str(&blocker.pubkey.to_string());
        text.push_str(if blocker.writable { ":w" } else { ":r" });
    }
    Some(text)
}

fn submit_result_message(request_id: u64, result: LeaderSubmitTransactionResult) -> SubmitTxResult {
    let LeaderSubmitTransactionResult {
        bank_id,
        status,
        slot,
        units_consumed,
        profit_lamports,
        net_profit_lamports: _,
        priority_fee_payment,
        cost_refund_watch: _,
        err,
        failure_provenance,
        signature,
        untouched_lock_conflict: _,
        bundle_lock_blockers,
        bank_lock_blockers: _,
    } = result;
    let err = err_with_bundle_lock_blockers(err, &bundle_lock_blockers);
    SubmitTxResult {
        bank_id,
        request_id,
        status: submit_transaction_status_name(status).to_string(),
        slot,
        err,
        units_consumed,
        profit_lamports,
        priority_fee_payment: priority_fee_payment.map(|payment| {
            vault_mev_api::PriorityFeePayment {
                signature: payment.signature.to_string(),
                priority_fee_lamports: payment.priority_fee_lamports,
            }
        }),
        failure_provenance: failure_provenance.map(|provenance| SimulationFailureProvenance {
            instruction_index: provenance.instruction_index,
            custom_error: provenance.custom_error,
            failed_program_id: provenance.failed_program_id,
            profit_guard_program_id: provenance.profit_guard_program_id,
        }),
        signature,
        attempt: 0,
        standing: false,
    }
}

/// `spin_loop` iterations between two polls of the standing queue (about a microsecond).
const STANDING_POLL_SPIN: u32 = 64;

/// The standing executor's side of the bank-lock release wake (see the `standing` module docs).
/// While entries wait for a bank-lock release it is registered as a waiter on the banks'
/// release generation (the unlock path moves it only then) and reads the waiting entries'
/// accounts against the current leader bank's locks whenever the generation or the registry's
/// wait epoch moved, at least every [`Self::RECHECK`] (a new leader bank frees the refusing
/// bank's locks without an unlock in it), and again shortly after an answer that could not be
/// read (no leader bank, or its lock mutex busy). Each check takes the registry lock once, and a
/// second time only when an entry is released; the bank's lock mutex is only ever `try_lock`ed.
#[derive(Default)]
struct BankReleasePoll {
    watch: Option<&'static AccountLockReleases>,
    waiter: Option<AccountLockReleaseWaiter<'static>>,
    /// The (release generation, wait epoch) of the last completed sweep.
    checked: Option<(Option<u64>, u64)>,
    /// The marker captured when an in-progress bounded sweep started.
    sweep_marker: Option<(Option<u64>, u64)>,
    last_check: Option<Instant>,
    /// Some locks could not be read, or entries were deferred to the next bounded chunk.
    retry_at: Option<Instant>,
}

impl BankReleasePoll {
    /// Every waiting entry is checked at least this often.
    const RECHECK: Duration = Duration::from_millis(1);
    /// After locks that could not be read.
    const UNREAD_RETRY: Duration = Duration::from_micros(20);

    fn marker(&self, standing: &standing::StandingRegistry) -> (Option<u64>, u64) {
        (
            self.watch.map(AccountLockReleases::generation),
            standing.bank_wait_epoch(),
        )
    }

    fn clear_waiter(&mut self) {
        if self.waiter.is_some()
            || self.checked.is_some()
            || self.sweep_marker.is_some()
            || self.last_check.is_some()
            || self.retry_at.is_some()
        {
            // Nothing waits (or BAM owns scheduling): the unlock path returns to one relaxed load.
            *self = Self {
                watch: self.watch,
                ..Self::default()
            };
        }
    }

    /// Check the waiting entries when due, keeping the waiter registration in step with whether
    /// any wait. Returns how many entries were queued.
    fn poll(&mut self, service: &VaultMevService, api: &ValidatorTxApi) -> usize {
        if !(api.cost_refund_wakes_enabled)() {
            self.clear_waiter();
            if service.standing.bank_waiting_hint() > 0 {
                let disabled = {
                    let _handoff = service.standing_handoff.read().unwrap();
                    service.standing.disable_bank_release_wakes()
                };
                if disabled > 0 {
                    STANDING_BANK_RELEASE_TOTAL
                        .with_label_values(&["bam_disabled"])
                        .inc_by(disabled as u64);
                }
            }
            return 0;
        }
        if service.standing.bank_waiting_hint() == 0 {
            self.clear_waiter();
            return 0;
        }
        if self.watch.is_none() {
            self.watch = (api.bank_lock_release_watch)();
        }
        // Register before reading the marker and the locks: an unlock that frees an account
        // after our read of the locks then sees a waiter and moves the generation.
        if self.waiter.is_none() {
            self.waiter = self.watch.map(AccountLockReleases::register_waiter);
        }
        let marker = self.marker(&service.standing);
        let now = Instant::now();
        let retry_due = self.retry_at.is_some_and(|at| now >= at);
        let recheck_due = self
            .last_check
            .is_none_or(|at| now.saturating_duration_since(at) >= Self::RECHECK);
        let due = if self.sweep_marker.is_some() {
            retry_due || recheck_due
        } else {
            self.checked != Some(marker) || retry_due || recheck_due
        };
        if !due {
            return 0;
        }
        let started_marker = *self.sweep_marker.get_or_insert(marker);
        let requeued = {
            let _handoff = service.standing_handoff.read().unwrap();
            service.standing.requeue_bank_releases(
                now,
                service.latest_slot.load(Ordering::Relaxed),
                |bank_id, blockers| (api.bank_lock_blockers_held)(bank_id, blockers),
            )
        };
        self.last_check = Some(now);
        if requeued.deferred > 0 {
            self.retry_at = Some(now + Self::UNREAD_RETRY);
        } else {
            self.sweep_marker = None;
            self.checked = Some(started_marker);
            self.retry_at = (requeued.unknown > 0).then(|| now + Self::UNREAD_RETRY);
        }
        if requeued.queued > 0 {
            STANDING_BANK_RELEASE_TOTAL
                .with_label_values(&["queued"])
                .inc_by(requeued.queued as u64);
        }
        requeued.queued
    }
}

/// Microseconds on a process-wide monotonic clock (first use is 0); fits an `AtomicU64`.
fn process_micros() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    u64::try_from(EPOCH.get_or_init(Instant::now).elapsed().as_micros())
        .unwrap_or(u64::MAX)
        .max(1)
}

/// Order a watched write against the first acquisition. An untimed submission does not
/// establish when it acquired locks. A timed account refusal can establish that it never did.
#[cfg(test)]
fn followup_before_first_lock(
    followup_us: Option<u64>,
    touch_to_submit_us: Option<u64>,
    timing: Option<SubmitTiming>,
    status: SubmitTransactionStatus,
) -> Option<bool> {
    let followup_us = followup_us?;
    let touch_to_submit_us = touch_to_submit_us?;
    let timing = timing?;
    let first_lock_us = timing
        .first_locked_us
        .map(|locked_us| touch_to_submit_us.saturating_add(locked_us));
    match first_lock_us {
        Some(lock_us) if followup_us != lock_us => Some(followup_us < lock_us),
        None if status == SubmitTransactionStatus::AccountInUse
            && timing.first_lock_attempt_us.is_some() =>
        {
            Some(true)
        }
        _ => None,
    }
}

/// Record aggregate latency without logging individual transactions.
fn record_standing_timing(
    job: &standing::StandingJob,
    started: Instant,
    timing: Option<SubmitTiming>,
) {
    let touch = job.queued_touch;
    STANDING_DIRECTION_TOTAL
        .with_label_values(&[job.direction.label()])
        .inc();
    let touch_to_take_us =
        touch.map(|touch| job.taken_at.saturating_duration_since(touch.at).as_micros() as u64);
    let take_to_submit_us = started.saturating_duration_since(job.taken_at).as_micros() as u64;
    let lock_attempt_us = timing.and_then(|timing| timing.first_lock_attempt_us);
    let first_locked_us = timing.and_then(|timing| timing.first_locked_us);
    let touch_to_submit_us = touch_to_take_us.map(|us| us.saturating_add(take_to_submit_us));
    let since_touch = |offset: Option<u64>| Some(touch_to_submit_us?.saturating_add(offset?));
    let touch_to_lock_attempt_us = since_touch(lock_attempt_us);
    let touch_to_locked_us = since_touch(first_locked_us);
    if let Some(us) = touch_to_lock_attempt_us {
        STANDING_TOUCH_TO_LOCK_ATTEMPT_US.observe(us as f64);
    }
    if let Some(us) = touch_to_locked_us {
        STANDING_TOUCH_TO_LOCKED_US.observe(us as f64);
    }
    let bundle_refusal_to_wake_us = job.bundle_release.map(|release| {
        release
            .queued_at
            .saturating_duration_since(release.refused_at)
            .as_micros() as u64
    });
    if let Some(us) = bundle_refusal_to_wake_us {
        STANDING_BUNDLE_RELEASE_WAIT_US.observe(us as f64);
    }
}

/// Wake-ups for the standing executor. Touches are already queued in the registry when the
/// signal is sent; wake-ups carry no clock value that could survive a rollback.
#[derive(Debug, Clone, Copy)]
enum StandingSignal {
    Touched,
    Slot,
    /// A lock retry was scheduled outside the executor: recompute the wait until it is due.
    LockRetry,
    /// An entry started waiting for a bundle-lock release outside the executor: check the
    /// bundle locks.
    BundleWait,
    /// An entry started waiting for a bank-lock release outside the executor: check the bank's
    /// locks.
    BankWait,
}

/// Bound on standing wake-ups waiting for the executor; a full queue only means the executor
/// is already awake, since every signal makes it drain the whole registry queue.
const STANDING_SIGNAL_QUEUE_CAPACITY: usize = 256;

#[derive(Debug)]
struct QueuedSlotUpdate {
    bank_event: Option<BankEvent>,
    generation: u64,
    slot: Slot,
    parent: Option<Slot>,
    status: SlotStatus,
}

/// Maximum number of relevant payload batches to queue before dropping (backpressure)
const RELEVANT_BATCH_QUEUE_CAPACITY: usize = 4096;
/// Maximum number of coverage events to queue before dropping (best-effort hints)
const COVERAGE_QUEUE_CAPACITY: usize = 4096;
const NOTIFIER_FAST_DROP_WARN_INTERVAL_MS: u64 = 1_000;
const NOTIFIER_MAX_DIRECT_CALLBACK_TRANSACTIONS: usize = 2_000;
const NOTIFIER_MAX_DIRECT_CALLBACK_ACCOUNTS: usize = 20_000;
const NOTIFIER_MAX_DIRECT_CALLBACK_US: u128 = 1_000;
const NOTIFIER_MAX_WORKER_TRANSACTIONS_PER_BATCH: usize = 2_000;
const NOTIFIER_MAX_WORKER_ACCOUNTS_PER_BATCH: usize = 20_000;
const NOTIFIER_MAX_WORKER_ACCOUNT_DATA_BYTES_PER_BATCH: usize = 16 * 1024 * 1024;
/// Coverage events drained per worker iteration.
const COVERAGE_DRAIN_BURST: usize = 32;
/// Relevant payload events drained per worker iteration.
const BATCH_DRAIN_BURST: usize = 8;
/// Read a `Duration` override from the environment (integer, in the named unit), once.
fn env_duration(
    cell: &'static OnceLock<Duration>,
    var: &str,
    from_unit: fn(u64) -> Duration,
    default: Duration,
) -> Duration {
    *cell.get_or_init(|| {
        std::env::var(var)
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .map(from_unit)
            .unwrap_or(default)
    })
}

/// Delay early replay releases briefly to limit reordering.
fn reorder_coverage_early_release_grace_replay() -> Duration {
    static CELL: OnceLock<Duration> = OnceLock::new();
    env_duration(
        &CELL,
        "VAULT_MEV_REORDER_COVERAGE_GRACE_US",
        Duration::from_micros,
        Duration::from_micros(250),
    )
}

/// Replay first-slot emits wait briefly before anchoring slot ordering.
/// `VAULT_MEV_REORDER_SLOT_START_GRACE_US`, default 250 µs (was a fixed 1 ms).
fn reorder_replay_slot_start_grace() -> Duration {
    static CELL: OnceLock<Duration> = OnceLock::new();
    env_duration(
        &CELL,
        "VAULT_MEV_REORDER_SLOT_START_GRACE_US",
        Duration::from_micros,
        Duration::from_micros(250),
    )
}

/// How long to wait for a gap before emitting buffered batches best-effort.
/// `VAULT_MEV_REORDER_GAP_TIMEOUT_MS`, default 5 ms (was a fixed 10 ms): a gap that has
/// not closed in 5 ms is a cost-gated or non-relevant transaction far more often than a
/// payload still in flight, and the client tolerates late writes.
fn reorder_gap_timeout() -> Duration {
    static CELL: OnceLock<Duration> = OnceLock::new();
    env_duration(
        &CELL,
        "VAULT_MEV_REORDER_GAP_TIMEOUT_MS",
        Duration::from_millis,
        Duration::from_millis(5),
    )
}
/// Maximum age for per-slot reorder state before cleanup.
const REORDER_SLOT_STALE_AGE: Duration = Duration::from_secs(30);
/// Maximum number of slots retained by reorder state.
const REORDER_MAX_RETAINED_SLOTS: usize = 2048;
/// Reorder stats logging cadence.
const REORDER_STATS_LOG_EVERY: u64 = 5000;
/// Per-event reorder diagnostics are sampled to avoid hot log paths.
const REORDER_DETAIL_LOG_EVERY: u64 = 100;
/// Per-slot dedupe window for (tx_index, signature) pairs.
const REORDER_DEDUPE_CACHE_PER_SLOT: usize = 2048;
/// Per-slot dedupe window for recently seen coverage hints.
const REORDER_COVERAGE_DEDUPE_PER_SLOT: usize = 2048;
/// Number of recent filter snapshots retained for in-flight tx-with-accounts batches.
const FILTER_SNAPSHOT_RETAINED: usize = 64;
const TX_WITH_ACCOUNTS_SOURCE_COUNT: usize = 8;
/// Working-bank keys read per account-snapshot chunk on the control thread.
const SNAPSHOT_READ_CHUNK: usize = 256;
const EXACT_ACCOUNT_SHARDS: usize = 256;
const OUTBOUND_QUEUE_CAPACITY: usize = 4096;
const OUTBOUND_AUX_QUEUE_CAPACITY: usize = 1024;
/// Preserve transaction priority without allowing activation/control frames to starve during a
/// sustained transaction burst.
const OUTBOUND_TRANSACTION_BURST: usize = 64;
const OUTBOUND_RING_MAX_MESSAGES: usize = 16_384;
const OUTBOUND_RING_MAX_BYTES: usize = 256 * 1024 * 1024;
const ACTIVATION_QUEUE_CAPACITY: usize = 4096;
const ACTIVATION_TIMEOUT: Duration = Duration::from_secs(10);
/// Bound initial completed-bank activation work independently of the client-controlled payload.
/// A single activation must fit into the bounded queue of auxiliary frames.
const INITIAL_SUBSCRIPTION_ACCOUNTS_MAX: usize = OUTBOUND_AUX_QUEUE_CAPACITY * SNAPSHOT_READ_CHUNK;
const ACTIVATION_ENQUEUE_POLL: Duration = Duration::from_millis(10);

#[inline]
fn source_index(source: TxWithAccountsProducerSource) -> usize {
    match source {
        TxWithAccountsProducerSource::ReplayBlockstore => 0,
        TxWithAccountsProducerSource::LeaderUnifiedSchedulerEarly => 1,
        TxWithAccountsProducerSource::LeaderUnifiedSchedulerCommitter => 2,
        TxWithAccountsProducerSource::LeaderBankingEarly => 3,
        TxWithAccountsProducerSource::LeaderBankingCommitter => 4,
        TxWithAccountsProducerSource::LeaderBundleEarly => 5,
        TxWithAccountsProducerSource::LeaderBundleCommitter => 6,
        TxWithAccountsProducerSource::TxSubmitApi => 7,
    }
}

#[inline]
fn source_name(source: TxWithAccountsProducerSource) -> &'static str {
    match source {
        TxWithAccountsProducerSource::ReplayBlockstore => "ReplayBlockstore",
        TxWithAccountsProducerSource::LeaderUnifiedSchedulerEarly => "LeaderUnifiedSchedulerEarly",
        TxWithAccountsProducerSource::LeaderUnifiedSchedulerCommitter => {
            "LeaderUnifiedSchedulerCommitter"
        }
        TxWithAccountsProducerSource::LeaderBankingEarly => "LeaderBankingEarly",
        TxWithAccountsProducerSource::LeaderBankingCommitter => "LeaderBankingCommitter",
        TxWithAccountsProducerSource::LeaderBundleEarly => "LeaderBundleEarly",
        TxWithAccountsProducerSource::LeaderBundleCommitter => "LeaderBundleCommitter",
        TxWithAccountsProducerSource::TxSubmitApi => "TxSubmitApi",
    }
}

#[inline]
fn is_replay_source(source: TxWithAccountsProducerSource) -> bool {
    matches!(source, TxWithAccountsProducerSource::ReplayBlockstore)
}

#[derive(Debug, Clone, Copy)]
enum FastDropReason {
    BatchTooLarge,
}

impl FastDropReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::BatchTooLarge => "batch_too_large",
        }
    }
}

#[inline]
fn current_time_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

#[inline]
fn should_log_reorder_detail(sequence: u64) -> bool {
    sequence <= 10 || sequence % REORDER_DETAIL_LOG_EVERY == 0
}

#[inline]
fn transaction_index_range(transaction_index: &[Option<usize>]) -> (Option<usize>, Option<usize>) {
    transaction_index.iter().filter_map(|index| *index).fold(
        (None, None),
        |(current_start, current_end), index| {
            let next_start = Some(current_start.map_or(index, |start: usize| start.min(index)));
            let next_end = Some(current_end.map_or(index, |end: usize| end.max(index)));
            (next_start, next_end)
        },
    )
}

#[inline]
fn is_coverage_only_batch(batch: &TransactionWithAccountsBatch) -> bool {
    batch.transactions.is_empty()
        && batch.commit_results.is_empty()
        && batch.writable_accounts.is_empty()
        && !batch.transaction_index.is_empty()
}

fn coverage_event_from_batch(
    batch: &TransactionWithAccountsBatch,
    full_range_start: Option<usize>,
    full_range_end: Option<usize>,
    arrival_seq: u64,
    enqueued_at: Instant,
) -> Option<CoverageEvent> {
    Some(CoverageEvent {
        bank_id: batch.bank.as_ref().map(|b| b.bank_id),
        slot: batch.slot,
        full_range_start: full_range_start?,
        full_range_end: full_range_end?,
        source_batch_seq: batch.source_batch_seq,
        producer_source: batch.producer_source,
        producer_recorded_at_ms: batch.producer_recorded_at_ms,
        producer_sent_at_ms: batch.producer_sent_at_ms,
        replay_entry_index: batch.replay_entry_index,
        unified_scheduler_task_id: batch.unified_scheduler_task_id,
        unified_scheduler_thread_id: batch.unified_scheduler_thread_id,
        arrival_seq,
        enqueued_at,
    })
}

fn record_fast_drop(
    reason: FastDropReason,
    batch: &TransactionWithAccountsBatch,
    now_ms: u64,
    relevant_batch_queue: &Sender<QueuedBatchEvent>,
    coverage_queue: Option<&Sender<CoverageEvent>>,
) {
    let dropped = NOTIFIER_FAST_DROPPED.fetch_add(1, Ordering::Relaxed) + 1;

    let last_warn_ms = NOTIFIER_FAST_DROP_LAST_WARN_MS.load(Ordering::Relaxed);
    if now_ms.saturating_sub(last_warn_ms) < NOTIFIER_FAST_DROP_WARN_INTERVAL_MS {
        return;
    }
    if NOTIFIER_FAST_DROP_LAST_WARN_MS
        .compare_exchange(last_warn_ms, now_ms, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }

    // Queue lengths are only read here, past the warn throttle: the fast-drop
    // path runs per batch while saturated and must not pay for them otherwise.
    let relevant_queue_len = relevant_batch_queue.len();
    let coverage_queue_len = coverage_queue.map(Sender::len).unwrap_or_default();
    warn!(
        "vault-mev: fast-drop guard triggered reason={} total_dropped={} slot={} source={} \
         source_batch_seq={} txs={} writable_accounts={} relevant_queue_len={} \
         coverage_queue_len={}",
        reason.as_str(),
        dropped,
        batch.slot,
        source_name(batch.producer_source),
        batch.source_batch_seq,
        batch.transactions.len(),
        batch.writable_accounts.iter().map(Vec::len).sum::<usize>(),
        relevant_queue_len,
        coverage_queue_len,
    );
}

fn record_callback_budget_exceeded(batch: &TransactionWithAccountsBatch, elapsed_us: u128) {
    let exceeded = NOTIFIER_CALLBACK_BUDGET_EXCEEDED.fetch_add(1, Ordering::Relaxed) + 1;
    let now_ms = current_time_millis();
    let last_warn_ms = NOTIFIER_CALLBACK_BUDGET_LAST_WARN_MS.load(Ordering::Relaxed);
    if now_ms.saturating_sub(last_warn_ms) < NOTIFIER_FAST_DROP_WARN_INTERVAL_MS {
        return;
    }
    if NOTIFIER_CALLBACK_BUDGET_LAST_WARN_MS
        .compare_exchange(last_warn_ms, now_ms, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }

    warn!(
        "vault-mev: transaction notifier callback exceeded budget elapsed_us={} budget_us={} \
         total_exceeded={} slot={} source={} source_batch_seq={} txs={}",
        elapsed_us,
        NOTIFIER_MAX_DIRECT_CALLBACK_US,
        exceeded,
        batch.slot,
        source_name(batch.producer_source),
        batch.source_batch_seq,
        batch.transactions.len(),
    );
}

fn record_worker_drop(batch: &TransactionWithAccountsBatch, reason: &str, detail: impl AsRef<str>) {
    let now_ms = current_time_millis();
    let last_warn_ms = NOTIFIER_FAST_DROP_LAST_WARN_MS.load(Ordering::Relaxed);
    if now_ms.saturating_sub(last_warn_ms) < NOTIFIER_FAST_DROP_WARN_INTERVAL_MS {
        return;
    }
    if NOTIFIER_FAST_DROP_LAST_WARN_MS
        .compare_exchange(last_warn_ms, now_ms, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }

    warn!(
        "vault-mev: notification worker dropped raw batch reason={} detail={} slot={} source={} \
         source_batch_seq={} txs={} writable_accounts={}",
        reason,
        detail.as_ref(),
        batch.slot,
        source_name(batch.producer_source),
        batch.source_batch_seq,
        batch.transactions.len(),
        batch.writable_accounts.iter().map(Vec::len).sum::<usize>(),
    );
}

fn notifier_fast_drop_reason(batch: &TransactionWithAccountsBatch) -> Option<FastDropReason> {
    let matched_accounts = batch.writable_accounts.iter().map(Vec::len).sum::<usize>();
    notifier_fast_drop_reason_for_counts(batch.transactions.len(), matched_accounts)
}

fn notifier_fast_drop_reason_for_counts(
    transaction_count: usize,
    matched_accounts: usize,
) -> Option<FastDropReason> {
    if matched_accounts == 0 {
        return None;
    }
    if transaction_count > NOTIFIER_MAX_DIRECT_CALLBACK_TRANSACTIONS
        || matched_accounts > NOTIFIER_MAX_DIRECT_CALLBACK_ACCOUNTS
    {
        return Some(FastDropReason::BatchTooLarge);
    }

    None
}

#[inline]
fn timeout_updates_by_source() -> &'static [AtomicU64; TX_WITH_ACCOUNTS_SOURCE_COUNT] {
    REORDER_TIMEOUT_UPDATES_BY_SOURCE.get_or_init(|| std::array::from_fn(|_| AtomicU64::new(0)))
}

#[inline]
fn late_updates_by_source() -> &'static [AtomicU64; TX_WITH_ACCOUNTS_SOURCE_COUNT] {
    REORDER_LATE_UPDATES_BY_SOURCE.get_or_init(|| std::array::from_fn(|_| AtomicU64::new(0)))
}

fn format_source_counters(counters: &[AtomicU64; TX_WITH_ACCOUNTS_SOURCE_COUNT]) -> String {
    let counts = [
        (
            "replay",
            counters[source_index(TxWithAccountsProducerSource::ReplayBlockstore)]
                .load(Ordering::Relaxed),
        ),
        (
            "leader_us_early",
            counters[source_index(TxWithAccountsProducerSource::LeaderUnifiedSchedulerEarly)]
                .load(Ordering::Relaxed),
        ),
        (
            "leader_us_commit",
            counters[source_index(TxWithAccountsProducerSource::LeaderUnifiedSchedulerCommitter)]
                .load(Ordering::Relaxed),
        ),
        (
            "leader_banking_early",
            counters[source_index(TxWithAccountsProducerSource::LeaderBankingEarly)]
                .load(Ordering::Relaxed),
        ),
        (
            "leader_banking_commit",
            counters[source_index(TxWithAccountsProducerSource::LeaderBankingCommitter)]
                .load(Ordering::Relaxed),
        ),
        (
            "leader_bundle_early",
            counters[source_index(TxWithAccountsProducerSource::LeaderBundleEarly)]
                .load(Ordering::Relaxed),
        ),
        (
            "leader_bundle_commit",
            counters[source_index(TxWithAccountsProducerSource::LeaderBundleCommitter)]
                .load(Ordering::Relaxed),
        ),
        (
            "tx_submit",
            counters[source_index(TxWithAccountsProducerSource::TxSubmitApi)]
                .load(Ordering::Relaxed),
        ),
    ];

    counts
        .iter()
        .map(|(name, value)| format!("{name}:{value}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Set when a stats-log threshold was crossed on a thread that must not log (the replay
/// notifier callback); the next worker-side `maybe_log_reorder_stats_event` flushes it.
static REORDER_STATS_LOG_DUE: AtomicBool = AtomicBool::new(false);

/// Track reorder events without logging from the replay callback.
fn count_reorder_stats_event_no_log() {
    let event_count = REORDER_STATS_EVENT_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if event_count % REORDER_STATS_LOG_EVERY == 0 {
        REORDER_STATS_LOG_DUE.store(true, Ordering::Release);
    }
}

fn maybe_log_reorder_stats_event() {
    let event_count = REORDER_STATS_EVENT_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if event_count % REORDER_STATS_LOG_EVERY != 0
        && !REORDER_STATS_LOG_DUE.swap(false, Ordering::AcqRel)
    {
        return;
    }

    let timeout_by_source = format_source_counters(timeout_updates_by_source());
    let late_by_source = format_source_counters(late_updates_by_source());
    info!(
        "vault-mev: reorder stats (events={}, gap_wait_started={}, gap_blocked={}, \
         gap_timeouts={}, timeout_emitted_updates={}, unordered_fallback={}, stale_dropped={}, \
         late_out_of_order_batches={}, late_out_of_order_updates={}, dedupe_dropped_updates={}, \
         coverage_events_enqueued={}, coverage_events_dropped={}, \
         coverage_events_duplicate_dropped={}, coverage_skipped_for_relevant={}, \
         coverage_grace_started={}, coverage_grace_canceled={}, coverage_grace_expired={}, \
         coverage_grace_emitted_updates={}, coverage_grace_bypassed_non_replay={}, \
         replay_start_grace_started={}, replay_start_grace_canceled={}, \
         replay_start_grace_expired={}, replay_start_grace_emitted_updates={}, \
         relevant_batches_dropped={}, relevant_transactions_dropped={}, \
         relevant_matched_accounts_dropped={}, early_release_count={}, early_release_updates={}, \
         ordered_updates_emitted={}, order_violations={}, timeout_updates_by_source={}, \
         late_updates_by_source={})",
        event_count,
        REORDER_GAP_WAIT_STARTED.load(Ordering::Relaxed),
        REORDER_GAP_BLOCKED_COUNT.load(Ordering::Relaxed),
        REORDER_GAP_TIMEOUT_COUNT.load(Ordering::Relaxed),
        REORDER_TIMEOUT_EMITTED_UPDATES.load(Ordering::Relaxed),
        REORDER_UNORDERED_FALLBACK_COUNT.load(Ordering::Relaxed),
        REORDER_STALE_DROPPED_COUNT.load(Ordering::Relaxed),
        REORDER_LATE_OUT_OF_ORDER_BATCHES.load(Ordering::Relaxed),
        REORDER_LATE_OUT_OF_ORDER_UPDATES.load(Ordering::Relaxed),
        REORDER_DEDUPE_DROPPED_UPDATES.load(Ordering::Relaxed),
        REORDER_COVERAGE_EVENTS_ENQUEUED.load(Ordering::Relaxed),
        REORDER_COVERAGE_EVENTS_DROPPED.load(Ordering::Relaxed),
        REORDER_COVERAGE_EVENTS_DUPLICATE_DROPPED.load(Ordering::Relaxed),
        REORDER_COVERAGE_SKIPPED_FOR_RELEVANT.load(Ordering::Relaxed),
        REORDER_COVERAGE_GRACE_STARTED.load(Ordering::Relaxed),
        REORDER_COVERAGE_GRACE_CANCELED.load(Ordering::Relaxed),
        REORDER_COVERAGE_GRACE_EXPIRED.load(Ordering::Relaxed),
        REORDER_COVERAGE_GRACE_EMITTED_UPDATES.load(Ordering::Relaxed),
        REORDER_COVERAGE_GRACE_BYPASSED_NON_REPLAY.load(Ordering::Relaxed),
        REORDER_REPLAY_START_GRACE_STARTED.load(Ordering::Relaxed),
        REORDER_REPLAY_START_GRACE_CANCELED.load(Ordering::Relaxed),
        REORDER_REPLAY_START_GRACE_EXPIRED.load(Ordering::Relaxed),
        REORDER_REPLAY_START_GRACE_EMITTED_UPDATES.load(Ordering::Relaxed),
        BATCHES_DROPPED.load(Ordering::Relaxed),
        RELEVANT_DROPPED_TRANSACTIONS.load(Ordering::Relaxed),
        RELEVANT_DROPPED_MATCHED_ACCOUNTS.load(Ordering::Relaxed),
        REORDER_EARLY_RELEASE_COUNT.load(Ordering::Relaxed),
        REORDER_EARLY_RELEASE_UPDATES.load(Ordering::Relaxed),
        REORDER_ORDERED_UPDATES_EMITTED.load(Ordering::Relaxed),
        REORDER_ORDER_VIOLATION_COUNT.load(Ordering::Relaxed),
        timeout_by_source,
        late_by_source,
    );
}

#[inline]
fn is_terminal_geyser_status(status: &GeyserSlotStatus) -> bool {
    matches!(
        status,
        GeyserSlotStatus::Rooted
            | GeyserSlotStatus::Dead(_)
            | GeyserSlotStatus::PrunedPredicted
            | GeyserSlotStatus::PrunedConfirmed
    )
}

#[derive(Debug)]
enum QueuedBatchEvent {
    RawBatch(RawTransactionBatch),
    #[allow(dead_code)]
    Batch(OwnedTransactionBatch),
    SlotTerminal(Slot),
}

#[derive(Debug)]
struct RawTransactionBatch {
    batch: TransactionWithAccountsBatch,
    full_range_start: Option<usize>,
    full_range_end: Option<usize>,
    arrival_seq: u64,
    enqueued_at: Instant,
}

enum RawBatchProcessResult {
    Relevant(OwnedTransactionBatch),
    Coverage(CoverageEvent),
}

#[derive(Debug)]
struct CoverageEvent {
    bank_id: Option<u64>,
    slot: Slot,
    full_range_start: usize,
    full_range_end: usize,
    source_batch_seq: u64,
    producer_source: TxWithAccountsProducerSource,
    producer_recorded_at_ms: u64,
    producer_sent_at_ms: u64,
    replay_entry_index: Option<u64>,
    unified_scheduler_task_id: Option<u64>,
    unified_scheduler_thread_id: Option<u64>,
    arrival_seq: u64,
    enqueued_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoverageEnqueuePolicy {
    EnqueueCoverageOnly,
    SkipForRelevantPayload,
    SkipMissingRange,
}

#[inline]
fn decide_coverage_enqueue_policy(
    full_range_start: Option<usize>,
    full_range_end: Option<usize>,
    has_relevant_payload: bool,
) -> CoverageEnqueuePolicy {
    if full_range_start.is_none() || full_range_end.is_none() {
        return CoverageEnqueuePolicy::SkipMissingRange;
    }
    if has_relevant_payload {
        return CoverageEnqueuePolicy::SkipForRelevantPayload;
    }
    CoverageEnqueuePolicy::EnqueueCoverageOnly
}

#[inline]
fn record_coverage_policy_decision(policy: CoverageEnqueuePolicy) {
    if matches!(policy, CoverageEnqueuePolicy::SkipForRelevantPayload) {
        REORDER_COVERAGE_SKIPPED_FOR_RELEVANT.fetch_add(1, Ordering::Relaxed);
        maybe_log_reorder_stats_event();
    }
}

fn try_enqueue_coverage_event(coverage_sender: &Sender<CoverageEvent>, coverage: CoverageEvent) {
    match coverage_sender.try_send(coverage) {
        Ok(()) => {
            REORDER_COVERAGE_EVENTS_ENQUEUED.fetch_add(1, Ordering::Relaxed);
            // Called from the replay notifier callback: never log here.
            count_reorder_stats_event_no_log();
        }
        Err(TrySendError::Full(coverage)) => {
            let dropped = REORDER_COVERAGE_EVENTS_DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
            if dropped % 500 == 0 {
                warn!(
                    "vault-mev: coverage event queue full, dropped {} coverage events total \
                     (slot={} source={} source_batch_seq={})",
                    dropped,
                    coverage.slot,
                    source_name(coverage.producer_source),
                    coverage.source_batch_seq,
                );
            }
        }
        Err(TrySendError::Disconnected(_)) => {
            warn!("vault-mev: coverage event queue disconnected");
        }
    }
}

/// Owned version of transaction data for cross-thread transfer.
/// This captures only the data needed for notification, avoiding references.
#[derive(Debug)]
struct OwnedTransactionBatch {
    bank: Option<BankContext>,
    slot: Slot,
    bundle_id: Option<String>,
    leader_status: TransactionLeaderStatus,
    full_range_start: Option<usize>,
    full_range_end: Option<usize>,
    relevant_range_start: Option<usize>,
    relevant_range_end: Option<usize>,
    source_batch_seq: u64,
    producer_source: TxWithAccountsProducerSource,
    producer_recorded_at_ms: u64,
    producer_sent_at_ms: u64,
    replay_commit_to_cost_gate_us: Option<u64>,
    replay_cost_gate_to_notifier_us: Option<u64>,
    replay_entry_index: Option<u64>,
    unified_scheduler_task_id: Option<u64>,
    unified_scheduler_thread_id: Option<u64>,
    arrival_seq: u64,
    enqueued_at: Instant,
    /// Pre-filtered transactions ready to be sent
    transactions: Vec<OwnedTransactionInfo>,
}

#[derive(Debug)]
struct OwnedTransactionInfo {
    signature: String,
    index: Option<usize>,
    writable_accounts: Vec<AccountInfo>,
    chain_unix_timestamp: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReorderEmitReason {
    Ordered,
    GapTimeout,
    LateAfterTimeout,
    TerminalSlot,
    StaleCleanup,
    CapacityCleanup,
    UnorderedFallback,
}

#[derive(Debug)]
struct ReorderEmit {
    batch: OwnedTransactionBatch,
    reason: ReorderEmitReason,
    gap_waited_us: Option<u128>,
    timeout_flush_boundary_exclusive: Option<usize>,
}

#[derive(Debug)]
struct SlotReorderState {
    next_expected_index: Option<usize>,
    pending_relevant: BTreeMap<usize, VecDeque<OwnedTransactionBatch>>,
    coverage_intervals: BTreeMap<usize, usize>,
    coverage_seen: HashSet<CoverageDedupeKey>,
    coverage_order: VecDeque<CoverageDedupeKey>,
    gap_started_at: Option<Instant>,
    pending_coverage_grace: Option<PendingCoverageGrace>,
    pending_replay_start_grace: Option<PendingReplayStartGrace>,
    has_ordered_emit: bool,
    last_activity: Instant,
    last_gap_timeout_flush: Option<GapTimeoutFlushInfo>,
    gap_wait_started_count: u64,
    gap_timeout_count: u64,
    gap_timeout_emitted_updates: u64,
    coverage_grace_started_count: u64,
    coverage_grace_canceled_count: u64,
    coverage_grace_expired_count: u64,
    coverage_grace_emitted_updates: u64,
    coverage_grace_bypassed_non_replay_count: u64,
    replay_start_grace_started_count: u64,
    replay_start_grace_canceled_count: u64,
    replay_start_grace_expired_count: u64,
    replay_start_grace_emitted_updates: u64,
    early_release_count: u64,
    early_release_updates: u64,
    late_out_of_order_batches: u64,
    late_out_of_order_updates: u64,
}

#[derive(Debug, Clone, Copy)]
struct GapTimeoutFlushInfo {
    flushed_until_exclusive: usize,
    flushed_at: Instant,
}

#[derive(Debug, Clone, Copy)]
struct PendingCoverageGrace {
    head_start: usize,
    head_arrival_seq: u64,
    started_at: Instant,
    deadline: Instant,
    producer_source: TxWithAccountsProducerSource,
    source_batch_seq: u64,
}

#[derive(Debug, Clone, Copy)]
struct PendingReplayStartGrace {
    head_start: usize,
    head_arrival_seq: u64,
    started_at: Instant,
    deadline: Instant,
    producer_source: TxWithAccountsProducerSource,
    source_batch_seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct CoverageDedupeKey {
    full_range_start: usize,
    full_range_end: usize,
    producer_source_index: usize,
    replay_entry_index: Option<u64>,
    unified_scheduler_task_id: Option<u64>,
    unified_scheduler_thread_id: Option<u64>,
}

#[derive(Debug, Default)]
struct SlotDedupeCache {
    seen: HashSet<(Option<usize>, String)>,
    order: VecDeque<(Option<usize>, String)>,
}

impl SlotDedupeCache {
    fn insert_if_new(&mut self, index: Option<usize>, signature: &str) -> bool {
        let key = (index, signature.to_string());
        if self.seen.contains(&key) {
            return false;
        }

        self.seen.insert(key.clone());
        self.order.push_back(key);
        while self.order.len() > REORDER_DEDUPE_CACHE_PER_SLOT {
            if let Some(evicted) = self.order.pop_front() {
                self.seen.remove(&evicted);
            }
        }
        true
    }
}

impl SlotReorderState {
    fn new(now: Instant) -> Self {
        Self {
            next_expected_index: None,
            pending_relevant: BTreeMap::new(),
            coverage_intervals: BTreeMap::new(),
            coverage_seen: HashSet::new(),
            coverage_order: VecDeque::new(),
            gap_started_at: None,
            pending_coverage_grace: None,
            pending_replay_start_grace: None,
            has_ordered_emit: false,
            last_activity: now,
            last_gap_timeout_flush: None,
            gap_wait_started_count: 0,
            gap_timeout_count: 0,
            gap_timeout_emitted_updates: 0,
            coverage_grace_started_count: 0,
            coverage_grace_canceled_count: 0,
            coverage_grace_expired_count: 0,
            coverage_grace_emitted_updates: 0,
            coverage_grace_bypassed_non_replay_count: 0,
            replay_start_grace_started_count: 0,
            replay_start_grace_canceled_count: 0,
            replay_start_grace_expired_count: 0,
            replay_start_grace_emitted_updates: 0,
            early_release_count: 0,
            early_release_updates: 0,
            late_out_of_order_batches: 0,
            late_out_of_order_updates: 0,
        }
    }

    fn insert_coverage_key_if_new(&mut self, key: CoverageDedupeKey) -> bool {
        if self.coverage_seen.contains(&key) {
            return false;
        }

        self.coverage_seen.insert(key);
        self.coverage_order.push_back(key);
        while self.coverage_order.len() > REORDER_COVERAGE_DEDUPE_PER_SLOT {
            if let Some(evicted) = self.coverage_order.pop_front() {
                self.coverage_seen.remove(&evicted);
            }
        }
        true
    }
}

#[derive(Debug, Default)]
struct ReorderStateManager {
    slots: HashMap<BankKey, SlotReorderState>,
}

impl ReorderStateManager {
    #[inline]
    fn is_replay_grace_candidate(batch: &OwnedTransactionBatch) -> bool {
        is_replay_source(batch.producer_source)
    }

    #[inline]
    fn clear_stale_coverage_grace_if_head_changed(
        state: &mut SlotReorderState,
        head_start: usize,
        head_arrival_seq: u64,
    ) {
        let should_clear = state.pending_coverage_grace.is_some_and(|grace| {
            grace.head_start != head_start || grace.head_arrival_seq != head_arrival_seq
        });
        if !should_clear {
            return;
        }
        state.pending_coverage_grace = None;
        state.coverage_grace_canceled_count = state.coverage_grace_canceled_count.saturating_add(1);
        REORDER_COVERAGE_GRACE_CANCELED.fetch_add(1, Ordering::Relaxed);
        maybe_log_reorder_stats_event();
    }

    #[inline]
    fn clear_stale_replay_start_grace_if_head_changed(
        state: &mut SlotReorderState,
        head_start: usize,
        head_arrival_seq: u64,
    ) {
        let should_clear = state.pending_replay_start_grace.is_some_and(|grace| {
            grace.head_start != head_start || grace.head_arrival_seq != head_arrival_seq
        });
        if !should_clear {
            return;
        }
        state.pending_replay_start_grace = None;
        state.replay_start_grace_canceled_count =
            state.replay_start_grace_canceled_count.saturating_add(1);
        REORDER_REPLAY_START_GRACE_CANCELED.fetch_add(1, Ordering::Relaxed);
        maybe_log_reorder_stats_event();
    }

    #[inline]
    fn grace_wait_remaining(state: &SlotReorderState, now: Instant) -> Option<Duration> {
        state
            .pending_coverage_grace
            .map(|grace| grace.deadline.saturating_duration_since(now))
    }

    #[inline]
    fn replay_start_grace_wait_remaining(
        state: &SlotReorderState,
        now: Instant,
    ) -> Option<Duration> {
        state
            .pending_replay_start_grace
            .map(|grace| grace.deadline.saturating_duration_since(now))
    }

    #[inline]
    fn mark_gap_wait_started(state: &mut SlotReorderState, now: Instant) {
        state.gap_started_at = Some(now);
        state.gap_wait_started_count = state.gap_wait_started_count.saturating_add(1);
        REORDER_GAP_WAIT_STARTED.fetch_add(1, Ordering::Relaxed);
        REORDER_GAP_BLOCKED_COUNT.fetch_add(1, Ordering::Relaxed);
        maybe_log_reorder_stats_event();
    }

    #[inline]
    fn pop_head_pending_batch(
        state: &mut SlotReorderState,
        head_start: usize,
    ) -> Option<OwnedTransactionBatch> {
        let batches = state.pending_relevant.get_mut(&head_start)?;
        let batch = batches.pop_front();
        if batches.is_empty() {
            state.pending_relevant.remove(&head_start);
        }
        batch
    }

    #[inline]
    fn coverage_contains_range(
        coverage_intervals: &BTreeMap<usize, usize>,
        start: usize,
        end: usize,
    ) -> bool {
        if start > end {
            return true;
        }

        let mut cursor = start;
        loop {
            let Some((_, &interval_end)) = coverage_intervals.range(..=cursor).next_back() else {
                return false;
            };
            if interval_end < cursor {
                return false;
            }
            if interval_end >= end {
                return true;
            }
            cursor = interval_end.saturating_add(1);
            if cursor == 0 {
                return true;
            }
        }
    }

    fn insert_coverage_interval(state: &mut SlotReorderState, start: usize, end: usize) {
        if start > end {
            return;
        }

        let mut merged_start = start;
        let mut merged_end = end;

        if let Some((&prev_start, &prev_end)) = state.coverage_intervals.range(..=start).next_back()
        {
            if prev_end.saturating_add(1) >= start {
                merged_start = prev_start;
                merged_end = merged_end.max(prev_end);
                state.coverage_intervals.remove(&prev_start);
            }
        }

        loop {
            let candidate = state
                .coverage_intervals
                .range(merged_start..)
                .next()
                .map(|(&next_start, &next_end)| (next_start, next_end));
            let Some((next_start, next_end)) = candidate else {
                break;
            };
            if next_start > merged_end.saturating_add(1) {
                break;
            }
            merged_end = merged_end.max(next_end);
            state.coverage_intervals.remove(&next_start);
        }

        state.coverage_intervals.insert(merged_start, merged_end);
    }

    fn prune_coverage_before(state: &mut SlotReorderState, next_expected: usize) {
        let mut to_remove = Vec::new();
        for (&start, &end) in state.coverage_intervals.iter() {
            if end < next_expected {
                to_remove.push(start);
            } else {
                break;
            }
        }
        for start in to_remove {
            state.coverage_intervals.remove(&start);
        }

        if let Some((&start, &end)) = state.coverage_intervals.iter().next() {
            if start < next_expected && end >= next_expected {
                state.coverage_intervals.remove(&start);
                state.coverage_intervals.insert(next_expected, end);
            }
        }
    }

    fn log_gap_timeout_reached(slot: BankKey, state: &SlotReorderState, now: Instant) {
        let waited_us = state
            .gap_started_at
            .map(|started| now.saturating_duration_since(started).as_micros())
            .unwrap_or_default();
        let pending_batch_count = state
            .pending_relevant
            .values()
            .map(VecDeque::len)
            .sum::<usize>();
        let first_pending = state
            .pending_relevant
            .first_key_value()
            .and_then(|(_, batches)| batches.front());
        let last_pending = state
            .pending_relevant
            .last_key_value()
            .and_then(|(_, batches)| batches.back());
        let missing_span = match (
            state.next_expected_index,
            first_pending.and_then(|batch| batch.relevant_range_start),
        ) {
            (Some(next_expected), Some(first_start)) if first_start > next_expected => {
                Some((next_expected, first_start.saturating_sub(1)))
            }
            _ => None,
        };
        warn!(
            "vault-mev: reorder gap timeout reached slot={} waited_us={} next_expected_index={:?} \
             missing_span={:?} pending_ranges={} pending_batches={} first_source={} \
             first_source_batch_seq={:?} first_full_range={:?}..{:?} \
             first_relevant_range={:?}..{:?} first_replay_entry_index={:?} \
             first_unified_scheduler_task_id={:?} first_unified_scheduler_thread_id={:?} \
             last_source={} last_source_batch_seq={:?} last_full_range={:?}..{:?} \
             last_relevant_range={:?}..{:?} last_replay_entry_index={:?} \
             last_unified_scheduler_task_id={:?} last_unified_scheduler_thread_id={:?}",
            slot,
            waited_us,
            state.next_expected_index,
            missing_span,
            state.pending_relevant.len(),
            pending_batch_count,
            first_pending
                .map(|batch| source_name(batch.producer_source))
                .unwrap_or("n/a"),
            first_pending.map(|batch| batch.source_batch_seq),
            first_pending.and_then(|batch| batch.full_range_start),
            first_pending.and_then(|batch| batch.full_range_end),
            first_pending.and_then(|batch| batch.relevant_range_start),
            first_pending.and_then(|batch| batch.relevant_range_end),
            first_pending.and_then(|batch| batch.replay_entry_index),
            first_pending.and_then(|batch| batch.unified_scheduler_task_id),
            first_pending.and_then(|batch| batch.unified_scheduler_thread_id),
            last_pending
                .map(|batch| source_name(batch.producer_source))
                .unwrap_or("n/a"),
            last_pending.map(|batch| batch.source_batch_seq),
            last_pending.and_then(|batch| batch.full_range_start),
            last_pending.and_then(|batch| batch.full_range_end),
            last_pending.and_then(|batch| batch.relevant_range_start),
            last_pending.and_then(|batch| batch.relevant_range_end),
            last_pending.and_then(|batch| batch.replay_entry_index),
            last_pending.and_then(|batch| batch.unified_scheduler_task_id),
            last_pending.and_then(|batch| batch.unified_scheduler_thread_id),
        );
    }

    fn push_coverage(&mut self, coverage: CoverageEvent, now: Instant) -> Vec<ReorderEmit> {
        let CoverageEvent {
            bank_id,
            slot,
            full_range_start,
            full_range_end,
            source_batch_seq,
            producer_source,
            producer_recorded_at_ms,
            producer_sent_at_ms,
            replay_entry_index,
            unified_scheduler_task_id,
            unified_scheduler_thread_id,
            arrival_seq,
            enqueued_at,
        } = coverage;
        let slot = BankKey::new(slot, bank_id);
        let state = self
            .slots
            .entry(slot)
            .or_insert_with(|| SlotReorderState::new(now));
        state.last_activity = now;
        let coverage_key = CoverageDedupeKey {
            full_range_start,
            full_range_end,
            producer_source_index: source_index(producer_source),
            replay_entry_index,
            unified_scheduler_task_id,
            unified_scheduler_thread_id,
        };
        if !state.insert_coverage_key_if_new(coverage_key) {
            REORDER_COVERAGE_EVENTS_DUPLICATE_DROPPED.fetch_add(1, Ordering::Relaxed);
            maybe_log_reorder_stats_event();
            return self.drain_slot(slot, now, false);
        }
        Self::insert_coverage_interval(state, full_range_start, full_range_end);
        if state.next_expected_index.is_none() {
            state.next_expected_index = Some(full_range_start);
        }
        let _coverage_queue_latency_us = enqueued_at.elapsed().as_micros();
        let _ = (
            source_batch_seq,
            producer_source,
            producer_recorded_at_ms,
            producer_sent_at_ms,
            replay_entry_index,
            unified_scheduler_task_id,
            unified_scheduler_thread_id,
            arrival_seq,
        );
        maybe_log_reorder_stats_event();
        self.drain_slot(slot, now, false)
    }

    fn push_batch(&mut self, batch: OwnedTransactionBatch, now: Instant) -> Vec<ReorderEmit> {
        if batch.relevant_range_start.is_none() || batch.relevant_range_end.is_none() {
            return vec![ReorderEmit {
                batch,
                reason: ReorderEmitReason::UnorderedFallback,
                gap_waited_us: None,
                timeout_flush_boundary_exclusive: None,
            }];
        }

        let slot = BankKey::new(batch.slot, batch.bank.map(|b| b.bank_id));
        let relevant_start = batch
            .relevant_range_start
            .expect("relevant_range_start must be present for ordered batch path");
        let full_range_start = batch.full_range_start;
        let full_range_end = batch.full_range_end;
        let state = self
            .slots
            .entry(slot)
            .or_insert_with(|| SlotReorderState::new(now));
        state.last_activity = now;

        if let (Some(full_start), Some(full_end)) = (full_range_start, full_range_end) {
            Self::insert_coverage_interval(state, full_start, full_end);
        }
        if state.next_expected_index.is_none() {
            state.next_expected_index = Some(full_range_start.unwrap_or(relevant_start));
        }

        let pending_for_start = state.pending_relevant.entry(relevant_start).or_default();
        let should_append = match pending_for_start.back() {
            Some(tail) => tail.arrival_seq <= batch.arrival_seq,
            None => true,
        };
        if should_append {
            pending_for_start.push_back(batch);
        } else {
            let insert_pos = pending_for_start
                .iter()
                .position(|existing| batch.arrival_seq < existing.arrival_seq)
                .unwrap_or(pending_for_start.len());
            pending_for_start.insert(insert_pos, batch);
        }
        maybe_log_reorder_stats_event();
        self.drain_slot(slot, now, false)
    }

    fn on_terminal_bank(&mut self, slot: BankKey, now: Instant) -> Vec<ReorderEmit> {
        let emits = self.flush_slot(slot, ReorderEmitReason::TerminalSlot, now);
        if let Some(state) = self.slots.get(&slot) {
            let terminal_flush_batches = emits.len() as u64;
            let terminal_flush_updates = emits
                .iter()
                .map(|emit| emit.batch.transactions.len() as u64)
                .sum::<u64>();
            let has_signal = state.gap_wait_started_count > 0
                || state.gap_timeout_count > 0
                || state.coverage_grace_started_count > 0
                || state.coverage_grace_expired_count > 0
                || state.replay_start_grace_started_count > 0
                || state.replay_start_grace_expired_count > 0
                || state.early_release_count > 0
                || state.late_out_of_order_batches > 0
                || terminal_flush_batches > 0;
            if has_signal {
                info!(
                    "vault-mev: reorder slot summary slot={} waits={} timeouts={} \
                     timeout_emitted_updates={} coverage_grace_started={} \
                     coverage_grace_canceled={} coverage_grace_expired={} \
                     coverage_grace_emitted_updates={} coverage_grace_bypassed_non_replay={} \
                     replay_start_grace_started={} replay_start_grace_canceled={} \
                     replay_start_grace_expired={} replay_start_grace_emitted_updates={} \
                     early_releases={} early_release_updates={} late_batches={} late_updates={} \
                     terminal_flush_batches={} terminal_flush_updates={} next_expected_index={:?}",
                    slot,
                    state.gap_wait_started_count,
                    state.gap_timeout_count,
                    state.gap_timeout_emitted_updates,
                    state.coverage_grace_started_count,
                    state.coverage_grace_canceled_count,
                    state.coverage_grace_expired_count,
                    state.coverage_grace_emitted_updates,
                    state.coverage_grace_bypassed_non_replay_count,
                    state.replay_start_grace_started_count,
                    state.replay_start_grace_canceled_count,
                    state.replay_start_grace_expired_count,
                    state.replay_start_grace_emitted_updates,
                    state.early_release_count,
                    state.early_release_updates,
                    state.late_out_of_order_batches,
                    state.late_out_of_order_updates,
                    terminal_flush_batches,
                    terminal_flush_updates,
                    state.next_expected_index,
                );
            }
        }
        self.slots.remove(&slot);
        emits
    }

    fn on_terminal_slot(&mut self, slot: Slot, now: Instant) -> Vec<ReorderEmit> {
        let keys: Vec<_> = self
            .slots
            .keys()
            .filter(|k| k.slot == slot)
            .copied()
            .collect();
        keys.into_iter()
            .flat_map(|key| self.on_terminal_bank(key, now))
            .collect()
    }

    fn next_poll_timeout(&self, now: Instant) -> Option<Duration> {
        self.slots.values().fold(None, |acc, state| {
            let mut min_timeout = acc;
            if let Some(started) = state.gap_started_at {
                let elapsed = now.saturating_duration_since(started);
                let gap_timeout = reorder_gap_timeout().saturating_sub(elapsed);
                min_timeout =
                    Some(min_timeout.map_or(gap_timeout, |current| current.min(gap_timeout)));
            }
            if let Some(grace_timeout) = Self::grace_wait_remaining(state, now) {
                min_timeout =
                    Some(min_timeout.map_or(grace_timeout, |current| current.min(grace_timeout)));
            }
            if let Some(start_grace_timeout) = Self::replay_start_grace_wait_remaining(state, now) {
                min_timeout = Some(min_timeout.map_or(start_grace_timeout, |current| {
                    current.min(start_grace_timeout)
                }));
            }
            min_timeout
        })
    }

    fn flush_gap_timeouts(&mut self, now: Instant) -> Vec<ReorderEmit> {
        let timed_out_slots: Vec<BankKey> = self
            .slots
            .iter()
            .filter_map(|(slot, state)| {
                let gap_started_at = state.gap_started_at?;
                (!state.pending_relevant.is_empty()
                    && now.saturating_duration_since(gap_started_at) >= reorder_gap_timeout())
                .then_some(*slot)
            })
            .collect();

        let mut emits = Vec::new();
        for slot in timed_out_slots {
            let timeout_count = REORDER_GAP_TIMEOUT_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
            if let Some(state) = self.slots.get_mut(&slot) {
                if should_log_reorder_detail(timeout_count) {
                    Self::log_gap_timeout_reached(slot, state, now);
                }
                state.gap_timeout_count = state.gap_timeout_count.saturating_add(1);
            }
            maybe_log_reorder_stats_event();
            emits.extend(self.drain_slot(slot, now, true));
        }
        emits
    }

    fn flush_coverage_grace_expired(&mut self, now: Instant) -> Vec<ReorderEmit> {
        let expired_slots: Vec<BankKey> = self
            .slots
            .iter()
            .filter_map(|(slot, state)| {
                if state.pending_relevant.is_empty() {
                    return None;
                }
                let coverage_expired = state
                    .pending_coverage_grace
                    .is_some_and(|grace| now >= grace.deadline);
                let start_expired = state
                    .pending_replay_start_grace
                    .is_some_and(|grace| now >= grace.deadline);
                (coverage_expired || start_expired).then_some(*slot)
            })
            .collect();

        let mut emits = Vec::new();
        for slot in expired_slots {
            emits.extend(self.drain_slot(slot, now, false));
        }
        emits
    }

    fn cleanup_stale_and_excess(&mut self, now: Instant) -> Vec<ReorderEmit> {
        let mut emits = Vec::new();
        let stale_slots: Vec<BankKey> = self
            .slots
            .iter()
            .filter_map(|(slot, state)| {
                (now.saturating_duration_since(state.last_activity) > REORDER_SLOT_STALE_AGE)
                    .then_some(*slot)
            })
            .collect();
        for slot in stale_slots {
            emits.extend(self.flush_slot(slot, ReorderEmitReason::StaleCleanup, now));
            self.slots.remove(&slot);
        }

        if self.slots.len() > REORDER_MAX_RETAINED_SLOTS {
            let mut slots_by_oldest_activity: Vec<(BankKey, Instant)> = self
                .slots
                .iter()
                .map(|(slot, state)| (*slot, state.last_activity))
                .collect();
            slots_by_oldest_activity.sort_by_key(|(_, last_activity)| *last_activity);
            let overflow = self.slots.len().saturating_sub(REORDER_MAX_RETAINED_SLOTS);
            for (slot, _) in slots_by_oldest_activity.into_iter().take(overflow) {
                emits.extend(self.flush_slot(slot, ReorderEmitReason::CapacityCleanup, now));
                self.slots.remove(&slot);
            }
        }

        emits
    }

    fn flush_slot(
        &mut self,
        slot: BankKey,
        reason: ReorderEmitReason,
        now: Instant,
    ) -> Vec<ReorderEmit> {
        let Some(state) = self.slots.get_mut(&slot) else {
            return Vec::new();
        };

        let mut emits = Vec::new();
        let mut max_range_end: Option<usize> = None;
        for (_, mut batches) in std::mem::take(&mut state.pending_relevant) {
            while let Some(batch) = batches.pop_front() {
                if let Some(range_end) = batch.relevant_range_end {
                    max_range_end = Some(max_range_end.map_or(range_end, |end| end.max(range_end)));
                }
                emits.push(ReorderEmit {
                    batch,
                    reason,
                    gap_waited_us: None,
                    timeout_flush_boundary_exclusive: None,
                });
            }
        }

        if let Some(max_range_end) = max_range_end {
            let next_expected = max_range_end.saturating_add(1);
            state.next_expected_index = Some(
                state
                    .next_expected_index
                    .map_or(next_expected, |existing| existing.max(next_expected)),
            );
            if matches!(reason, ReorderEmitReason::GapTimeout) {
                state.last_gap_timeout_flush = Some(GapTimeoutFlushInfo {
                    flushed_until_exclusive: next_expected,
                    flushed_at: now,
                });
            }
            Self::prune_coverage_before(state, next_expected);
        }
        state.coverage_intervals.clear();
        state.gap_started_at = None;
        state.pending_coverage_grace = None;
        state.pending_replay_start_grace = None;
        state.last_activity = now;
        emits
    }

    fn drain_slot(
        &mut self,
        slot: BankKey,
        now: Instant,
        force_timeout_release: bool,
    ) -> Vec<ReorderEmit> {
        let Some(state) = self.slots.get_mut(&slot) else {
            return Vec::new();
        };

        let mut emits = Vec::new();
        let mut timeout_flush_max_range_end: Option<usize> = None;
        let gap_waited_us = if force_timeout_release {
            state
                .gap_started_at
                .map(|started| now.saturating_duration_since(started).as_micros())
        } else {
            None
        };
        loop {
            let Some((&head_start, _)) = state.pending_relevant.first_key_value() else {
                state.gap_started_at = None;
                state.pending_coverage_grace = None;
                state.pending_replay_start_grace = None;
                break;
            };

            let (
                _head_end,
                head_updates_count,
                head_arrival_seq,
                head_source,
                head_source_batch_seq,
                replay_grace_candidate,
            ) = state
                .pending_relevant
                .get(&head_start)
                .and_then(|batches| batches.front())
                .map(|batch| {
                    (
                        batch
                            .relevant_range_end
                            .expect("pending relevant batch must have relevant_range_end"),
                        batch.transactions.len() as u64,
                        batch.arrival_seq,
                        batch.producer_source,
                        batch.source_batch_seq,
                        Self::is_replay_grace_candidate(batch),
                    )
                })
                .expect("pending queue should contain a batch");

            Self::clear_stale_coverage_grace_if_head_changed(state, head_start, head_arrival_seq);
            Self::clear_stale_replay_start_grace_if_head_changed(
                state,
                head_start,
                head_arrival_seq,
            );
            if force_timeout_release {
                state.pending_coverage_grace = None;
                state.pending_replay_start_grace = None;
            }

            if state.next_expected_index.is_none() {
                let init_from_coverage = state
                    .coverage_intervals
                    .first_key_value()
                    .map(|(&start, _)| start)
                    .unwrap_or(head_start);
                state.next_expected_index = Some(init_from_coverage.min(head_start));
            }
            let mut next_expected = state
                .next_expected_index
                .expect("next_expected_index should be initialized");

            if head_start < next_expected {
                if replay_grace_candidate && !state.has_ordered_emit && !force_timeout_release {
                    state.next_expected_index = Some(head_start);
                    state.pending_coverage_grace = None;
                    state.pending_replay_start_grace = None;
                    continue;
                }
                let batch = Self::pop_head_pending_batch(state, head_start);
                let Some(batch) = batch else {
                    continue;
                };
                let range_end = batch
                    .relevant_range_end
                    .expect("late batch should have relevant_range_end");
                let late_batches =
                    REORDER_LATE_OUT_OF_ORDER_BATCHES.fetch_add(1, Ordering::Relaxed) + 1;
                state.late_out_of_order_batches = state.late_out_of_order_batches.saturating_add(1);
                state.late_out_of_order_updates = state
                    .late_out_of_order_updates
                    .saturating_add(batch.transactions.len() as u64);
                let late_after_timeout_us =
                    state.last_gap_timeout_flush.and_then(|timeout_flush| {
                        (range_end.saturating_add(1) <= timeout_flush.flushed_until_exclusive).then(
                            || {
                                now.saturating_duration_since(timeout_flush.flushed_at)
                                    .as_micros()
                            },
                        )
                    });
                let timeout_flushed_until = state
                    .last_gap_timeout_flush
                    .map(|timeout_flush| timeout_flush.flushed_until_exclusive);
                if should_log_reorder_detail(late_batches) {
                    warn!(
                        "vault-mev: late reorder batch emit slot={} source={} source_batch_seq={} \
                         full_range={:?}..{:?} relevant_range={:?}..{:?} replay_entry_index={:?} \
                         unified_scheduler_task_id={:?} unified_scheduler_thread_id={:?} \
                         next_expected_index={} late_batches_total={} late_after_timeout_us={:?} \
                         timeout_flushed_until={:?}",
                        slot,
                        source_name(batch.producer_source),
                        batch.source_batch_seq,
                        batch.full_range_start,
                        batch.full_range_end,
                        batch.relevant_range_start,
                        batch.relevant_range_end,
                        batch.replay_entry_index,
                        batch.unified_scheduler_task_id,
                        batch.unified_scheduler_thread_id,
                        next_expected,
                        late_batches,
                        late_after_timeout_us,
                        timeout_flushed_until,
                    );
                }
                maybe_log_reorder_stats_event();
                next_expected = next_expected.max(range_end.saturating_add(1));
                state.next_expected_index = Some(next_expected);
                Self::prune_coverage_before(state, next_expected);
                state.last_activity = now;
                state.pending_coverage_grace = None;
                state.pending_replay_start_grace = None;
                emits.push(ReorderEmit {
                    batch,
                    reason: ReorderEmitReason::LateAfterTimeout,
                    gap_waited_us: None,
                    timeout_flush_boundary_exclusive: timeout_flushed_until,
                });
                continue;
            }

            let mut early_release = false;
            let mut grace_expired_release = false;
            let mut replay_start_grace_expired_release = false;
            if head_start == next_expected
                && replay_grace_candidate
                && !state.has_ordered_emit
                && !force_timeout_release
            {
                state.gap_started_at = None;
                match state.pending_replay_start_grace {
                    Some(grace)
                        if grace.head_start == head_start
                            && grace.head_arrival_seq == head_arrival_seq =>
                    {
                        if now < grace.deadline {
                            break;
                        }
                        let waited_us = now.saturating_duration_since(grace.started_at).as_micros();
                        state.pending_replay_start_grace = None;
                        state.replay_start_grace_expired_count =
                            state.replay_start_grace_expired_count.saturating_add(1);
                        let expired_count =
                            REORDER_REPLAY_START_GRACE_EXPIRED.fetch_add(1, Ordering::Relaxed) + 1;
                        if should_log_reorder_detail(expired_count) {
                            info!(
                                "vault-mev: replay slot-start grace expired release slot={} \
                                 head_start={} waited_us={} source={} source_batch_seq={} \
                                 expired_total={}",
                                slot,
                                head_start,
                                waited_us,
                                source_name(grace.producer_source),
                                grace.source_batch_seq,
                                expired_count
                            );
                        }
                        maybe_log_reorder_stats_event();
                        replay_start_grace_expired_release = true;
                    }
                    _ => {
                        state.pending_replay_start_grace = Some(PendingReplayStartGrace {
                            head_start,
                            head_arrival_seq,
                            started_at: now,
                            deadline: now + reorder_replay_slot_start_grace(),
                            producer_source: head_source,
                            source_batch_seq: head_source_batch_seq,
                        });
                        state.replay_start_grace_started_count =
                            state.replay_start_grace_started_count.saturating_add(1);
                        REORDER_REPLAY_START_GRACE_STARTED.fetch_add(1, Ordering::Relaxed);
                        maybe_log_reorder_stats_event();
                        break;
                    }
                }
            }
            if head_start > next_expected && !force_timeout_release {
                let gap_end = head_start.saturating_sub(1);
                if Self::coverage_contains_range(&state.coverage_intervals, next_expected, gap_end)
                {
                    if replay_grace_candidate && !state.has_ordered_emit {
                        state.gap_started_at = None;
                        match state.pending_replay_start_grace {
                            Some(grace)
                                if grace.head_start == head_start
                                    && grace.head_arrival_seq == head_arrival_seq =>
                            {
                                if now < grace.deadline {
                                    break;
                                }
                                let waited_us =
                                    now.saturating_duration_since(grace.started_at).as_micros();
                                state.pending_replay_start_grace = None;
                                state.replay_start_grace_expired_count =
                                    state.replay_start_grace_expired_count.saturating_add(1);
                                let expired_count = REORDER_REPLAY_START_GRACE_EXPIRED
                                    .fetch_add(1, Ordering::Relaxed)
                                    + 1;
                                if should_log_reorder_detail(expired_count) {
                                    info!(
                                        "vault-mev: replay slot-start grace expired early-release \
                                         slot={} head_start={} waited_us={} source={} \
                                         source_batch_seq={} expired_total={}",
                                        slot,
                                        head_start,
                                        waited_us,
                                        source_name(grace.producer_source),
                                        grace.source_batch_seq,
                                        expired_count
                                    );
                                }
                                maybe_log_reorder_stats_event();
                                replay_start_grace_expired_release = true;
                                early_release = true;
                            }
                            _ => {
                                state.pending_replay_start_grace = Some(PendingReplayStartGrace {
                                    head_start,
                                    head_arrival_seq,
                                    started_at: now,
                                    deadline: now + reorder_replay_slot_start_grace(),
                                    producer_source: head_source,
                                    source_batch_seq: head_source_batch_seq,
                                });
                                state.replay_start_grace_started_count =
                                    state.replay_start_grace_started_count.saturating_add(1);
                                REORDER_REPLAY_START_GRACE_STARTED.fetch_add(1, Ordering::Relaxed);
                                maybe_log_reorder_stats_event();
                                break;
                            }
                        }
                    } else if replay_grace_candidate {
                        state.gap_started_at = None;
                        match state.pending_coverage_grace {
                            Some(grace)
                                if grace.head_start == head_start
                                    && grace.head_arrival_seq == head_arrival_seq =>
                            {
                                if now < grace.deadline {
                                    break;
                                }
                                let waited_us =
                                    now.saturating_duration_since(grace.started_at).as_micros();
                                state.pending_coverage_grace = None;
                                state.coverage_grace_expired_count =
                                    state.coverage_grace_expired_count.saturating_add(1);
                                let expired_count = REORDER_COVERAGE_GRACE_EXPIRED
                                    .fetch_add(1, Ordering::Relaxed)
                                    + 1;
                                if should_log_reorder_detail(expired_count) {
                                    info!(
                                        "vault-mev: coverage grace expired release slot={} \
                                         head_start={} waited_us={} source={} source_batch_seq={} \
                                         expired_total={}",
                                        slot,
                                        head_start,
                                        waited_us,
                                        source_name(grace.producer_source),
                                        grace.source_batch_seq,
                                        expired_count
                                    );
                                }
                                maybe_log_reorder_stats_event();
                                grace_expired_release = true;
                                early_release = true;
                            }
                            _ => {
                                state.pending_coverage_grace = Some(PendingCoverageGrace {
                                    head_start,
                                    head_arrival_seq,
                                    started_at: now,
                                    deadline: now + reorder_coverage_early_release_grace_replay(),
                                    producer_source: head_source,
                                    source_batch_seq: head_source_batch_seq,
                                });
                                state.coverage_grace_started_count =
                                    state.coverage_grace_started_count.saturating_add(1);
                                REORDER_COVERAGE_GRACE_STARTED.fetch_add(1, Ordering::Relaxed);
                                maybe_log_reorder_stats_event();
                                break;
                            }
                        }
                    } else {
                        REORDER_COVERAGE_GRACE_BYPASSED_NON_REPLAY.fetch_add(1, Ordering::Relaxed);
                        state.coverage_grace_bypassed_non_replay_count = state
                            .coverage_grace_bypassed_non_replay_count
                            .saturating_add(1);
                        maybe_log_reorder_stats_event();
                        early_release = true;
                    }
                    if early_release {
                        state.next_expected_index = Some(head_start);
                        next_expected = head_start;
                    }
                } else {
                    state.pending_coverage_grace = None;
                    state.pending_replay_start_grace = None;
                    if state.gap_started_at.is_none() {
                        Self::mark_gap_wait_started(state, now);
                    }
                    break;
                }
            }

            let batch = Self::pop_head_pending_batch(state, head_start);
            let Some(batch) = batch else {
                continue;
            };
            let range_end = batch
                .relevant_range_end
                .expect("ordered batch should have relevant_range_end");
            next_expected = next_expected.max(range_end.saturating_add(1));
            state.next_expected_index = Some(next_expected);
            Self::prune_coverage_before(state, next_expected);
            state.gap_started_at = None;
            state.pending_coverage_grace = None;
            state.pending_replay_start_grace = None;
            state.has_ordered_emit = true;
            state.last_activity = now;
            emits.push(ReorderEmit {
                batch,
                reason: if force_timeout_release {
                    ReorderEmitReason::GapTimeout
                } else {
                    ReorderEmitReason::Ordered
                },
                gap_waited_us,
                timeout_flush_boundary_exclusive: None,
            });
            if force_timeout_release {
                timeout_flush_max_range_end = Some(
                    timeout_flush_max_range_end
                        .map_or(range_end, |current_max| current_max.max(range_end)),
                );
                state.gap_timeout_emitted_updates = state
                    .gap_timeout_emitted_updates
                    .saturating_add(head_updates_count);
            } else if early_release {
                REORDER_EARLY_RELEASE_COUNT.fetch_add(1, Ordering::Relaxed);
                REORDER_EARLY_RELEASE_UPDATES.fetch_add(head_updates_count, Ordering::Relaxed);
                state.early_release_count = state.early_release_count.saturating_add(1);
                state.early_release_updates = state
                    .early_release_updates
                    .saturating_add(head_updates_count);
                if grace_expired_release {
                    REORDER_COVERAGE_GRACE_EMITTED_UPDATES
                        .fetch_add(head_updates_count, Ordering::Relaxed);
                    state.coverage_grace_emitted_updates = state
                        .coverage_grace_emitted_updates
                        .saturating_add(head_updates_count);
                }
                if replay_start_grace_expired_release {
                    REORDER_REPLAY_START_GRACE_EMITTED_UPDATES
                        .fetch_add(head_updates_count, Ordering::Relaxed);
                    state.replay_start_grace_emitted_updates = state
                        .replay_start_grace_emitted_updates
                        .saturating_add(head_updates_count);
                }
                maybe_log_reorder_stats_event();
            }
        }

        if force_timeout_release {
            if let Some(max_range_end) = timeout_flush_max_range_end {
                let flush_boundary = max_range_end.saturating_add(1);
                state.last_gap_timeout_flush = Some(GapTimeoutFlushInfo {
                    flushed_until_exclusive: flush_boundary,
                    flushed_at: now,
                });
                for emit in &mut emits {
                    if matches!(emit.reason, ReorderEmitReason::GapTimeout) {
                        emit.timeout_flush_boundary_exclusive = Some(flush_boundary);
                    }
                }
            }
            state.gap_started_at = None;
        }
        emits
    }
}

fn default_metrics_bind_ip() -> IpAddr {
    Ipv4Addr::LOCALHOST.into()
}

/// Maximum accounts in one incremental activation request. This bounds the
/// control message, pending activation memory, and completed-bank read work.
fn default_snapshot_new_subscribed_accounts_max() -> usize {
    2048
}

fn parse_program_id<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Pubkey, D::Error> {
    String::deserialize(d)?
        .parse()
        .map_err(serde::de::Error::custom)
}

/// Coverage for a family of queries on one program. Each memcmp predicate
/// contains an offset and the exact bytes required at that offset.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProgramAccountsRule {
    #[serde(deserialize_with = "parse_program_id")]
    pub program: Pubkey,
    pub data_size: Option<u64>,
    #[serde(default)]
    pub memcmp: Vec<(usize, Vec<u8>)>,
    pub data_slice: Option<(usize, usize)>,
    pub partition_pubkey_offset: Option<usize>,
    #[serde(default)]
    pub protected: bool,
}

fn validate_program_accounts(rules: &[ProgramAccountsRule]) -> Result<()> {
    for rule in rules {
        if rule.memcmp.len()
            + usize::from(rule.data_size.is_some())
            + usize::from(rule.partition_pubkey_offset.is_some())
            > 4
            || rule.partition_pubkey_offset.is_some_and(|offset| {
                offset
                    .checked_add(32)
                    .is_none_or(|end| rule.data_size.is_some_and(|size| end as u64 > size))
                    || rules.iter().any(|other| {
                        other.program == rule.program
                            && other.partition_pubkey_offset != Some(offset)
                    })
            })
            || rule.memcmp.iter().any(|(offset, bytes)| {
                bytes.is_empty()
                    || bytes.len() > 128
                    || offset
                        .checked_add(bytes.len())
                        .is_none_or(|end| rule.data_size.is_some_and(|size| end as u64 > size))
            })
            || rule
                .data_slice
                .is_some_and(|(offset, len)| offset.checked_add(len).is_none())
        {
            return Err(err(format!(
                "invalid program_accounts rule for {}",
                rule.program
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default, deserialize_with = "arber_program_index::deserialize")]
    arber_program_index: Vec<ProgramAccountsRule>,
    #[serde(default)]
    program_accounts: Vec<ProgramAccountsRule>,
    /// Discovery file. On Linux its parent also holds the private control socket directory.
    ipc_control_path: String,
    /// TCP port for the Prometheus metrics HTTP endpoint. Set to null to disable.
    #[serde(default)]
    metrics_port: Option<u16>,
    /// Local IP address for the Prometheus listener when metrics are enabled.
    #[serde(default = "default_metrics_bind_ip")]
    metrics_bind_ip: IpAddr,
    /// Ultra-low-latency get account socket. This path is independent of the IPC API.
    #[serde(default)]
    get_account_socket: get_account_socket::GetAccountSocketConfig,
    /// Maximum number of accounts accepted by one `SubscribeAccounts` request.
    /// Activations are emitted in smaller completed-bank chunks off the transaction
    /// path. Zero rejects all incremental additions.
    #[serde(default = "default_snapshot_new_subscribed_accounts_max")]
    snapshot_new_subscribed_accounts_max: usize,
}

impl Config {
    fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_port
            .map(|port| SocketAddr::new(self.metrics_bind_ip, port))
    }
}

#[derive(Debug)]
enum OutboundEvent {
    Message {
        session_id: StreamSessionId,
        slot: Slot,
        is_leader: bool,
        content: MessageContent,
    },
    ReplayFrom {
        session_id: StreamSessionId,
        sequence: u64,
    },
}

#[derive(Debug)]
struct OutboundRingEntry {
    sequence: u64,
    bytes: Arc<Vec<u8>>,
}

#[derive(Debug, Default)]
struct OutboundState {
    session_id: Option<StreamSessionId>,
    next_sequence: u64,
    ring: VecDeque<OutboundRingEntry>,
    ring_bytes: usize,
}

impl OutboundState {
    fn push_frame(
        &mut self,
        sequence: u64,
        bytes: Arc<Vec<u8>>,
        max_messages: usize,
        max_bytes: usize,
    ) -> std::result::Result<(), &'static str> {
        if bytes.len() > max_bytes {
            return Err("single outbound frame exceeds ring byte capacity");
        }
        self.ring_bytes = self.ring_bytes.saturating_add(bytes.len());
        self.ring.push_back(OutboundRingEntry { sequence, bytes });
        while self.ring.len() > max_messages || self.ring_bytes > max_bytes {
            let Some(expired) = self.ring.pop_front() else {
                break;
            };
            self.ring_bytes = self.ring_bytes.saturating_sub(expired.bytes.len());
        }
        Ok(())
    }

    fn replay_from(&self, sequence: u64) -> Option<Vec<Arc<Vec<u8>>>> {
        let first = self.ring.front()?;
        if sequence < first.sequence || sequence >= self.next_sequence {
            return None;
        }
        Some(
            self.ring
                .iter()
                .filter(|entry| entry.sequence >= sequence)
                .map(|entry| Arc::clone(&entry.bytes))
                .collect(),
        )
    }
}

#[derive(Debug)]
struct PendingActivation {
    session_id: StreamSessionId,
    request_id: u64,
    membership_generation: u64,
    accounts: Vec<Pubkey>,
    queued_at: Instant,
    /// Timeout begins only once a completed-bank read can actually be attempted. The control
    /// socket is available before the validator API is attached during startup.
    attempt_started_at: Option<Instant>,
}

#[derive(Debug)]
enum ActivationEvent {
    Add(PendingActivation),
    BankProcessed {
        session_id: StreamSessionId,
        membership_generation: u64,
        slot: Slot,
    },
}

fn activation_has_expired(activation: &PendingActivation, now: Instant) -> bool {
    activation
        .attempt_started_at
        .is_some_and(|started_at| now.saturating_duration_since(started_at) >= ACTIVATION_TIMEOUT)
}

pub struct VaultMevService {
    program_accounts: Vec<ProgramAccountsRule>,
    leader_slots: Arc<Mutex<LeaderSlotCache>>,
    counted_leader_slots: Mutex<AHashSet<Slot>>,
    subscriptions: Arc<ArcSwap<Subscriptions>>,
    simulation_results_sink: ArcSwapOption<SimulationResultsSink>,
    filter_snapshots: Arc<ArcSwap<FilterSnapshotRegistry>>,
    ipc_control_path: String,
    blockhash_history: Arc<Mutex<BlockhashHistory>>,
    snapshot_new_subscribed_accounts_max: usize,
    get_account_socket: Mutex<Option<get_account_socket::GetAccountSocketServer>>,
    pending_get_account_socket_config: Mutex<Option<get_account_socket::GetAccountSocketConfig>>,
    tx_api: OnceLock<ValidatorTxApi>,
    relevant_batch_queue: OnceLock<Sender<QueuedBatchEvent>>,
    coverage_queue: OnceLock<Sender<CoverageEvent>>,
    /// Plugin-owned submit worker pool. The IPC submit receiver only enqueues here, so it
    /// stays responsive while workers execute against the leader bank and stream every
    /// outcome back on the result sink.
    /// Highest priority first (protocol v10, `submit_queue`).
    submit_queue: OnceLock<Arc<submit_queue::PriorityQueue<SubmitTxRequest>>>,
    /// Standing submissions (protocol v8): envelopes kept for re-execution on touch. The
    /// notifier callback only matches against the registry's lock-free watch snapshot and
    /// wakes the executor; the executor thread runs them one at a time on the leader bank.
    standing: standing::StandingRegistry,
    standing_wakeup: OnceLock<Sender<StandingSignal>>,
    /// Submissions currently held for the leader bank. Cancellation must reach held work.
    held_submissions: Mutex<AHashMap<u64, (StreamSessionId, Arc<AtomicBool>)>>,
    /// Highest slot seen on the slot-update path; the standing executor's clock for expiry
    /// and for the per-slot execution budget.
    latest_slot: AtomicU64,
    /// Serializes short registry/clock operations with the one-time migration rollback.
    /// Never held while a transaction executes or waits for a leader bank.
    rooted_bank_slot: AtomicU64,
    abandoned_banks: Mutex<HashMap<u64, Slot>>,
    standing_handoff: RwLock<()>,
    standing_generation: AtomicU64,
    /// Publication fences keep handoff cancellations behind each submission's initial result.
    initial_standing_results: Mutex<AHashMap<u64, Arc<AtomicBool>>>,
    pending_handoff_notices: Mutex<Vec<(standing::StandingNotice, Option<Arc<AtomicBool>>)>>,
    /// When a leader-bank batch last reached the notifier while entries were standing
    /// (`process_micros`): the standing executor busy-polls while this is recent.
    leader_batch_seen_us: AtomicU64,
    transaction_channels: OnceLock<TransactionControlChannels>,
    slot_update_queue: OnceLock<Sender<QueuedSlotUpdate>>,
    outbound_transaction_queue: OnceLock<Sender<OutboundEvent>>,
    outbound_queue: OnceLock<Sender<OutboundEvent>>,
    activation_queue: OnceLock<Sender<ActivationEvent>>,
    /// Serializes connection/control-plane read-modify-publish operations. Transaction callbacks
    /// only read the ArcSwap snapshot and never take this lock.
    stream_state_lock: Mutex<()>,
    outbound_state: Mutex<OutboundState>,
    account_add_generations: Mutex<AHashMap<Pubkey, u64>>,
    /// The live subscription has published its mandatory first frame. Keep
    /// transaction callbacks inert while a new session is being installed so
    /// no transaction can be sequenced ahead of `StreamOpened`.
    stream_ready: AtomicBool,
    stream_poisoned: AtomicBool,
    exit: Arc<AtomicBool>,
    worker_handles: Mutex<Vec<JoinHandle<()>>>,
    control_server_name: Mutex<Option<String>>,
    /// Whether this process ever wrote `ipc_control_path`. Cleanup must not
    /// delete a control file owned by another validator process.
    control_path_written: AtomicBool,
    hooks_installed: AtomicBool,
}

impl std::fmt::Debug for VaultMevService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultMevService")
            .field("ipc_control_path", &self.ipc_control_path)
            .field("tx_api_attached", &self.tx_api.get().is_some())
            .field("exit", &self.exit.load(Ordering::Relaxed))
            .field(
                "hooks_installed",
                &self.hooks_installed.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct LeaderSlotCache {
    slots: HashSet<Slot>,
    current_epoch: u64,
    next_epoch: Option<u64>,
    max_slot: Option<Slot>,
    /// When the cache was last refreshed
    last_refresh: Option<Instant>,
    /// The validator identity when the cache was refreshed
    cached_identity: Option<(Pubkey, Instant)>,
    /// When a refresh last failed; refreshes back off until this ages out so a
    /// persistent failure cannot re-run the full schedule query per slot update.
    last_failed_refresh: Option<Instant>,
}

impl Default for LeaderSlotCache {
    fn default() -> Self {
        Self {
            slots: HashSet::new(),
            current_epoch: 0,
            next_epoch: None,
            max_slot: None,
            last_refresh: None,
            cached_identity: None,
            last_failed_refresh: None,
        }
    }
}

/// How long before we check if identity changed (30 seconds)
const IDENTITY_CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// How long before we force a cache refresh (3 hours)
const CACHE_MAX_AGE: Duration = Duration::from_secs(3 * 60 * 60);
/// How long to wait after a failed leader-slot refresh before retrying
const LEADER_REFRESH_FAILURE_BACKOFF: Duration = Duration::from_secs(5);
/// Retain leader-slot dedupe entries for roughly this many recent slots.
const LEADER_SLOT_DEDUPE_WINDOW: Slot = 100_000;

/// Filter data that can be shared across batches via Arc.
/// This avoids deep-cloning filters for every transaction batch.
#[derive(Debug, Clone)]
struct SubscriptionFilters {
    owner_filters: AHashMap<Pubkey, OwnerFilters>,
}

impl Default for SubscriptionFilters {
    fn default() -> Self {
        Self::from_raw(Vec::new())
    }
}

#[derive(Debug, Clone)]
struct ShardedAccountSet {
    shards: Arc<[Arc<AHashSet<Pubkey>>; EXACT_ACCOUNT_SHARDS]>,
    len: usize,
}

impl Default for ShardedAccountSet {
    fn default() -> Self {
        Self::from_accounts(std::iter::empty())
    }
}

impl ShardedAccountSet {
    fn from_accounts(accounts: impl IntoIterator<Item = Pubkey>) -> Self {
        let mut shards: [AHashSet<Pubkey>; EXACT_ACCOUNT_SHARDS] =
            std::array::from_fn(|_| AHashSet::new());
        for account in accounts {
            shards[usize::from(account.to_bytes()[0])].insert(account);
        }
        let len = shards.iter().map(|shard| shard.len()).sum();
        Self {
            shards: Arc::new(shards.map(Arc::new)),
            len,
        }
    }

    #[inline(always)]
    fn contains(&self, account: &Pubkey) -> bool {
        self.shards[usize::from(account.to_bytes()[0])].contains(account)
    }

    fn add(&self, accounts: impl IntoIterator<Item = Pubkey>) -> (Self, Vec<Pubkey>) {
        let mut additions: [Vec<Pubkey>; EXACT_ACCOUNT_SHARDS] =
            std::array::from_fn(|_| Vec::new());
        for account in accounts {
            if !self.contains(&account) {
                additions[usize::from(account.to_bytes()[0])].push(account);
            }
        }
        let mut next = (*self.shards).clone();
        let mut added = Vec::new();
        for (index, shard_additions) in additions.into_iter().enumerate() {
            if shard_additions.is_empty() {
                continue;
            }
            let mut shard = (*next[index]).clone();
            for account in shard_additions {
                if shard.insert(account) {
                    added.push(account);
                }
            }
            next[index] = Arc::new(shard);
        }
        (
            Self {
                shards: Arc::new(next),
                len: self.len.saturating_add(added.len()),
            },
            added,
        )
    }
}

#[derive(Debug, Default, Clone)]
struct OwnerFilters {
    /// Matches all accounts for this owner regardless of size/data.
    any_size_no_memcmp: bool,
    /// Matches all accounts for this owner with exact data size.
    size_no_memcmp: AHashSet<u64>,
    /// Filters with owner constraint and memcmp constraints, no size constraint.
    any_size: FilterBucket,
    /// Filters with owner constraint, exact size, and memcmp constraints.
    by_size: AHashMap<u64, FilterBucket>,
}

#[derive(Debug, Clone)]
struct CompiledFilter {
    memcmp: Vec<CompiledMemcmp>,
}

#[derive(Debug, Clone)]
struct CompiledMemcmp {
    offset: usize,
    end: usize,
    bytes: CompiledMemcmpBytes,
}

#[derive(Debug, Clone)]
enum CompiledMemcmpBytes {
    Bytes32([u8; 32]),
    Bytes(Vec<u8>),
}

/// Filter bucket with anchor index:
/// 1. Lookup candidates by (offset,end,bytes) anchor
/// 2. Verify full memcmp set only for candidates
#[derive(Debug, Default, Clone)]
struct FilterBucket {
    filters: Vec<CompiledFilter>,
    anchor_index_32: AHashMap<usize, AHashMap<[u8; 32], Vec<usize>>>,
    anchor_index_var: AHashMap<(usize, usize), AHashMap<Vec<u8>, Vec<usize>>>,
}

impl FilterBucket {
    #[inline]
    fn add_filter(&mut self, filter: CompiledFilter) {
        let anchor = filter.anchor();

        let filter_idx = self.filters.len();
        if let Some(anchor_bytes_32) = anchor.bytes_32() {
            self.anchor_index_32
                .entry(anchor.offset)
                .or_default()
                .entry(*anchor_bytes_32)
                .or_default()
                .push(filter_idx);
        } else {
            self.anchor_index_var
                .entry((anchor.offset, anchor.end))
                .or_default()
                .entry(anchor.bytes_vec_owned())
                .or_default()
                .push(filter_idx);
        }
        self.filters.push(filter);
    }

    #[inline(always)]
    fn matches(&self, data: &[u8]) -> bool {
        for (offset, by_bytes) in &self.anchor_index_32 {
            let Some(end) = offset.checked_add(32) else {
                continue;
            };
            if end > data.len() {
                continue;
            }
            let Ok(actual) = <&[u8; 32]>::try_from(&data[*offset..end]) else {
                continue;
            };
            if let Some(candidate_filter_indexes) = by_bytes.get(actual) {
                for filter_idx in candidate_filter_indexes {
                    if self.filters[*filter_idx].matches(data) {
                        return true;
                    }
                }
            }
        }

        for ((offset, end), by_bytes) in &self.anchor_index_var {
            if *end > data.len() {
                continue;
            }
            if let Some(candidate_filter_indexes) = by_bytes.get(&data[*offset..*end]) {
                for filter_idx in candidate_filter_indexes {
                    if self.filters[*filter_idx].matches(data) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

impl SubscriptionFilters {
    fn from_raw(filters: Vec<AccountFilter>) -> Self {
        let mut owner_filters: AHashMap<Pubkey, OwnerFilters> = AHashMap::new();

        for filter in filters {
            let owner_filters_entry = owner_filters.entry(filter.owner).or_default();

            if filter.memcmp.is_empty() {
                match filter.data_size {
                    Some(size) => {
                        owner_filters_entry.size_no_memcmp.insert(size);
                    }
                    None => {
                        owner_filters_entry.any_size_no_memcmp = true;
                    }
                }
                continue;
            }

            let mut compiled_memcmp = Vec::with_capacity(filter.memcmp.len());
            let mut valid_filter = true;
            for memcmp in filter.memcmp {
                let Some(end) = memcmp.offset.checked_add(memcmp.bytes.len()) else {
                    valid_filter = false;
                    break;
                };
                let bytes = if memcmp.bytes.len() == 32 {
                    let mut fixed_bytes = [0u8; 32];
                    fixed_bytes.copy_from_slice(&memcmp.bytes);
                    CompiledMemcmpBytes::Bytes32(fixed_bytes)
                } else {
                    CompiledMemcmpBytes::Bytes(memcmp.bytes)
                };
                compiled_memcmp.push(CompiledMemcmp {
                    offset: memcmp.offset,
                    end,
                    bytes,
                });
            }
            if !valid_filter {
                continue;
            }

            // Evaluate longer memcmp constraints first to fail fast.
            compiled_memcmp.sort_by(|a, b| b.bytes_len().cmp(&a.bytes_len()));

            let compiled_filter = CompiledFilter {
                memcmp: compiled_memcmp,
            };
            if let Some(size) = filter.data_size {
                owner_filters_entry
                    .by_size
                    .entry(size)
                    .or_default()
                    .add_filter(compiled_filter);
            } else {
                owner_filters_entry.any_size.add_filter(compiled_filter);
            }
        }

        Self { owner_filters }
    }

    #[inline(always)]
    fn matches_account(&self, account: &TransactionAccountInfo) -> bool {
        self.matches_account_parts(&account.pubkey, &account.account)
    }

    #[inline(always)]
    fn matches_account_parts(&self, _pubkey: &Pubkey, account: &AccountSharedData) -> bool {
        let Some(owner_filters) = self.owner_filters.get(account.owner()) else {
            return false;
        };

        if owner_filters.any_size_no_memcmp {
            return true;
        }

        let data = account.data();
        let data_len = data.len() as u64;

        if owner_filters.size_no_memcmp.contains(&data_len) {
            return true;
        }

        if owner_filters.any_size.matches(data) {
            return true;
        }

        owner_filters
            .by_size
            .get(&data_len)
            .is_some_and(|filters| filters.matches(data))
    }
}

#[inline(always)]
fn matches_pumpfun_hint(hints: &AHashSet<Pubkey>, account: &AccountSharedData) -> bool {
    if hints.is_empty() {
        return false;
    }
    let owner = account.owner();
    if owner != &spl_token_interface::ID && owner != &spl_token_2022_interface::ID {
        return false;
    }
    let data = account.data();
    let Some(bytes) = data.get(32..64) else {
        return false;
    };
    let Ok(key) = <&[u8; 32]>::try_from(bytes) else {
        return false;
    };
    hints.contains(&Pubkey::new_from_array(*key))
}

fn compact_membership(
    retain: impl IntoIterator<Item = Pubkey>,
    add_generations: &AHashMap<Pubkey, u64>,
    base_membership_generation: u64,
) -> AHashSet<Pubkey> {
    let mut retained = retain.into_iter().collect::<AHashSet<_>>();
    retained.extend(add_generations.iter().filter_map(|(account, generation)| {
        (*generation > base_membership_generation).then_some(*account)
    }));
    retained
}

impl CompiledFilter {
    #[inline(always)]
    fn anchor(&self) -> &CompiledMemcmp {
        debug_assert!(
            !self.memcmp.is_empty(),
            "compiled filter should always contain at least one memcmp clause"
        );
        &self.memcmp[0]
    }

    #[inline(always)]
    fn matches(&self, data: &[u8]) -> bool {
        self.memcmp.iter().all(|memcmp| memcmp.matches(data))
    }
}

impl CompiledMemcmp {
    #[inline(always)]
    fn bytes_len(&self) -> usize {
        match &self.bytes {
            CompiledMemcmpBytes::Bytes32(_) => 32,
            CompiledMemcmpBytes::Bytes(bytes) => bytes.len(),
        }
    }

    #[inline(always)]
    fn bytes_32(&self) -> Option<&[u8; 32]> {
        match &self.bytes {
            CompiledMemcmpBytes::Bytes32(bytes) => Some(bytes),
            CompiledMemcmpBytes::Bytes(_) => None,
        }
    }

    #[inline(always)]
    fn bytes_vec_owned(&self) -> Vec<u8> {
        match &self.bytes {
            CompiledMemcmpBytes::Bytes32(bytes) => bytes.to_vec(),
            CompiledMemcmpBytes::Bytes(bytes) => bytes.clone(),
        }
    }

    #[inline(always)]
    fn matches(&self, data: &[u8]) -> bool {
        if self.end > data.len() {
            return false;
        }
        match &self.bytes {
            CompiledMemcmpBytes::Bytes32(expected) => {
                let Ok(actual) = <&[u8; 32]>::try_from(&data[self.offset..self.end]) else {
                    return false;
                };
                actual == expected
            }
            CompiledMemcmpBytes::Bytes(expected) => data[self.offset..self.end] == expected[..],
        }
    }
}

#[derive(Debug)]
struct Subscriptions {
    /// Shared filter data - clone the Arc (refcount bump) instead of deep-cloning contents
    filter_data: Arc<SubscriptionFilters>,
    filter_version: u64,
    exact_accounts: Arc<ShardedAccountSet>,
    membership_generation: u64,
    pumpfun_hints: Arc<AHashSet<Pubkey>>,
    pumpfun_hint_generation: u64,
    session_id: Option<StreamSessionId>,
    updates_sender: Option<(String, IpcSender<Arc<Vec<u8>>>)>,
}

impl Default for Subscriptions {
    fn default() -> Self {
        Self {
            filter_data: Arc::new(SubscriptionFilters::default()),
            filter_version: 0,
            exact_accounts: Arc::new(ShardedAccountSet::default()),
            membership_generation: 0,
            pumpfun_hints: Arc::new(AHashSet::new()),
            pumpfun_hint_generation: 0,
            session_id: None,
            updates_sender: None,
        }
    }
}

#[derive(Debug, Clone)]
struct FilterSnapshot {
    version: u64,
    filter_data: Arc<SubscriptionFilters>,
}

#[derive(Debug, Default)]
struct FilterSnapshotRegistry {
    current_version: u64,
    snapshots: Vec<FilterSnapshot>,
}

impl FilterSnapshotRegistry {
    fn next_with(&self, filter_data: Arc<SubscriptionFilters>) -> Self {
        let next_version = self.current_version.saturating_add(1).max(1);
        let mut snapshots = self.snapshots.clone();
        snapshots.push(FilterSnapshot {
            version: next_version,
            filter_data,
        });
        if snapshots.len() > FILTER_SNAPSHOT_RETAINED {
            let excess = snapshots.len() - FILTER_SNAPSHOT_RETAINED;
            snapshots.drain(0..excess);
        }
        Self {
            current_version: next_version,
            snapshots,
        }
    }

    fn get(&self, version: u64) -> Option<Arc<SubscriptionFilters>> {
        self.snapshots
            .iter()
            .find(|snapshot| snapshot.version == version)
            .map(|snapshot| Arc::clone(&snapshot.filter_data))
    }
}

#[derive(Debug, Default)]
struct BlockhashHistory {
    entries: VecDeque<BlockhashEntry>,
}

#[derive(Debug, Clone)]
struct BlockhashEntry {
    slot: Slot,
    parent_slot: Slot,
    blockhash: [u8; 32],
}

impl BlockhashHistory {
    fn record(&mut self, slot: Slot, parent_slot: Slot, blockhash: &str) {
        let Ok(hash_bytes) = blockhash.parse::<Hash>().map(|hash| hash.to_bytes()) else {
            return;
        };
        if let Some(pos) = self.entries.iter().position(|entry| entry.slot == slot) {
            self.entries.remove(pos);
        }
        self.entries.push_back(BlockhashEntry {
            slot,
            parent_slot,
            blockhash: hash_bytes,
        });
        while self.entries.len() > 32 {
            self.entries.pop_front();
        }
    }

    fn select_for_slot(&self, slot: Slot, parent: Option<Slot>) -> Option<[u8; 32]> {
        if self.entries.is_empty() {
            return None;
        }
        let mut by_slot: HashMap<Slot, &BlockhashEntry> = HashMap::new();
        for entry in &self.entries {
            by_slot.insert(entry.slot, entry);
        }
        let mut ancestors: HashSet<Slot> = HashSet::new();
        let mut current = parent.unwrap_or(slot);
        for _ in 0..self.entries.len() {
            if !ancestors.insert(current) {
                break;
            }
            let Some(entry) = by_slot.get(&current) else {
                break;
            };
            current = entry.parent_slot;
        }

        let mut best: Option<&BlockhashEntry> = None;
        for entry in &self.entries {
            if entry.slot < slot && ancestors.contains(&entry.slot) {
                if best.map_or(true, |current| entry.slot > current.slot) {
                    best = Some(entry);
                }
            }
        }
        best.map(|entry| entry.blockhash)
    }
}

struct SnapshotReadContext {
    /// Requested keys, parallel to `accounts`.
    keys: Vec<Pubkey>,
    /// Parallel to the requested keys; `None` marks missing accounts.
    accounts: Vec<Option<AccountInfo>>,
    error: Option<String>,
}

extern "C" fn snapshot_working_bank_callback(
    index: usize,
    view: WorkingBankAccountView,
    user_data: *mut c_void,
) -> u8 {
    if user_data.is_null() {
        return WORKING_BANK_ACCOUNT_SKIP_DATA;
    }
    // Safety: `user_data` points at the `SnapshotReadContext` passed with this callback.
    let context = unsafe { &mut *(user_data.cast::<SnapshotReadContext>()) };
    if context.error.is_some() {
        return WORKING_BANK_ACCOUNT_ABORT;
    }
    if index >= context.accounts.len() {
        context.error = Some(format!(
            "working bank snapshot callback returned out-of-range account index {index}"
        ));
        return WORKING_BANK_ACCOUNT_ABORT;
    }

    match view.status {
        WorkingBankAccountStatus::FoundMetadata => WORKING_BANK_ACCOUNT_LOAD_DATA,
        WorkingBankAccountStatus::FoundData => {
            if view.data_len > 0 && view.data_ptr.is_null() {
                context.error = Some("working bank snapshot data pointer was null".to_string());
                return WORKING_BANK_ACCOUNT_ABORT;
            }
            // Safety: `data_ptr` is valid for `data_len` bytes for the duration
            // of this callback (working-bank API contract).
            let data = if view.data_len == 0 {
                Vec::new()
            } else {
                unsafe { std::slice::from_raw_parts(view.data_ptr, view.data_len).to_vec() }
            };
            context.accounts[index] = Some(AccountInfo {
                pubkey: context.keys[index],
                owner: Pubkey::new_from_array(view.owner),
                lamports: view.lamports,
                data,
            });
            WORKING_BANK_ACCOUNT_SKIP_DATA
        }
        WorkingBankAccountStatus::Missing | WorkingBankAccountStatus::DataUnavailable => {
            // Leave as None; snapshots omit missing accounts.
            WORKING_BANK_ACCOUNT_SKIP_DATA
        }
    }
}

impl VaultMevService {
    pub const PROTOCOL_VERSION: u16 = STREAM_PROTOCOL_VERSION;

    fn new(config: &Config) -> Self {
        info!("vault-mev: initializing statically linked service");
        Self {
            leader_slots: Arc::new(Mutex::new(LeaderSlotCache::default())),
            counted_leader_slots: Mutex::new(AHashSet::new()),
            subscriptions: Arc::new(ArcSwap::from_pointee(Subscriptions::default())),
            simulation_results_sink: ArcSwapOption::empty(),
            filter_snapshots: Arc::new(ArcSwap::from_pointee(FilterSnapshotRegistry::default())),
            ipc_control_path: config.ipc_control_path.clone(),
            program_accounts: config.program_accounts.clone(),
            blockhash_history: Arc::new(Mutex::new(BlockhashHistory::default())),
            snapshot_new_subscribed_accounts_max: config.snapshot_new_subscribed_accounts_max,
            get_account_socket: Mutex::new(None),
            pending_get_account_socket_config: Mutex::new(Some(config.get_account_socket.clone())),
            tx_api: OnceLock::new(),
            relevant_batch_queue: OnceLock::new(),
            coverage_queue: OnceLock::new(),
            submit_queue: OnceLock::new(),
            standing: standing::StandingRegistry::default(),
            standing_wakeup: OnceLock::new(),
            held_submissions: Mutex::new(AHashMap::new()),
            latest_slot: AtomicU64::new(0),
            rooted_bank_slot: AtomicU64::new(0),
            abandoned_banks: Mutex::new(HashMap::new()),
            standing_handoff: RwLock::new(()),
            standing_generation: AtomicU64::new(0),
            initial_standing_results: Mutex::new(AHashMap::new()),
            pending_handoff_notices: Mutex::new(Vec::new()),
            leader_batch_seen_us: AtomicU64::new(0),
            transaction_channels: OnceLock::new(),
            slot_update_queue: OnceLock::new(),
            outbound_transaction_queue: OnceLock::new(),
            outbound_queue: OnceLock::new(),
            activation_queue: OnceLock::new(),
            stream_state_lock: Mutex::new(()),
            outbound_state: Mutex::new(OutboundState::default()),
            account_add_generations: Mutex::new(AHashMap::new()),
            stream_ready: AtomicBool::new(false),
            stream_poisoned: AtomicBool::new(false),
            exit: Arc::new(AtomicBool::new(false)),
            worker_handles: Mutex::new(Vec::new()),
            control_server_name: Mutex::new(None),
            control_path_written: AtomicBool::new(false),
            hooks_installed: AtomicBool::new(false),
        }
    }

    /// Parse and apply a vault configuration exactly once, returning the
    /// validator-owned service. API-dependent facilities remain dormant until
    /// [`Self::attach_tx_api`] is called.
    pub fn from_config(config_path: &Path) -> Result<Arc<Self>> {
        let cfg = load_config(config_path)?;
        let service = Arc::new(Self::new(&cfg));

        // Register metrics in the default registry used by prometheus::gather().
        register_prometheus_metrics();

        let start_result = (|| -> Result<()> {
            if let Some(addr) = cfg.metrics_addr() {
                // Metrics are observability-only: a bind conflict (e.g. the
                // port still held by a previous process) must not keep the
                // validator down.
                if let Err(error) = service.spawn_metrics_server(addr) {
                    error!("vault-mev: {error}; continuing without metrics server");
                }
            } else {
                info!("vault-mev: metrics server disabled (metrics_port is null)");
            }

            service.spawn_outbound_worker()?;
            service.spawn_activation_worker()?;
            service.spawn_transaction_workers()?;
            service.spawn_slot_update_worker()?;
            service.spawn_control_listener()?;
            Ok(())
        })();
        if let Err(error) = start_result {
            service.shutdown();
            if service.join().is_err() {
                warn!("vault-mev: a worker panicked while rolling back failed startup");
            }
            return Err(error);
        }

        if cfg.get_account_socket.enabled {
            info!("vault-mev: get account socket will start after tx-submit API initialization");
        }

        info!("vault-mev: config loaded");
        Ok(service)
    }

    pub fn program_accounts(&self) -> &[ProgramAccountsRule] {
        &self.program_accounts
    }

    /// Attach the validator's in-process transaction API. This also starts
    /// API-dependent services and refreshes identity-derived leader state.
    pub fn attach_tx_api(self: &Arc<Self>, api: ValidatorTxApi) -> Result<()> {
        self.tx_api
            .set(api)
            .map_err(|_| err("vault-mev: tx-submit API is already attached"))?;
        let service = Arc::downgrade(self);
        solana_core::tx_submit_api::set_alpenglow_handoff_notifier(Arc::new(move |slot| {
            if let Some(service) = service.upgrade() {
                service.reset_standing_for_alpenglow(slot);
            }
        }));
        self.apply_pending_get_account_socket_config(api)?;
        // The initial schedule refresh is best-effort: a failure here must not
        // abort validator startup (is_leader_slot retries with backoff). Clear
        // any backoff armed by pre-attach is_leader_slot calls first.
        self.leader_slots.lock().unwrap().last_failed_refresh = None;
        if let Err(error) = self.refresh_leader_slots() {
            warn!("vault-mev: initial leader slot refresh failed; will retry: {error}");
        }
        info!("vault-mev: tx-submit API attached");
        Ok(())
    }

    /// Install all direct transaction hooks using ordinary in-process Rust
    /// closures. Every hook retains the same service Arc for process lifetime.
    pub fn install_transaction_hooks(self: &Arc<Self>) -> Result<()> {
        if self
            .hooks_installed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(err("vault-mev: transaction hooks are already installed"));
        }

        if let Err(error) = self.initialize_batch_queue() {
            self.hooks_installed.store(false, Ordering::Release);
            return Err(error);
        }

        if let Err(error) = install_transaction_with_accounts_hooks(self.transaction_hooks()) {
            self.hooks_installed.store(false, Ordering::Release);
            return Err(err(error));
        }

        info!("vault-mev: direct transaction hooks installed");
        Ok(())
    }

    fn transaction_hooks(self: &Arc<Self>) -> TransactionWithAccountsHooks {
        let service = Arc::clone(self);
        let notifier: TransactionWithAccountsNotifyFn = Box::new(move |batch| {
            service.notify_transaction_batch_direct(batch);
        });
        let service = Arc::clone(self);
        let should_notify: TransactionWithAccountsShouldNotifyFn =
            Box::new(move || service.transaction_notifications_ready());

        let service = Arc::clone(self);
        let filter_version: TransactionWithAccountsFilterVersionFn =
            Box::new(move || service.transaction_filter_version());

        let service = Arc::clone(self);
        let account_filter: TransactionWithAccountsAccountFilterFn =
            Box::new(move |filter_version, pubkey, account| {
                service.transaction_account_matches_subscription(filter_version, pubkey, account)
            });
        TransactionWithAccountsHooks {
            notifier,
            should_notify,
            filter_version,
            account_filter,
        }
    }

    fn apply_get_account_socket_config(
        self: &Arc<Self>,
        config: get_account_socket::GetAccountSocketConfig,
        api: ValidatorTxApi,
    ) -> Result<()> {
        let mut guard = self.get_account_socket.lock().unwrap();
        if let Some(server) = guard.take() {
            server.shutdown();
        }

        if !config.enabled {
            info!("vault-mev: get account socket disabled");
            return Ok(());
        }

        let socket_path = config.socket_path.clone();
        let server = get_account_socket::spawn(config, api, Arc::clone(self)).map_err(|e| {
            err(format!(
                "failed to start get account socket at {socket_path}: {e}"
            ))
        })?;
        *guard = Some(server);
        info!("vault-mev: get account socket enabled at {}", socket_path);
        Ok(())
    }

    fn apply_pending_get_account_socket_config(
        self: &Arc<Self>,
        api: ValidatorTxApi,
    ) -> Result<()> {
        let config = self
            .pending_get_account_socket_config
            .lock()
            .unwrap()
            .take();
        if let Some(config) = config {
            self.apply_get_account_socket_config(config, api)?;
        }
        Ok(())
    }

    fn stop_get_account_socket(&self) {
        if let Some(server) = self.get_account_socket.lock().unwrap().take() {
            server.shutdown();
        }
    }

    pub(crate) fn is_shutdown(&self) -> bool {
        self.exit.load(Ordering::Acquire)
    }

    /// Request an idempotent shutdown of every vault-owned background service.
    /// Direct transaction hooks are process-global, but become inert as soon as
    /// this flag is set.
    pub fn shutdown(&self) {
        if self.exit.swap(true, Ordering::AcqRel) {
            return;
        }
        self.stream_ready.store(false, Ordering::Release);
        self.stop_get_account_socket();
        self.simulation_results_sink.store(None);
        self.subscriptions.store(Arc::new(Subscriptions::default()));

        // A one-shot accept has no timeout. Connecting and sending one benign
        // message wakes it so the listener can observe `exit` and return.
        if let Some(name) = self.control_server_name.lock().unwrap().clone() {
            match IpcSender::<ControlMessage>::connect(name) {
                Ok(sender) => {
                    let _ = sender.send(ControlMessage::KeepAlive);
                }
                Err(error) => warn!("vault-mev: failed to wake control listener: {error}"),
            }
        }
        self.remove_control_path_if_written();
        info!("vault-mev: shutdown requested");
    }

    fn remove_control_path_if_written(&self) {
        if self.control_path_written.load(Ordering::Acquire) {
            let _ = std::fs::remove_file(&self.ipc_control_path);
        }
    }

    /// Join all service-owned worker threads. Call after `shutdown`.
    pub fn join(&self) -> thread::Result<()> {
        let handles = std::mem::take(&mut *self.worker_handles.lock().unwrap());
        let mut first_error = None;
        for handle in handles {
            if let Err(error) = handle.join() {
                first_error.get_or_insert(error);
            }
        }
        self.remove_control_path_if_written();
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn transaction_notifications_ready(&self) -> bool {
        // `stream_ready` is cleared synchronously on shutdown, stream replacement, and poison.
        // Keep this producer-facing gate to one atomic read; the callback is entered from replay
        // and leader production and must stay cheaper than any downstream work it suppresses.
        if !self.stream_ready.load(Ordering::Acquire) {
            return false;
        }
        let subscriptions = self.subscriptions.load();
        if subscriptions.updates_sender.is_none() {
            return false;
        }
        if subscriptions.exact_accounts.len == 0
            && subscriptions.pumpfun_hints.is_empty()
            && subscriptions.filter_data.owner_filters.is_empty()
        {
            return false;
        }

        self.relevant_batch_queue.get().is_some()
    }

    fn transaction_filter_version(&self) -> u64 {
        self.subscriptions.load().filter_version
    }

    fn filter_data_for_version(&self, version: u64) -> Option<Arc<SubscriptionFilters>> {
        if version == 0 {
            return Some(Arc::clone(&self.subscriptions.load().filter_data));
        }
        self.filter_snapshots.load().get(version)
    }

    fn transaction_account_matches_subscription(
        &self,
        filter_version: u64,
        pubkey: &Pubkey,
        account: &AccountSharedData,
    ) -> bool {
        let subscriptions = self.subscriptions.load();
        if subscriptions.exact_accounts.contains(pubkey)
            || matches_pumpfun_hint(&subscriptions.pumpfun_hints, account)
        {
            return true;
        }
        drop(subscriptions);
        self.filter_data_for_version(filter_version)
            .is_some_and(|filter_data| filter_data.matches_account_parts(pubkey, account))
    }

    fn observe_leader_slot(&self, slot: Slot, is_leader: bool) {
        if !is_leader {
            return;
        }

        let mut counted_leader_slots = self.counted_leader_slots.lock().unwrap();
        if counted_leader_slots.insert(slot) {
            LEADER_SLOTS_TOTAL.inc();
        }

        if counted_leader_slots.len() > (LEADER_SLOT_DEDUPE_WINDOW as usize * 2) {
            let min_slot_to_keep = slot.saturating_sub(LEADER_SLOT_DEDUPE_WINDOW);
            counted_leader_slots.retain(|seen_slot| *seen_slot >= min_slot_to_keep);
        }
    }

    /// Get the current validator identity from the API
    fn get_current_identity(&self) -> Option<[u8; 32]> {
        let api = self.tx_api.get()?;
        let mut identity = [0u8; 32];
        // SAFETY: `identity` is a 32-byte buffer that outlives the call.
        let res = unsafe { (api.get_validator_identity)(identity.as_mut_ptr()) };
        if res.status == SubmitTransactionStatus::Success {
            Some(identity)
        } else {
            None
        }
    }

    fn leader_refresh_in_backoff(&self) -> bool {
        self.leader_slots
            .lock()
            .unwrap()
            .last_failed_refresh
            .is_some_and(|failed_at| failed_at.elapsed() < LEADER_REFRESH_FAILURE_BACKOFF)
    }

    fn refresh_leader_slots(&self) -> Result<()> {
        // A missing tx-submit API is a startup-ordering precondition, not a
        // query failure: slot updates arrive before attach_tx_api runs, and
        // arming the backoff here would make attach's own refresh back off.
        if self.tx_api.get().is_none() {
            return Err(err("vault-mev: tx-submit API is not attached"));
        }
        if self.leader_refresh_in_backoff() {
            return Err(err(
                "vault-mev: leader slot refresh backing off after recent failure"
            ));
        }
        let result = self.refresh_leader_slots_inner();
        self.leader_slots.lock().unwrap().last_failed_refresh = if result.is_err() {
            Some(Instant::now())
        } else {
            None
        };
        result
    }

    fn refresh_leader_slots_inner(&self) -> Result<()> {
        let Some(api) = self.tx_api.get() else {
            return Err(err("vault-mev: tx-submit API is not attached"));
        };
        // The schedule or identity can change between the sizing and fill
        // calls. Retry a raced/truncated snapshot instead of caching a partial
        // schedule under the wrong identity.
        let (buf, res) = (0..3)
            .find_map(|attempt| {
                // SAFETY: a null output pointer with length 0 is the documented sizing query.
                let lengths = unsafe { (api.get_leader_slots)(ptr::null_mut(), 0) };
                if lengths.status != SubmitTransactionStatus::Success {
                    return Some(Err(err(format!(
                        "vault-mev: get_leader_slots sizing failed with status {:?}",
                        lengths.status
                    ))));
                }
                let total = lengths
                    .current_len
                    .checked_add(lengths.next_len)
                    .and_then(|len| usize::try_from(len).ok());
                let Some(total) = total else {
                    return Some(Err(err("vault-mev: leader slot count overflow")));
                };
                let mut buf = vec![0u64; total];
                // SAFETY: `buf` holds `buf.len()` writable `u64`s and outlives the call.
                let res = unsafe { (api.get_leader_slots)(buf.as_mut_ptr(), buf.len()) };
                if res.status != SubmitTransactionStatus::Success {
                    return Some(Err(err(format!(
                        "vault-mev: get_leader_slots fill failed with status {:?}",
                        res.status
                    ))));
                }
                let required = res
                    .current_len
                    .checked_add(res.next_len)
                    .and_then(|len| usize::try_from(len).ok());
                let Some(required) = required else {
                    return Some(Err(err("vault-mev: filled leader slot count overflow")));
                };
                if required <= buf.len() && res.written as usize == required {
                    Some(Ok((buf, res)))
                } else if attempt == 2 {
                    Some(Err(err(format!(
                        "vault-mev: leader schedule changed during query (capacity={}, \
                         required={}, written={})",
                        buf.len(),
                        required,
                        res.written
                    ))))
                } else {
                    None
                }
            })
            .expect("bounded leader-slot retry loop must return on its last iteration")?;

        let slots: HashSet<Slot> = buf.into_iter().take(res.written as usize).collect();
        let max_slot = slots.iter().max().cloned();
        let mut guard = self.leader_slots.lock().unwrap();
        guard.slots = slots;
        guard.current_epoch = res.current_epoch;
        guard.next_epoch = if res.next_len > 0 {
            Some(res.next_epoch)
        } else {
            None
        };
        guard.max_slot = max_slot;
        let now = Instant::now();
        guard.last_refresh = Some(now);
        guard.cached_identity = Some((Pubkey::new_from_array(res.identity), now));
        info!(
            "vault-mev: refreshed leader slots (current_len={}, next_len={}, identity={:?})",
            res.current_len,
            res.next_len,
            Pubkey::new_from_array(res.identity)
        );
        Ok(())
    }

    fn is_leader_slot(&self, slot: Slot) -> bool {
        // Check if we need to refresh the cache based on time/identity
        let (needs_time_based_refresh, identity_changed) = {
            let (last_refresh, cached_identity, cached_identity_last_checked) = {
                let g = self.leader_slots.lock().unwrap();
                (
                    g.last_refresh,
                    g.cached_identity.map(|(pubkey, _)| pubkey),
                    g.cached_identity.map(|(_, instant)| instant),
                )
            };

            match (last_refresh, cached_identity, cached_identity_last_checked) {
                // Cache never populated - need initial refresh
                (None, _, _) => (true, false),
                // More than CACHE_MAX_AGE since last refresh - force refresh
                (Some(last_refresh), _, _) if last_refresh.elapsed() > CACHE_MAX_AGE => {
                    info!(
                        "vault-mev: cache expired (age={:?}), forcing refresh",
                        last_refresh.elapsed()
                    );
                    (true, false)
                }
                // Check identity change every IDENTITY_CHECK_INTERVAL
                (_, Some(cached_identity), Some(cached_identity_last_checked))
                    if cached_identity_last_checked.elapsed() > IDENTITY_CHECK_INTERVAL =>
                {
                    // If more than 30 seconds have elapsed since we checked the identity, check if identity changed
                    if let Some(current_identity) = self.get_current_identity() {
                        let current_identity = Pubkey::new_from_array(current_identity);

                        if cached_identity != current_identity {
                            info!(
                                "vault-mev: identity changed (cached={:?}, current={:?}), forcing \
                                 refresh",
                                cached_identity, current_identity
                            );
                            (true, true)
                        } else {
                            self.leader_slots.lock().unwrap().cached_identity =
                                Some((cached_identity, Instant::now()));
                            (false, false)
                        }
                    } else {
                        error!("vault-mev: failed to get current identity for change check");
                        // Do not trust a schedule tied to an identity we can no
                        // longer verify. A schedule refresh also returns the
                        // identity atomically with its slots.
                        (true, true)
                    }
                }
                // No need to refresh
                (_, _, _) => (false, false),
            }
        };

        if needs_time_based_refresh {
            // Slot updates can arrive before attach_tx_api; without the API
            // there is nothing to refresh from and no schedule to trust yet.
            if self.tx_api.get().is_none() {
                return false;
            }
            // Skip both the query and the warn while backing off from a recent
            // failure; refresh_leader_slots would reject the attempt anyway.
            let refreshed = !self.leader_refresh_in_backoff()
                && match self.refresh_leader_slots() {
                    Ok(()) => true,
                    Err(error) => {
                        warn!(
                            "vault-mev: failed to refresh leader slots \
                             (identity_changed={identity_changed}): {error}"
                        );
                        false
                    }
                };
            // Only an identity-related trigger makes the cached schedule
            // untrustworthy (it may belong to the previous identity). For a
            // plain age expiry the cache still covers the current and next
            // epoch, so keep serving it rather than denying our own leader
            // slots on a transient query failure.
            if !refreshed && identity_changed {
                return false;
            }
        }

        // Now check the cache (which may have just been refreshed)
        let guard = self.leader_slots.lock().unwrap();

        // Check if slot is in our leader slots
        if guard.slots.contains(&slot) {
            return true;
        }

        // If cache has been populated (last_refresh is Some), trust it
        // This handles the case where validator has no leader slots at all
        if guard.last_refresh.is_some() {
            // If we have leader slots and this slot is within our cached range, we're not leader
            if let Some(max_slot) = guard.max_slot {
                if slot <= max_slot {
                    return false;
                }
                // Slot is beyond our cached max - need to refresh
                drop(guard);
                info!(
                    "vault-mev: slot {} beyond cached max_slot {}, refreshing cache",
                    slot, max_slot
                );
                let _ = self.refresh_leader_slots();
                let guard = self.leader_slots.lock().unwrap();
                return guard.slots.contains(&slot);
            } else {
                // No leader slots at all (max_slot is None) - we're definitely not leader
                return false;
            }
        }

        // Cache was never populated successfully - not leader
        false
    }

    fn reset_standing_for_alpenglow(&self, genesis_slot: Slot) {
        let notices = {
            let _handoff = self.standing_handoff.write().unwrap();
            self.standing_generation.fetch_add(1, Ordering::AcqRel);
            for (_, cancel) in self.held_submissions.lock().unwrap().values() {
                cancel.store(true, Ordering::Release);
            }
            let notices = self.standing.reset_for_handoff();
            self.latest_slot.store(genesis_slot, Ordering::Relaxed);
            self.leader_batch_seen_us.store(0, Ordering::Relaxed);
            notices
        };
        // Never perform IPC on replay's handoff thread. A disconnected or backpressured
        // client must not prevent Votor from starting.
        let initial = self.initial_standing_results.lock().unwrap();
        self.pending_handoff_notices
            .lock()
            .unwrap()
            .extend(notices.into_iter().map(|notice| {
                let ready = initial.get(&notice.request_id).cloned();
                (notice, ready)
            }));
        drop(initial);
        if let Some(wakeup) = self.standing_wakeup.get() {
            let _ = wakeup.try_send(StandingSignal::LockRetry);
        }
        info!("vault-mev: standing state reset for Alpenglow genesis slot {genesis_slot}");
    }

    fn process_slot_update(&self, update: QueuedSlotUpdate) {
        if update.generation != self.standing_generation.load(Ordering::Acquire) {
            return;
        }
        if let Some(event) = update.bank_event {
            if event.kind == BankEventKind::Rooted {
                self.rooted_bank_slot
                    .fetch_max(event.slot, Ordering::AcqRel);
                self.abandoned_banks
                    .lock()
                    .unwrap()
                    .retain(|_, slot| *slot >= event.slot.saturating_sub(128));
            }
            if event.kind == BankEventKind::Abandoned {
                let mut abandoned = self.abandoned_banks.lock().unwrap();
                abandoned.insert(event.bank_id, event.slot);
                self.enqueue_update(
                    event.slot,
                    self.is_leader_slot(event.slot),
                    MessageContent::Bank(event),
                );
                return;
            }
            if self
                .abandoned_banks
                .lock()
                .unwrap()
                .contains_key(&event.bank_id)
            {
                return;
            }
        }
        {
            let _handoff = self.standing_handoff.read().unwrap();
            if update.generation != self.standing_generation.load(Ordering::Acquire) {
                return;
            }
            if self.latest_slot.fetch_max(update.slot, Ordering::Relaxed) < update.slot {
                self.signal_standing_slot(update.slot);
            }
        }
        let is_leader = self.is_leader_slot(update.slot);
        self.observe_leader_slot(update.slot, is_leader);
        self.queue_standing_bank_open(&update, is_leader);

        let sender_name = self
            .subscriptions
            .load()
            .updates_sender
            .as_ref()
            .map(|(name, _)| name.clone());
        info!(
            "vault-mev: slot {} status updated to {:?} updates_sender = {:?}",
            update.slot,
            update.status,
            sender_name.as_deref()
        );

        if sender_name.is_some() {
            let blockhash = self
                .blockhash_history
                .lock()
                .unwrap()
                .select_for_slot(update.slot, update.parent);

            if let Some(mut event) = update.bank_event {
                event.recent_blockhash = blockhash;
                self.enqueue_update(update.slot, is_leader, MessageContent::Bank(event));
                return;
            }
            let slot_update = SlotUpdate {
                slot: update.slot,
                parent: update.parent,
                status: update.status,
                recent_blockhash: blockhash,
            };
            self.enqueue_update(update.slot, is_leader, MessageContent::Slot(slot_update));
        }
    }

    fn enqueue_update(&self, slot: Slot, is_leader: bool, content: MessageContent) {
        if !self.stream_ready.load(Ordering::Acquire) {
            return;
        }
        let subscriptions = self.subscriptions.load();
        let Some(session_id) = subscriptions.session_id else {
            return;
        };
        if subscriptions.updates_sender.is_none() || self.stream_poisoned.load(Ordering::Acquire) {
            return;
        }
        drop(subscriptions);
        let queue = if matches!(
            &content,
            MessageContent::TransactionWithAccounts(_)
                | MessageContent::Bank(_)
                | MessageContent::AccountsActivated(_)
        ) {
            self.outbound_transaction_queue.get()
        } else {
            self.outbound_queue.get()
        };
        let Some(queue) = queue else {
            self.poison_stream("outbound queue is not initialized");
            return;
        };
        if queue
            .try_send(OutboundEvent::Message {
                session_id,
                slot,
                is_leader,
                content,
            })
            .is_err()
        {
            self.poison_stream("outbound queue is full");
        }
    }

    #[inline]
    fn poison_stream(&self, reason: &str) {
        if !self.stream_poisoned.swap(true, Ordering::AcqRel) {
            // Stop replay/leader producers immediately. The outbound worker owns the eventual
            // session-scoped sink close and ring teardown.
            self.stream_ready.store(false, Ordering::Release);
            STREAM_POISON_TOTAL.with_label_values(&[reason]).inc();
            error!("vault-mev: stream poisoned; closing updates sink: {reason}");
        }
    }

    /// Poison only the session that produced delayed work. This is intentionally separate from
    /// the lock-free hot-path poison operation: activation and replay run off the validator's
    /// transaction path and may safely synchronize with stream replacement.
    fn poison_stream_for_session(&self, session_id: StreamSessionId, reason: &str) {
        let _stream_state_guard = self.stream_state_lock.lock().unwrap();
        if self.subscriptions.load().session_id != Some(session_id) {
            return;
        }
        self.poison_stream(reason);
    }

    /// Queue one completed-bank activation frame without ever relabeling it as a replacement
    /// session. The activation worker may wait for auxiliary capacity; transaction callbacks stay
    /// non-blocking and retain priority in the outbound worker.
    fn enqueue_activation_update(
        &self,
        session_id: StreamSessionId,
        slot: Slot,
        content: MessageContent,
    ) -> bool {
        let Some(queue) = self.outbound_queue.get() else {
            self.poison_stream_for_session(session_id, "outbound queue is not initialized");
            return false;
        };
        let mut event = OutboundEvent::Message {
            session_id,
            slot,
            is_leader: false,
            content,
        };
        loop {
            let current = self.subscriptions.load();
            if current.session_id != Some(session_id)
                || current.updates_sender.is_none()
                || !self.stream_ready.load(Ordering::Acquire)
                || self.stream_poisoned.load(Ordering::Acquire)
            {
                return false;
            }
            drop(current);
            match queue.send_timeout(event, ACTIVATION_ENQUEUE_POLL) {
                Ok(()) => return true,
                Err(SendTimeoutError::Timeout(returned)) => event = returned,
                Err(SendTimeoutError::Disconnected(_)) => {
                    self.poison_stream_for_session(
                        session_id,
                        "outbound activation queue is disconnected",
                    );
                    return false;
                }
            }
        }
    }

    fn send_simulate_tx_update(
        &self,
        session_id: StreamSessionId,
        request_id: u64,
        result: LeaderSimulateTransactionResult,
    ) {
        let LeaderSimulateTransactionResult {
            status,
            slot,
            is_leader: _,
            units_consumed,
            loaded_accounts_data_size,
            fee,
            err,
            logs,
            failure_provenance,
            post_accounts,
            timing_summary: _,
        } = result;
        let Some(sink) = self.simulation_results_sink.load_full() else {
            warn!(
                "vault-mev: dropping simulation result request_id={} status={} because simulation \
                 results sink is not connected",
                request_id,
                submit_transaction_status_name(status)
            );
            return;
        };
        if sink.session_id != session_id {
            warn!(
                "vault-mev: dropping stale-session simulation result request_id={} status={}",
                request_id,
                submit_transaction_status_name(status)
            );
            return;
        }

        let response = SimulationStreamMessage::Response {
            session_id,
            update: SimulateTxUpdate {
                request_id,
                status: submit_transaction_status_name(status).to_string(),
                slot,
                err,
                logs,
                units_consumed,
                loaded_accounts_data_size,
                fee,
                post_accounts: post_accounts
                    .into_iter()
                    .map(|(pubkey, account)| AccountInfo {
                        pubkey,
                        owner: *account.owner(),
                        lamports: account.lamports(),
                        data: account.data().to_vec(),
                    })
                    .collect(),
                failure_provenance: failure_provenance.map(|provenance| {
                    SimulationFailureProvenance {
                        instruction_index: provenance.instruction_index,
                        custom_error: provenance.custom_error,
                        failed_program_id: provenance.failed_program_id,
                        profit_guard_program_id: provenance.profit_guard_program_id,
                    }
                }),
            },
        };
        if let Err(send_error) = sink.sender.send(response) {
            warn!(
                "vault-mev: failed to send dedicated simulation result request_id={request_id}: \
                 {send_error}"
            );
            self.poison_stream_for_session(
                session_id,
                "dedicated simulation results stream send failed",
            );
        }
    }

    fn send_simulate_tx_error(
        &self,
        session_id: StreamSessionId,
        request_id: u64,
        status: SubmitTransactionStatus,
        err: impl Into<String>,
    ) {
        self.send_simulate_tx_update(
            session_id,
            request_id,
            LeaderSimulateTransactionResult {
                status,
                slot: 0,
                is_leader: false,
                units_consumed: 0,
                loaded_accounts_data_size: 0,
                fee: None,
                err: Some(err.into()),
                logs: Vec::new(),
                failure_provenance: None,
                post_accounts: Vec::new(),
                timing_summary: None,
            },
        );
    }

    // Requests admitted before a session replacement may finish afterwards;
    // simulation results are fenced to the session again when sent.
    fn transaction_session_is_active(&self, session_id: StreamSessionId) -> bool {
        let subscriptions = self.subscriptions.load();
        !self.exit.load(Ordering::Acquire)
            && !self.stream_poisoned.load(Ordering::Acquire)
            && subscriptions.session_id == Some(session_id)
            && subscriptions.updates_sender.is_some()
    }

    /// IPC submit receiver entry: admit the request for its session and hand it to the
    /// plugin-owned worker pool. Requests for a replaced session are dropped here, before
    /// they can reach the validator API; the client learns of the replacement from the stream.
    fn handle_submit_tx_request(&self, req: SubmitTxRequest) {
        if !self.transaction_session_is_active(req.session_id) {
            return;
        }
        if self.tx_api.get().is_none() {
            error!("vault-mev: tx-submit API not initialized");
            self.send_submit_tx_result(
                req.session_id,
                submit_error_result(
                    req.request_id,
                    SubmitTransactionStatus::NotInitialized,
                    "tx-submit API not initialized",
                ),
            );
            return;
        }
        TX_RECEIVED_TOTAL.inc();
        let Some(queue) = self.submit_queue.get() else {
            error!("vault-mev: submit workers are not running");
            self.send_submit_tx_result(
                req.session_id,
                submit_error_result(
                    req.request_id,
                    SubmitTransactionStatus::EnqueueFailed,
                    "submit workers are not running",
                ),
            );
            return;
        };
        if let Err(req) = queue.try_push(req.priority, req) {
            error!(
                "vault-mev: submit queue rejected request_id={}: queue full or closed",
                req.request_id
            );
            record_tx_result_status(SubmitTransactionStatus::EnqueueFailed);
            self.send_submit_tx_result(
                req.session_id,
                submit_error_result(
                    req.request_id,
                    SubmitTransactionStatus::EnqueueFailed,
                    "submit queue full or closed",
                ),
            );
        }
    }

    /// Worker-pool body: execute one admitted submission against the leader bank and stream
    /// the terminal outcome back. The session is re-checked because a replacement may have
    /// happened while the request waited in the queue; the result sink is fenced to the
    /// session again when sending.
    fn process_submit_request(&self, req: SubmitTxRequest) {
        if !self.transaction_session_is_active(req.session_id) {
            info!(
                "vault-mev: dropping queued submit request_id={} for a replaced session",
                req.request_id
            );
            return;
        }
        let Some(api) = self.tx_api.get() else {
            return;
        };
        let SubmitTxRequest {
            session_id,
            request_id,
            tx,
            simulate,
            threshold_bps,
            standing,
            priority,
            pay_profit_as_priority_fee,
        } = req;
        // Standing entries re-execute the same bytes, so keep them; a one-shot request hands
        // its buffer to the API as before.
        let standing = standing.filter(|_| !simulate);
        // A submission the registry can take gives up on contended locks early: registered,
        // it is retried on the lock holder's commit (and after a short delay, with
        // `VAULT_MEV_STANDING_LOCK_RETRY`), whereas sitting out the full window unregistered
        // lets every touch in that window go unheard.
        let lock_wait = standing
            .as_ref()
            .filter(|policy| {
                self.standing
                    .would_accept(policy, self.latest_slot.load(Ordering::Relaxed))
            })
            .map(|_| standing::standing_lock_wait());
        // Account conflicts can be retried after the queued bundle releases its locks.
        let bundle_conflict_fails_fast = lock_wait.is_some()
            && standing::bundle_conflict_fails_fast()
            && self.standing.bundle_release_wake();
        let tx = Arc::new(tx);
        // Reachable by `CancelStanding` while the API holds the submission for the leader bank.
        let cancel = Arc::new(AtomicBool::new(false));
        let generation = {
            let _handoff = self.standing_handoff.read().unwrap();
            self.held_submissions
                .lock()
                .unwrap()
                .insert(request_id, (session_id, Arc::clone(&cancel)));
            self.standing_generation.load(Ordering::Acquire)
        };
        let mut result = (api.submit_transaction_when_leader_detailed)(
            tx.as_ref().clone(),
            simulate,
            Some(Arc::clone(&cancel)),
            SubmitOptions {
                threshold_bps,
                lock_wait,
                priority,
                until_slot: standing.as_ref().map(|policy| policy.until_slot),
                bundle_conflict_fails_fast,
                pay_profit_as_priority_fee,
                ..SubmitOptions::default()
            },
        );
        self.held_submissions.lock().unwrap().remove(&request_id);
        record_tx_result_status(result.status);
        let initial_status = result.status;
        let untouched_lock_conflict = result.untouched_lock_conflict;
        // Cloned, not taken: the result message names them in its error text.
        let bundle_lock_blockers = result.bundle_lock_blockers.clone();
        let bank_lock_refusal = result.bank_lock_blockers.take().zip(result.bank_id);
        let cost_refund_watch = result.cost_refund_watch.take();
        // Publish a readiness fence with registration, then release the handoff guard
        // before sending IPC. Cancellation delivery waits for this initial result.
        let handoff = self.standing_handoff.read().unwrap();
        let initial_ready = Arc::new(AtomicBool::new(false));
        // A submission withdrawn during the hold never executed and must not stand.
        let standing = standing.filter(|_| initial_status != SubmitTransactionStatus::Cancelled);
        let mut message = submit_result_message(request_id, result);
        if let Some(policy) = standing {
            message.standing = self.register_standing(
                session_id,
                request_id,
                Arc::clone(&tx),
                threshold_bps,
                policy,
                initial_status,
                &message,
                untouched_lock_conflict,
                &bundle_lock_blockers,
                bank_lock_refusal.as_ref(),
                cost_refund_watch,
                generation,
                priority,
                pay_profit_as_priority_fee,
            );
        }
        let prepare = message.standing;
        if prepare {
            self.initial_standing_results
                .lock()
                .unwrap()
                .insert(request_id, Arc::clone(&initial_ready));
        }
        drop(handoff);
        self.send_submit_tx_result(session_id, message);
        initial_ready.store(true, Ordering::Release);
        self.initial_standing_results
            .lock()
            .unwrap()
            .remove(&request_id);
        if prepare {
            // After registration, so no touch is missed while it runs, and after the result is
            // sent, so the client does not wait on it: verified once here, every re-execution
            // skips deserialization and signature verification.
            match (api.prepare_transaction)(&tx) {
                Ok(prepared) => {
                    let _handoff = self.standing_handoff.read().unwrap();
                    if generation == self.standing_generation.load(Ordering::Acquire) {
                        self.standing.attach_prepared(request_id, prepared);
                        STANDING_PREPARED_TOTAL
                            .with_label_values(&["prepared"])
                            .inc();
                    }
                }
                Err(err) => {
                    STANDING_PREPARED_TOTAL.with_label_values(&["failed"]).inc();
                    warn!(
                        "vault-mev: standing request_id={} not prepared, re-executions verify \
                         every time: {}",
                        request_id, err
                    );
                }
            }
        }
    }

    /// Set the cancel token of a submission a worker is holding for the leader bank. Returns
    /// whether such a submission existed for this session.
    fn cancel_held_submission(&self, session_id: StreamSessionId, request_id: u64) -> bool {
        let held = self.held_submissions.lock().unwrap();
        match held.get(&request_id) {
            Some((owner, flag)) if *owner == session_id => {
                flag.store(true, Ordering::Release);
                STANDING_HELD_CANCELS_TOTAL.inc();
                true
            }
            _ => false,
        }
    }

    /// Keep a non-landing submission for re-execution on touch. Returns whether the entry is
    /// registered, which the initial result reports as `standing`.
    fn register_standing(
        &self,
        session_id: StreamSessionId,
        request_id: u64,
        tx: Arc<Vec<u8>>,
        threshold_bps: u16,
        policy: vault_mev_api::StandingPolicy,
        status: SubmitTransactionStatus,
        initial: &SubmitTxResult,
        untouched_lock_conflict: bool,
        bundle_lock_blockers: &[BundleLockBlocker],
        bank_lock_refusal: Option<&(Vec<BundleLockBlocker>, u64)>,
        cost_refund_watch: Option<solana_core::tx_submit_api::CostRefundWatch>,
        generation: u64,
        priority: u64,
        pay_profit_as_priority_fee: bool,
    ) -> bool {
        // Caller holds standing_handoff through registration and readiness-fence publication.
        if generation != self.standing_generation.load(Ordering::Acquire) {
            return false;
        }
        if status == SubmitTransactionStatus::Success {
            return false;
        }
        if !standing::status_is_retryable(status, initial.err.as_deref()) {
            STANDING_REGISTERED_TOTAL
                .with_label_values(&["terminal_initial"])
                .inc();
            return false;
        }
        let current_slot = self.latest_slot.load(Ordering::Relaxed).max(initial.slot);
        let until_slot = policy.until_slot;
        match self.standing.register_with_priority(
            session_id,
            request_id,
            tx,
            threshold_bps,
            policy,
            initial.signature.clone(),
            current_slot,
            priority,
            pay_profit_as_priority_fee,
            cost_refund_watch
                .clone()
                .filter(|_| standing::is_cost_limit_refusal(status, initial.err.as_deref())),
        ) {
            Ok(()) => {
                STANDING_REGISTERED_TOTAL
                    .with_label_values(&["registered"])
                    .inc();
                STANDING_ENTRIES.set(self.standing.len() as i64);
                let cost_refusal = standing::is_cost_limit_refusal(status, initial.err.as_deref());
                if cost_refusal {
                    STANDING_COST_LIMIT_REFUSALS_TOTAL.inc();
                }
                // Ended on a queued bundle's locks: run again once the locker releases them.
                let retry_scheduled = if status == SubmitTransactionStatus::AccountInUse
                    && self.standing.wait_for_bundle_release(
                        request_id,
                        bundle_lock_blockers,
                        Instant::now(),
                    ) {
                    STANDING_BUNDLE_RELEASE_TOTAL
                        .with_label_values(&["initial_wait"])
                        .inc();
                    if let Some(wakeup) = self.standing_wakeup.get() {
                        // A full queue means the executor is already awake.
                        let _ = wakeup.try_send(StandingSignal::BundleWait);
                    }
                    false
                } else if let Some((blockers, bank_id)) = bank_lock_refusal.filter(|_| {
                    status == SubmitTransactionStatus::AccountInUse
                        && self
                            .tx_api
                            .get()
                            .is_some_and(|api| (api.cost_refund_wakes_enabled)())
                }) && self.standing.wait_for_bank_release(
                    request_id,
                    *bank_id,
                    blockers,
                    Instant::now(),
                ) {
                    // Ended on the leader bank's own locks: run again once they release them.
                    STANDING_BANK_RELEASE_TOTAL
                        .with_label_values(&["initial_wait"])
                        .inc();
                    if let Some(wakeup) = self.standing_wakeup.get() {
                        // A full queue means the executor is already awake.
                        let _ = wakeup.try_send(StandingSignal::BankWait);
                    }
                    false
                } else if status == SubmitTransactionStatus::AccountInUse {
                    // With the bank-lock wake off, a refusal on the bank's own locks takes the
                    // timed holder retries: its holder may release without touching the entry.
                    let untouched = untouched_lock_conflict
                        || (bank_lock_refusal.is_some() && !self.standing.bank_release_wake());
                    self.standing
                        .schedule_lock_retry(request_id, Instant::now(), untouched)
                } else if cost_refusal {
                    // A watch was installed atomically with registration. The executor may
                    // already have advanced it: never reinstall that stale initial refusal.
                    cost_refund_watch.is_some()
                        || self.standing.schedule_cost_limit_retry(
                            request_id,
                            Instant::now(),
                            initial.slot.max(current_slot),
                            None,
                        )
                } else {
                    false
                };
                if retry_scheduled {
                    if let Some(wakeup) = self.standing_wakeup.get() {
                        // A full queue means the executor is already awake.
                        let _ = wakeup.try_send(StandingSignal::LockRetry);
                    }
                }
                true
            }
            Err(reason) => {
                STANDING_REGISTERED_TOTAL
                    .with_label_values(&["refused"])
                    .inc();
                warn!(
                    "vault-mev: standing refused request_id={} until_slot={} current_slot={}: {}",
                    request_id, until_slot, current_slot, reason
                );
                false
            }
        }
    }

    /// Notifier-side hook: match a leader-bank batch's writes (the early batch, in practice;
    /// see `standing::source_is_leader_bank_write`) against the standing watch set and wake
    /// the executor. Runs inside the direct callback budget, so it only
    /// reads the lock-free snapshot and queues ids; no execution happens here.
    fn observe_standing_touches(&self, batch: &TransactionWithAccountsBatch) {
        let generation = self.standing_generation.load(Ordering::Acquire);
        let _handoff = self.standing_handoff.read().unwrap();
        if generation != self.standing_generation.load(Ordering::Acquire) {
            return;
        }
        let at = Instant::now();
        if self.standing.is_empty() {
            return;
        }
        if !standing::source_is_leader_bank_write(batch.producer_source) {
            // Another validator's block: no touch, but the balances it leaves on watched vaults
            // are what the first touch of our window moves away from.
            let writes = self.standing.watched_writes(batch);
            if !writes.is_empty() {
                self.standing.observe_balances(&writes);
            }
            return;
        }
        // The leader bank is producing: the executor polls instead of sleeping on its channel.
        self.leader_batch_seen_us
            .store(process_micros(), Ordering::Relaxed);
        let touched = self.standing.touched_accounts(batch);
        if touched.is_empty() {
            return;
        }
        STANDING_TOUCHES_TOTAL.inc();
        self.latest_slot.fetch_max(batch.slot, Ordering::Relaxed);
        let outcome = self.standing.touch_observed(batch.slot, &touched, at);
        if outcome.filtered > 0 {
            STANDING_TOUCHES_FILTERED_TOTAL.inc_by(outcome.filtered as u64);
        }
        if outcome.queued == 0 {
            return;
        }
        if let Some(wakeup) = self.standing_wakeup.get() {
            // A full queue means the executor is already awake with work ahead of this signal.
            let _ = wakeup.try_send(StandingSignal::Touched);
        }
    }

    /// Queue the entries that watch `standing::BANK_OPEN_WATCH` for the leader bank about to
    /// open: when one of our leader banks freezes and the next slot is ours too (the executor
    /// then takes the job about 0.3 ms before the bank exists and the submission waits for it,
    /// `SubmitOptions::not_before_slot`), and when the first bank of a window is created (a
    /// later call for the same bank queues nothing). Runs on the slot-update worker.
    fn queue_standing_bank_open(&self, update: &QueuedSlotUpdate, is_leader: bool) {
        if self.standing.is_empty() {
            return;
        }
        let kind = update.bank_event.as_ref().map(|event| event.kind);
        let target = match (kind, &update.status) {
            (Some(BankEventKind::Frozen), _) | (None, SlotStatus::Processed)
                if is_leader && self.is_leader_slot(update.slot.saturating_add(1)) =>
            {
                update.slot.saturating_add(1)
            }
            (Some(BankEventKind::Created), _) if is_leader => update.slot,
            _ => return,
        };
        let generation = self.standing_generation.load(Ordering::Acquire);
        let queued = {
            let _handoff = self.standing_handoff.read().unwrap();
            if generation != self.standing_generation.load(Ordering::Acquire) {
                return;
            }
            self.standing.queue_bank_open(target, Instant::now())
        };
        if queued == 0 {
            return;
        }
        STANDING_BANK_OPEN_QUEUED_TOTAL.inc_by(queued as u64);
        // Poll rather than sleep: the job must be taken before the bank opens.
        self.leader_batch_seen_us
            .store(process_micros(), Ordering::Relaxed);
        if let Some(wakeup) = self.standing_wakeup.get() {
            let _ = wakeup.try_send(StandingSignal::Touched);
        }
        info!(
            "vault-mev: standing bank_open queued={} target_slot={} from_slot={} kind={:?}",
            queued, target, update.slot, kind
        );
    }

    fn signal_standing_slot(&self, _slot: Slot) {
        if self.standing.is_empty() {
            return;
        }
        if let Some(wakeup) = self.standing_wakeup.get() {
            let _ = wakeup.try_send(StandingSignal::Slot);
        }
    }

    fn flush_handoff_notices(&self) {
        let ready = {
            let mut pending = self.pending_handoff_notices.lock().unwrap();
            let mut ready = Vec::new();
            pending.retain(|(notice, fence)| {
                if fence
                    .as_ref()
                    .is_none_or(|fence| fence.load(Ordering::Acquire))
                {
                    ready.push(notice.clone());
                    false
                } else {
                    true
                }
            });
            ready
        };
        self.send_standing_notices(ready);
    }

    fn send_standing_notices(&self, notices: Vec<standing::StandingNotice>) {
        for notice in notices {
            STANDING_REMOVED_TOTAL
                .with_label_values(&[notice.removal.label()])
                .inc();
            self.send_submit_tx_result(notice.session_id, standing_notice_message(&notice));
        }
        STANDING_ENTRIES.set(self.standing.len() as i64);
    }

    fn requeue_standing_cost_refunds(&self) {
        let refund_requeue = {
            let _handoff = self.standing_handoff.read().unwrap();
            let now = Instant::now();
            let slot = self.latest_slot.load(Ordering::Relaxed);
            if self
                .tx_api
                .get()
                .is_some_and(|api| (api.cost_refund_wakes_enabled)())
            {
                self.standing
                    .requeue_cost_refunds(now, slot, |watch, threshold, until| {
                        watch.poll(threshold, until)
                    })
            } else {
                self.standing.disable_cost_refund_wakes(now, slot)
            }
        };
        for (event, count) in [
            ("checked", refund_requeue.checked),
            ("queued", refund_requeue.queued),
            ("insufficient", refund_requeue.insufficient),
            ("next_bank", refund_requeue.next_bank),
            ("bam_disabled", refund_requeue.bam_disabled),
        ] {
            if count > 0 {
                STANDING_COST_REFUND_TOTAL
                    .with_label_values(&[event])
                    .inc_by(count as u64);
            }
        }
    }

    /// Executor body: drain the registry's queue, one leader-bank execution at a time, and
    /// stream every outcome back on the result sink with its attempt number.
    fn run_standing_executor(&self, signals: &Receiver<StandingSignal>) {
        const IDLE_WAIT: Duration = Duration::from_millis(50);
        // While polling, expiry and lock retries still run at least this often.
        const POLL_HOUSEKEEPING: Duration = Duration::from_millis(1);
        // A re-execution gives up after spinning: the executor runs one execution at a time, and
        // a contended pool is touched again by its lock holder's commit.
        let lock_wait = standing::standing_execution_lock_wait();
        let lock_spin = standing::standing_lock_spin();
        let poll_window_us =
            u64::try_from(standing::standing_poll_window().as_micros()).unwrap_or(u64::MAX);
        // While entries wait for a bundle-lock release and the executor sleeps on its channel
        // (no leader batch for a poll window), it still checks the locker this often. The bundle
        // stage only runs in our leader slots, when the executor polls.
        const BUNDLE_RELEASE_IDLE_CHECK: Duration = Duration::from_millis(1);
        let bundle_release_wake = self.standing.bundle_release_wake();
        let bank_release_wake = self.standing.bank_release_wake();
        let bank_release_lock_wait = standing::standing_bank_release_lock_wait();
        info!(
            "vault-mev: standing executor started lock_wait_us={} initial_lock_wait_us={} \
             lock_spin_us={} lock_retry={} poll_window_us={} min_move_bps={} \
             bundle_release_wake={} bank_release_wake={} bank_release_lock_wait_us={}",
            lock_wait.as_micros(),
            standing::standing_lock_wait().as_micros(),
            lock_spin.as_micros(),
            standing::standing_lock_retry(),
            poll_window_us,
            standing::standing_min_move_bps(),
            bundle_release_wake,
            bank_release_wake,
            bank_release_lock_wait.as_micros()
        );
        // The bundle locker's release generation, from the API once it is attached.
        let mut release_watch: Option<BundleLockReleaseWatch> = None;
        // The (release generation, wait epoch) the waiting entries were last checked at: they
        // are checked again only when either moved, since a refusal found their accounts held.
        let mut bundle_checked: Option<(Option<u64>, u64)> = None;
        let bundle_marker = |watch: &Option<BundleLockReleaseWatch>| {
            (
                watch.as_ref().map(BundleLockReleaseWatch::generation),
                self.standing.bundle_wait_epoch(),
            )
        };
        // Entries waiting for a bank-lock release (see `BankReleasePoll`).
        let mut bank_poll = BankReleasePoll::default();
        let mut wait = IDLE_WAIT;
        let mut last_body = Instant::now();
        // Work is queued but the last body ran none of it (the per-slot execution budget is
        // spent): poll at the housekeeping cadence instead of re-running the body, and taking
        // the registry lock the notifier callback needs, on every iteration.
        let mut queue_stalled = false;
        while !self.exit.load(Ordering::Acquire) {
            // Poll while a leader bank is active and entries are registered.
            let polling = poll_window_us > 0 && !self.standing.is_empty() && {
                let seen = self.leader_batch_seen_us.load(Ordering::Relaxed);
                seen != 0 && process_micros().saturating_sub(seen) < poll_window_us
            };
            let signal = if polling {
                match signals.try_recv() {
                    Ok(signal) => Some(signal),
                    Err(crossbeam_channel::TryRecvError::Disconnected) => break,
                    Err(crossbeam_channel::TryRecvError::Empty) => {
                        let bundle_release_due = bundle_release_wake
                            && self.standing.bundle_waiting_hint() > 0
                            && bundle_checked != Some(bundle_marker(&release_watch));
                        if (self.standing.pending_hint() == 0 || queue_stalled)
                            && !bundle_release_due
                            && last_body.elapsed() < POLL_HOUSEKEEPING
                        {
                            // A bank-lock release needs a body pass only once it queued an
                            // entry: the check alone takes the registry lock once.
                            let bank_queued = match self.tx_api.get() {
                                Some(api) if bank_release_wake => bank_poll.poll(self, api),
                                _ => 0,
                            };
                            if bank_queued == 0 {
                                for _ in 0..STANDING_POLL_SPIN {
                                    std::hint::spin_loop();
                                }
                                continue;
                            }
                        }
                        None
                    }
                }
            } else {
                match signals.recv_timeout(wait) {
                    Ok(signal) => Some(signal),
                    Err(crossbeam_channel::RecvTimeoutError::Timeout) => None,
                    Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                }
            };
            last_body = Instant::now();
            wait = IDLE_WAIT;
            // Coalesce whatever else is queued: every signal drains the same registry queue.
            while let Ok(_more) = signals.try_recv() {}
            self.flush_handoff_notices();
            if self.standing.is_empty() {
                bank_poll.clear_waiter();
                continue;
            }
            // Signals only wake the executor. A queued pre-handoff signal must never
            // move the freshly reset clock back into the purged Tower slot range.
            let _ = signal;
            let expired = {
                let _handoff = self.standing_handoff.read().unwrap();
                self.standing
                    .expire(self.latest_slot.load(Ordering::Relaxed))
            };
            if !expired.is_empty() {
                self.send_standing_notices(expired);
            }
            self.requeue_standing_cost_refunds();
            let mut last_refund_check = Instant::now();
            let requeued = self.standing.requeue_lock_retries(Instant::now());
            if requeued > 0 {
                STANDING_LOCK_REQUEUES_TOTAL.inc_by(requeued as u64);
            }
            let Some(api) = self.tx_api.get() else {
                bank_poll.clear_waiter();
                continue;
            };
            if bundle_release_wake && self.standing.bundle_waiting_hint() > 0 {
                if release_watch.is_none() {
                    release_watch = (api.bundle_lock_release_watch)();
                }
                // Read before the locks: a release after this read moves the marker again.
                let marker = bundle_marker(&release_watch);
                if release_watch.is_none() || bundle_checked != Some(marker) {
                    bundle_checked = Some(marker);
                    let requeued = {
                        let _handoff = self.standing_handoff.read().unwrap();
                        self.standing.requeue_bundle_releases(
                            Instant::now(),
                            self.latest_slot.load(Ordering::Relaxed),
                            |blockers| (api.bundle_lock_blockers_held)(blockers),
                        )
                    };
                    if requeued.queued > 0 {
                        STANDING_BUNDLE_RELEASE_TOTAL
                            .with_label_values(&["queued"])
                            .inc_by(requeued.queued as u64);
                    }
                }
            }
            if bank_release_wake {
                bank_poll.poll(self, api);
            }
            let mut ran = 0usize;
            loop {
                if last_refund_check.elapsed() >= POLL_HOUSEKEEPING {
                    self.requeue_standing_cost_refunds();
                    last_refund_check = Instant::now();
                }
                let job = {
                    let _handoff = self.standing_handoff.read().unwrap();
                    self.standing.take_job_with_refund_policy(
                        self.latest_slot.load(Ordering::Relaxed),
                        (api.cost_refund_wakes_enabled)(),
                    )
                };
                let Some(job) = job else {
                    break;
                };
                if self.exit.load(Ordering::Acquire) {
                    break;
                }
                // Still waiting for a bundle-lock release and the locker still holds one of the
                // accounts: the attempt would certainly be refused. Put it back for the release.
                if let Some(blockers) = job.bundle_blockers.as_deref() {
                    if (api.bundle_lock_blockers_held)(blockers)
                        .iter()
                        .any(|held| *held)
                    {
                        STANDING_BUNDLE_RELEASE_TOTAL
                            .with_label_values(&["parked"])
                            .inc();
                        match self.standing.park_bundle_blocked(&job) {
                            standing::BundleParkOutcome::Parked => log::debug!(
                                "vault-mev: standing parked request_id={} queued_by={}: a queued \
                                 bundle still holds its accounts",
                                job.request_id,
                                job.queued_by.label()
                            ),
                            standing::BundleParkOutcome::Cancelled(notice) => {
                                self.send_standing_notices(vec![notice]);
                            }
                            standing::BundleParkOutcome::Gone => {}
                        }
                        continue;
                    }
                }
                // The same for a wait on the leader bank's own locks, except for work explicitly
                // targeting a future bank opening (the old refusing bank's locks do not apply to
                // the next slot). Empty blockers or unreadable locks do not hold the job back.
                if job.not_before_slot.is_none()
                    && let Some((bank_id, blockers)) = job.bank_blockers.as_ref()
                    && !blockers.is_empty()
                {
                    if (api.bank_lock_blockers_held)(*bank_id, blockers)
                        .is_some_and(|held| held.iter().any(|held| *held))
                    {
                        STANDING_BANK_RELEASE_TOTAL
                            .with_label_values(&["parked"])
                            .inc();
                        match self.standing.park_bundle_blocked(&job) {
                            standing::BundleParkOutcome::Parked => log::debug!(
                                "vault-mev: standing parked request_id={} queued_by={}: the \
                                 leader bank's locks still hold its accounts",
                                job.request_id,
                                job.queued_by.label()
                            ),
                            standing::BundleParkOutcome::Cancelled(notice) => {
                                self.send_standing_notices(vec![notice]);
                            }
                            standing::BundleParkOutcome::Gone => {}
                        }
                        continue;
                    }
                }
                if job.queued_by == standing::QueuedBy::BankRelease
                    && !(api.cost_refund_wakes_enabled)()
                {
                    bank_poll.clear_waiter();
                    let (parked, disabled) = {
                        let _handoff = self.standing_handoff.read().unwrap();
                        let parked = self.standing.park_bundle_blocked(&job);
                        let disabled = self.standing.disable_bank_release_wakes();
                        (parked, disabled)
                    };
                    if let standing::BundleParkOutcome::Cancelled(notice) = parked {
                        self.send_standing_notices(vec![notice]);
                    }
                    if disabled > 0 {
                        STANDING_BANK_RELEASE_TOTAL
                            .with_label_values(&["bam_disabled"])
                            .inc_by(disabled as u64);
                    }
                    continue;
                }
                ran += 1;
                let started = Instant::now();
                // A bank-lock release was seen a moment ago: one attempt, and if another batch
                // took the account since, wait for the next release instead of spinning.
                let job_lock_wait = if job.queued_by == standing::QueuedBy::BankRelease {
                    bank_release_lock_wait
                } else {
                    lock_wait
                };
                // A prepared entry skips deserialization and signature verification, retries its
                // locks without sleeping for `lock_spin`, and logs one line instead of ~15.
                let options = SubmitOptions {
                    threshold_bps: job.threshold_bps,
                    lock_wait: Some(job_lock_wait),
                    lock_spin: if job.prepared.is_some() {
                        lock_spin
                    } else {
                        Duration::ZERO
                    },
                    quiet: job.prepared.is_some(),
                    bundle_conflict_fails_fast: standing::bundle_conflict_fails_fast(),
                    priority: job.priority,
                    until_slot: Some(job.until_slot),
                    not_before_slot: job.not_before_slot,
                    pay_profit_as_priority_fee: job.pay_profit_as_priority_fee,
                };
                let (result, timing) = match job.prepared.as_deref() {
                    Some(prepared) => {
                        let (result, timing) = (api.submit_prepared_when_leader)(prepared, options);
                        (result, Some(timing))
                    }
                    None => (
                        (api.submit_transaction_when_leader_detailed)(
                            job.tx.as_ref().clone(),
                            false,
                            None,
                            options,
                        ),
                        None,
                    ),
                };
                record_tx_result_status(result.status);
                if standing::is_cost_limit_refusal(result.status, result.err.as_deref()) {
                    STANDING_COST_LIMIT_REFUSALS_TOTAL.inc();
                }
                STANDING_EXECUTIONS_TOTAL
                    .with_label_values(&[submit_transaction_status_name(result.status)])
                    .inc();
                if job.queued_by == standing::QueuedBy::BundleRelease {
                    STANDING_BUNDLE_RELEASE_EXECUTIONS_TOTAL
                        .with_label_values(&[submit_transaction_status_name(result.status)])
                        .inc();
                }
                if job.queued_by == standing::QueuedBy::BankRelease {
                    STANDING_BANK_RELEASE_EXECUTIONS_TOTAL
                        .with_label_values(&[submit_transaction_status_name(result.status)])
                        .inc();
                }
                let slot_now = self.latest_slot.load(Ordering::Relaxed).max(result.slot);
                let completion = self.standing.complete_job_with_wake_policy(
                    &job,
                    &result,
                    slot_now,
                    Instant::now(),
                    (api.cost_refund_wakes_enabled)(),
                );
                if let Some(removal) = completion.removal {
                    STANDING_REMOVED_TOTAL
                        .with_label_values(&[removal.label()])
                        .inc();
                }
                STANDING_ENTRIES.set(self.standing.len() as i64);
                record_standing_timing(&job, started, timing);
                let mut message = submit_result_message(job.request_id, result);
                message.attempt = completion.attempt;
                message.standing = completion.standing;
                self.send_submit_tx_result(job.session_id, message);
            }
            if let Some(exhausted) = self.standing.take_budget_exhaustion() {
                STANDING_BUDGET_EXHAUSTED_TOTAL.inc();
                warn!(
                    "vault-mev: standing per-slot execution budget exhausted slot={} \
                     executions={} pending={}",
                    exhausted.slot,
                    standing::STANDING_MAX_EXECUTIONS_PER_SLOT,
                    exhausted.pending
                );
            }
            if self.standing.bank_waiting_hint() == 0 {
                bank_poll.clear_waiter();
            }
            queue_stalled = ran == 0 && self.standing.pending_hint() > 0;
            // Sleep no longer than the earliest lock retry: those need no touch to run.
            if let Some(due_in) = self.standing.next_lock_retry_in(Instant::now()) {
                wait = due_in.min(IDLE_WAIT);
            }
            if bundle_release_wake && self.standing.bundle_waiting_hint() > 0 {
                wait = wait.min(BUNDLE_RELEASE_IDLE_CHECK);
            }
            if bank_release_wake
                && (api.cost_refund_wakes_enabled)()
                && self.standing.bank_waiting_hint() > 0
            {
                wait = wait.min(BUNDLE_RELEASE_IDLE_CHECK);
            }
        }
    }

    fn send_submit_tx_result(&self, session_id: StreamSessionId, result: SubmitTxResult) {
        let Some(sink) = self.simulation_results_sink.load_full() else {
            warn!(
                "vault-mev: dropping submit result request_id={} status={} because the results \
                 sink is not connected",
                result.request_id, result.status
            );
            return;
        };
        if sink.session_id != session_id {
            warn!(
                "vault-mev: dropping stale-session submit result request_id={} status={}",
                result.request_id, result.status
            );
            return;
        }
        let request_id = result.request_id;
        if let Err(send_error) = sink
            .sender
            .send(SimulationStreamMessage::SubmitResult { session_id, result })
        {
            warn!("vault-mev: failed to send submit result request_id={request_id}: {send_error}");
            self.poison_stream_for_session(session_id, "submit result stream send failed");
        }
    }

    fn handle_simulate_tx_request(
        &self,
        session: &mut ValidatorSimulationSession,
        req: SimulateTxRequest,
    ) {
        if !self.transaction_session_is_active(req.session_id) {
            return;
        }
        let Some(api) = self.tx_api.get() else {
            error!("vault-mev: tx-submit API not initialized");
            self.send_simulate_tx_error(
                req.session_id,
                req.request_id,
                SubmitTransactionStatus::NotInitialized,
                "tx-submit API not initialized",
            );
            return;
        };

        let handler_started = Instant::now();
        let mut res: LeaderSimulateTransactionResult = (api.simulate_transaction_when_leader)(
            session,
            req.tx,
            req.sig_verify,
            req.replace_recent_blockhash,
            matches!(req.result_mode, SimulationResultMode::FullLogs),
            req.post_accounts,
        );
        let handler_us = handler_started.elapsed().as_micros();
        // Respond first, log second: the client's round trip is waiting on this write, and
        // the timing line is a synchronous logger write shared with the E2E firehose.
        let timing_summary = res.timing_summary.take();
        let send_started = Instant::now();
        self.send_simulate_tx_update(req.session_id, req.request_id, res);
        let send_us = send_started.elapsed().as_micros();
        if let Some(summary) = timing_summary {
            info!("{summary}");
        }
        if simulate_roundtrip_sampled() {
            info!(
                "tx-submit simulate roundtrip request_id={} handler_us={} send_us={}",
                req.request_id, handler_us, send_us
            );
        }
    }

    // `VAULT_MEV_SIM_RT_SAMPLE` (default 100, 0 = off): one validator-side round-trip line per N
    // simulation requests, to be read against the client's `VAULT_MEV_SIM_CLIENT` wait phase.

    fn install_open_stream(
        &self,
        session_id: StreamSessionId,
        name: String,
        sender: IpcSender<Arc<Vec<u8>>>,
        simulation_results_sender: IpcSender<SimulationStreamMessage>,
        filters: Vec<AccountFilter>,
        accounts: Vec<Pubkey>,
        pumpfun_hints: Vec<Pubkey>,
    ) {
        let Some(transaction_channels) = self.transaction_channels.get().cloned() else {
            self.poison_stream("transaction IPC workers are not running");
            return;
        };
        let _stream_state_guard = self.stream_state_lock.lock().unwrap();
        let account_count = accounts.len();
        let filter_count = filters.len();
        self.stream_ready.store(false, Ordering::Release);
        let new_filter_data = Arc::new(SubscriptionFilters::from_raw(filters));
        let next_filter_registry = self
            .filter_snapshots
            .load()
            .next_with(Arc::clone(&new_filter_data));
        let filter_version = next_filter_registry.current_version;
        self.filter_snapshots.store(Arc::new(next_filter_registry));
        let exact_accounts = Arc::new(ShardedAccountSet::from_accounts(accounts.clone()));
        let pumpfun_hints = Arc::new(pumpfun_hints.into_iter().collect());
        let membership_generation = 1;
        self.account_add_generations.lock().unwrap().clear();
        self.account_add_generations
            .lock()
            .unwrap()
            .extend(accounts.iter().copied().map(|account| (account, 1)));
        self.stream_poisoned.store(false, Ordering::Release);
        MESSAGES_SENT_SINCE_KEEPALIVE.store(0, Ordering::Relaxed);
        let dropped_standing = self.standing.clear();
        if dropped_standing > 0 {
            info!(
                "vault-mev: dropped {dropped_standing} standing submission(s) of the previous \
                 session"
            );
        }
        STANDING_ENTRIES.set(0);
        *self.outbound_state.lock().unwrap() = OutboundState {
            session_id: Some(session_id),
            next_sequence: 1,
            ring: VecDeque::new(),
            ring_bytes: 0,
        };
        self.subscriptions.store(Arc::new(Subscriptions {
            filter_data: Arc::clone(&new_filter_data),
            filter_version,
            exact_accounts,
            membership_generation,
            pumpfun_hints,
            pumpfun_hint_generation: 1,
            session_id: Some(session_id),
            updates_sender: Some((name, sender)),
        }));
        let simulation_results_sink = Arc::new(SimulationResultsSink {
            session_id,
            sender: simulation_results_sender,
        });
        if let Err(send_error) =
            simulation_results_sink
                .sender
                .send(SimulationStreamMessage::Opened {
                    protocol_version: STREAM_PROTOCOL_VERSION,
                    session_id,
                    transaction_channels,
                })
        {
            self.poison_stream(&format!(
                "failed to open simulation results stream: {send_error}"
            ));
            return;
        }
        self.simulation_results_sink
            .store(Some(simulation_results_sink));
        let stream_opened = OutboundEvent::Message {
            session_id,
            slot: 0,
            is_leader: false,
            content: MessageContent::StreamOpened(StreamOpenedUpdate {
                protocol_version: STREAM_PROTOCOL_VERSION,
                membership_generation,
                filter_generation: filter_version,
                pumpfun_hint_generation: 1,
            }),
        };
        if self
            .outbound_transaction_queue
            .get()
            .is_none_or(|queue| queue.try_send(stream_opened).is_err())
        {
            self.poison_stream("failed to queue mandatory StreamOpened frame");
            return;
        }
        if account_count > INITIAL_SUBSCRIPTION_ACCOUNTS_MAX {
            self.poison_stream("initial subscription exceeds bounded activation limit");
            return;
        }
        if !accounts.is_empty() {
            let activation = PendingActivation {
                session_id,
                request_id: 0,
                membership_generation,
                accounts,
                queued_at: Instant::now(),
                attempt_started_at: None,
            };
            if self
                .activation_queue
                .get()
                .is_none_or(|queue| queue.try_send(ActivationEvent::Add(activation)).is_err())
            {
                self.poison_stream("failed to queue initial subscription activation");
                return;
            }
        }
        self.stream_ready.store(true, Ordering::Release);
        if self.subscriptions.load().session_id != Some(session_id) {
            // The outbound worker can observe a broken sink immediately. Do not resurrect
            // readiness if it closed this session while the control thread published frame one.
            self.stream_ready.store(false, Ordering::Release);
            return;
        }
        info!(
            "vault-mev: stream opened (accounts={}, filters={})",
            account_count, filter_count
        );
    }

    fn handle_control_message(&self, msg: ControlMessage) {
        match msg {
            ControlMessage::OpenStream {
                protocol_version,
                session_id,
                config: cfg,
                pumpfun_hints,
                simulation_results_sink,
            } => {
                if let Err(version_error) = validate_protocol_version(protocol_version) {
                    error!(
                        "vault-mev: rejected stream protocol version: {}",
                        version_error
                    );
                    return;
                }
                let vault_mev_api::SubscriptionConfig {
                    filters,
                    accounts,
                    updates_sink,
                } = cfg;
                let Some(name) = updates_sink else {
                    error!("vault-mev: OpenStream requires an updates sink");
                    return;
                };
                let sender = match IpcSender::<Arc<Vec<u8>>>::connect(name.clone()) {
                    Ok(sender) => sender,
                    Err(connect_error) => {
                        error!("vault-mev: failed to connect updates sink: {connect_error:?}");
                        return;
                    }
                };
                let simulation_results_sender =
                    match IpcSender::<SimulationStreamMessage>::connect(simulation_results_sink) {
                        Ok(sender) => sender,
                        Err(connect_error) => {
                            error!(
                                "vault-mev: failed to connect simulation results sink: \
                                 {connect_error:?}"
                            );
                            return;
                        }
                    };
                self.install_open_stream(
                    session_id,
                    name,
                    sender,
                    simulation_results_sender,
                    filters,
                    accounts,
                    pumpfun_hints,
                );
            }
            ControlMessage::SubscribeAccounts {
                session_id,
                request_id,
                accounts,
            } => {
                let _stream_state_guard = self.stream_state_lock.lock().unwrap();
                let current = self.subscriptions.load_full();
                if current.session_id != Some(session_id) {
                    return;
                }
                if accounts.len() > self.snapshot_new_subscribed_accounts_max {
                    self.poison_stream("incremental subscription batch exceeds configured limit");
                    return;
                }
                STREAM_ADDITION_ACCOUNTS.observe(accounts.len() as f64);
                let activation_accounts = accounts.clone();
                let (next_accounts, added) = current.exact_accounts.add(accounts);
                let generation = if added.is_empty() {
                    current.membership_generation
                } else {
                    current.membership_generation.saturating_add(1)
                };
                if !added.is_empty() {
                    self.account_add_generations
                        .lock()
                        .unwrap()
                        .extend(added.iter().copied().map(|account| (account, generation)));
                }
                self.subscriptions.store(Arc::new(Subscriptions {
                    filter_data: Arc::clone(&current.filter_data),
                    filter_version: current.filter_version,
                    exact_accounts: Arc::new(next_accounts),
                    membership_generation: generation,
                    pumpfun_hints: Arc::clone(&current.pumpfun_hints),
                    pumpfun_hint_generation: current.pumpfun_hint_generation,
                    session_id: current.session_id,
                    updates_sender: current.updates_sender.clone(),
                }));
                let activation = PendingActivation {
                    session_id,
                    request_id,
                    membership_generation: generation,
                    accounts: activation_accounts,
                    queued_at: Instant::now(),
                    attempt_started_at: None,
                };
                if self
                    .activation_queue
                    .get()
                    .is_none_or(|queue| queue.try_send(ActivationEvent::Add(activation)).is_err())
                {
                    self.poison_stream("failed to queue subscription activation");
                }
            }
            ControlMessage::CompactAccounts {
                session_id,
                request_id,
                base_membership_generation,
                retain,
            } => {
                let _stream_state_guard = self.stream_state_lock.lock().unwrap();
                let current = self.subscriptions.load_full();
                if current.session_id != Some(session_id) {
                    return;
                }
                let add_generations = self.account_add_generations.lock().unwrap();
                let retained =
                    compact_membership(retain, &add_generations, base_membership_generation);
                drop(add_generations);
                let generation = current.membership_generation.saturating_add(1);
                let exact_accounts = Arc::new(ShardedAccountSet::from_accounts(retained.clone()));
                STREAM_COMPACTION_ACCOUNTS.observe(retained.len() as f64);
                self.account_add_generations
                    .lock()
                    .unwrap()
                    .retain(|account, _| retained.contains(account));
                self.subscriptions.store(Arc::new(Subscriptions {
                    filter_data: Arc::clone(&current.filter_data),
                    filter_version: current.filter_version,
                    exact_accounts,
                    membership_generation: generation,
                    pumpfun_hints: Arc::clone(&current.pumpfun_hints),
                    pumpfun_hint_generation: current.pumpfun_hint_generation,
                    session_id: current.session_id,
                    updates_sender: current.updates_sender.clone(),
                }));
                self.enqueue_update(
                    0,
                    false,
                    MessageContent::AccountsCompacted(AccountsCompactedUpdate {
                        request_id,
                        membership_generation: generation,
                        physical_account_count: retained.len(),
                    }),
                );
            }
            ControlMessage::SetFilters {
                session_id,
                request_id,
                filters,
            } => {
                let _stream_state_guard = self.stream_state_lock.lock().unwrap();
                let current = self.subscriptions.load_full();
                if current.session_id != Some(session_id) {
                    return;
                }
                let filter_data = Arc::new(SubscriptionFilters::from_raw(filters));
                let registry = self
                    .filter_snapshots
                    .load()
                    .next_with(Arc::clone(&filter_data));
                let generation = registry.current_version;
                self.filter_snapshots.store(Arc::new(registry));
                self.subscriptions.store(Arc::new(Subscriptions {
                    filter_data,
                    filter_version: generation,
                    exact_accounts: Arc::clone(&current.exact_accounts),
                    membership_generation: current.membership_generation,
                    pumpfun_hints: Arc::clone(&current.pumpfun_hints),
                    pumpfun_hint_generation: current.pumpfun_hint_generation,
                    session_id: current.session_id,
                    updates_sender: current.updates_sender.clone(),
                }));
                self.enqueue_update(
                    0,
                    false,
                    MessageContent::ControlApplied(ControlAppliedUpdate {
                        request_id,
                        kind: AppliedControlKind::Filters,
                        generation,
                    }),
                );
            }
            ControlMessage::SetPumpfunHints {
                session_id,
                request_id,
                bonding_curves,
            } => {
                let _stream_state_guard = self.stream_state_lock.lock().unwrap();
                let current = self.subscriptions.load_full();
                if current.session_id != Some(session_id) {
                    return;
                }
                let generation = current.pumpfun_hint_generation.saturating_add(1);
                self.subscriptions.store(Arc::new(Subscriptions {
                    filter_data: Arc::clone(&current.filter_data),
                    filter_version: current.filter_version,
                    exact_accounts: Arc::clone(&current.exact_accounts),
                    membership_generation: current.membership_generation,
                    pumpfun_hints: Arc::new(bonding_curves.into_iter().collect()),
                    pumpfun_hint_generation: generation,
                    session_id: current.session_id,
                    updates_sender: current.updates_sender.clone(),
                }));
                self.enqueue_update(
                    0,
                    false,
                    MessageContent::ControlApplied(ControlAppliedUpdate {
                        request_id,
                        kind: AppliedControlKind::PumpfunHints,
                        generation,
                    }),
                );
            }
            ControlMessage::ReplayFrom {
                session_id,
                sequence,
            } => {
                if self.subscriptions.load().session_id != Some(session_id) {
                    return;
                }
                if self.outbound_transaction_queue.get().is_none_or(|queue| {
                    queue
                        .try_send(OutboundEvent::ReplayFrom {
                            session_id,
                            sequence,
                        })
                        .is_err()
                }) {
                    self.poison_stream_for_session(session_id, "failed to queue replay request");
                }
            }
            ControlMessage::CancelStanding {
                session_id,
                request_id,
            } => {
                if let Some(notice) = self.standing.cancel(session_id, request_id) {
                    self.send_standing_notices(vec![notice]);
                } else if self.cancel_held_submission(session_id, request_id) {
                    info!(
                        "vault-mev: cancel for request_id={} reached it while held for the leader \
                         bank",
                        request_id
                    );
                }
            }
            ControlMessage::KeepAlive => {
                info!(
                    "vault-mev: received keepalive BEFORE, messages_sent_since_keepalive={}",
                    MESSAGES_SENT_SINCE_KEEPALIVE.load(std::sync::atomic::Ordering::Relaxed)
                );
                MESSAGES_SENT_SINCE_KEEPALIVE.store(0, std::sync::atomic::Ordering::Relaxed);

                info!(
                    "vault-mev: received keepalive AFTER, messages_sent_since_keepalive={}",
                    MESSAGES_SENT_SINCE_KEEPALIVE.load(std::sync::atomic::Ordering::Relaxed)
                );
            }
        }
    }

    fn read_completed_bank_accounts(
        &self,
        slot: Slot,
        keys: &[Pubkey],
    ) -> std::result::Result<(Vec<AccountInfo>, Vec<Pubkey>, u64), String> {
        let Some(api) = self.tx_api.get() else {
            return Err("tx API is not attached".to_string());
        };
        let key_bytes: Vec<[u8; 32]> = keys.iter().map(Pubkey::to_bytes).collect();
        let mut context = SnapshotReadContext {
            keys: keys.to_vec(),
            accounts: vec![None; key_bytes.len()],
            error: None,
        };
        // SAFETY: `key_bytes` is readable for the call and `context` outlives it; the
        // callback only dereferences the context pointer it is handed back.
        let result = unsafe {
            (api.get_completed_bank_accounts)(
                slot,
                key_bytes.as_ptr().cast::<u8>(),
                key_bytes.len(),
                Some(snapshot_working_bank_callback),
                (&mut context as *mut SnapshotReadContext).cast::<c_void>(),
            )
        };
        match result.status {
            WorkingBankAccountsStatus::Success => {}
            WorkingBankAccountsStatus::NotInitialized => {
                return Err("completed bank account API is not initialized".into());
            }
            WorkingBankAccountsStatus::InvalidArgument => {
                return Err("completed bank account API rejected arguments".into());
            }
            WorkingBankAccountsStatus::BankUnavailable => {
                return Err(format!("completed bank {slot} is unavailable"));
            }
            WorkingBankAccountsStatus::BankNotComplete => {
                return Err(format!("bank {slot} is not complete"));
            }
        }
        if let Some(error) = context.error {
            return Err(error);
        }
        let mut accounts = Vec::new();
        let mut missing = Vec::new();
        for (key, account) in keys.iter().copied().zip(context.accounts) {
            match account {
                Some(account) => accounts.push(account),
                None => missing.push(key),
            }
        }
        Ok((accounts, missing, result.bank_id))
    }

    fn spawn_outbound_worker(self: &Arc<Self>) -> Result<()> {
        if self.outbound_queue.get().is_some() || self.outbound_transaction_queue.get().is_some() {
            return Err(err("outbound IPC worker already started"));
        }
        let (transaction_sender, transaction_receiver) = bounded(OUTBOUND_QUEUE_CAPACITY);
        let (sender, receiver) = bounded(OUTBOUND_AUX_QUEUE_CAPACITY);
        self.outbound_transaction_queue
            .set(transaction_sender)
            .map_err(|_| err("outbound IPC worker already started"))?;
        self.outbound_queue
            .set(sender)
            .map_err(|_| err("outbound IPC worker already started"))?;
        let service = Arc::clone(self);
        let handle = thread::Builder::new()
            .name("vault-mev-ipc-outbound".into())
            .spawn(move || {
                let mut transaction_burst = 0usize;
                while !service.exit.load(Ordering::Acquire) {
                    // Capture the session before observing poison. A replacement stream clears
                    // the poison flag while holding `stream_state_lock`; if this worker is already
                    // waiting for that lock, the captured session prevents stale poison from
                    // closing the replacement.
                    let observed_session = service.subscriptions.load().session_id;
                    if service.stream_poisoned.load(Ordering::Acquire) {
                        if let Some(session_id) = observed_session {
                            service.close_updates_stream_for_session(
                                Some(session_id),
                                "stream poisoned",
                            );
                        }
                    }
                    // Sequence 1 is a hard session barrier. While it is pending, drain only the
                    // transaction queue that contains StreamOpened; auxiliary frames may already
                    // be available from slot workers but must never become the first frame.
                    if service.outbound_waiting_for_stream_open() {
                        match transaction_receiver.recv_timeout(Duration::from_millis(10)) {
                            Ok(event) => service.process_outbound_event(event),
                            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
                            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                        }
                        transaction_burst = 0;
                        continue;
                    }
                    if transaction_burst >= OUTBOUND_TRANSACTION_BURST {
                        match receiver.try_recv() {
                            Ok(event) => {
                                service.process_outbound_event(event);
                                transaction_burst = 0;
                                continue;
                            }
                            Err(TryRecvError::Empty) => transaction_burst = 0,
                            Err(TryRecvError::Disconnected) => break,
                        }
                    }
                    crossbeam_channel::select_biased! {
                        recv(transaction_receiver) -> event => match event {
                            Ok(event) => {
                                let current_session = service.outbound_event_is_current(&event);
                                service.process_outbound_event(event);
                                transaction_burst = if current_session {
                                    transaction_burst.saturating_add(1)
                                } else {
                                    0
                                };
                            },
                            Err(_) => break,
                        },
                        recv(receiver) -> event => match event {
                            Ok(event) => {
                                service.process_outbound_event(event);
                                transaction_burst = 0;
                            },
                            Err(_) => break,
                        },
                        default(Duration::from_millis(10)) => {},
                    }
                }
                info!("vault-mev: outbound IPC worker exiting");
            })
            .map_err(|e| err(format!("spawn outbound IPC worker failed: {e}")))?;
        self.worker_handles.lock().unwrap().push(handle);
        Ok(())
    }

    fn outbound_waiting_for_stream_open(&self) -> bool {
        let state = self.outbound_state.lock().unwrap();
        state.session_id.is_some() && state.next_sequence == 1
    }

    fn outbound_event_is_current(&self, event: &OutboundEvent) -> bool {
        self.subscriptions.load().session_id == Some(Self::outbound_event_session(event))
    }

    fn outbound_event_session(event: &OutboundEvent) -> StreamSessionId {
        match event {
            OutboundEvent::Message { session_id, .. }
            | OutboundEvent::ReplayFrom { session_id, .. } => *session_id,
        }
    }

    fn spawn_activation_worker(self: &Arc<Self>) -> Result<()> {
        if self.activation_queue.get().is_some() {
            return Err(err("subscription activation worker already started"));
        }
        let (sender, receiver) = bounded(ACTIVATION_QUEUE_CAPACITY);
        self.activation_queue
            .set(sender)
            .map_err(|_| err("subscription activation worker already started"))?;
        let service = Arc::clone(self);
        let handle = thread::Builder::new()
            .name("vault-mev-activation".into())
            .spawn(move || {
                let mut pending = VecDeque::<PendingActivation>::new();
                while !service.exit.load(Ordering::Acquire) {
                    match receiver.recv_timeout(Duration::from_millis(100)) {
                        Ok(ActivationEvent::Add(activation)) => {
                            if service.subscriptions.load().session_id
                                == Some(activation.session_id)
                            {
                                pending.push_back(activation);
                            }
                        }
                        Ok(ActivationEvent::BankProcessed {
                            session_id,
                            membership_generation,
                            slot,
                        }) => {
                            let current_session = service.subscriptions.load().session_id;
                            if current_session != Some(session_id) {
                                continue;
                            }
                            pending.retain(|activation| {
                                current_session == Some(activation.session_id)
                            });
                            let mut retry = VecDeque::new();
                            while let Some(mut activation) = pending.pop_front() {
                                if service.subscriptions.load().session_id
                                    != Some(activation.session_id)
                                {
                                    continue;
                                }
                                // A processed-bank callback can begin before an exact-account
                                // addition and enqueue after it. Only activate membership that was
                                // already published when this callback captured its subscription
                                // snapshot; a later processed bank will cover newer additions.
                                if activation.membership_generation > membership_generation {
                                    retry.push_back(activation);
                                    continue;
                                }
                                // `from_config` publishes the control socket before the validator
                                // transaction API is attached. Keep startup fail-closed without
                                // repeatedly poisoning a stream that cannot read a bank yet.
                                if service.tx_api.get().is_none() {
                                    retry.push_back(activation);
                                    continue;
                                }
                                let now = Instant::now();
                                activation.attempt_started_at.get_or_insert(now);
                                if activation_has_expired(&activation, now) {
                                    service.poison_stream_for_session(
                                        activation.session_id,
                                        "subscription activation timed out",
                                    );
                                    retry.clear();
                                    break;
                                }
                                if let Err(read_error) =
                                    service.emit_completed_activation(slot, &activation)
                                {
                                    log::debug!(
                                        "vault-mev: activation read deferred request_id={} \
                                         slot={}: {}",
                                        activation.request_id,
                                        slot,
                                        read_error,
                                    );
                                    retry.push_back(activation);
                                }
                            }
                            pending = retry;
                        }
                        Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                            let now = Instant::now();
                            let current_session = service.subscriptions.load().session_id;
                            pending.retain(|activation| {
                                current_session == Some(activation.session_id)
                            });
                            let expired_session = pending.iter().find_map(|activation| {
                                activation_has_expired(activation, now)
                                    .then_some(activation.session_id)
                            });
                            if let Some(session_id) = expired_session {
                                pending.clear();
                                service.poison_stream_for_session(
                                    session_id,
                                    "subscription activation timed out",
                                );
                            }
                        }
                        Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                    }
                }
                info!("vault-mev: subscription activation worker exiting");
            })
            .map_err(|e| err(format!("spawn subscription activation worker failed: {e}")))?;
        self.worker_handles.lock().unwrap().push(handle);
        Ok(())
    }

    fn emit_completed_activation(
        &self,
        slot: Slot,
        activation: &PendingActivation,
    ) -> std::result::Result<(), String> {
        let chunk_count = activation
            .accounts
            .len()
            .max(1)
            .div_ceil(SNAPSHOT_READ_CHUNK);
        if activation.accounts.is_empty() {
            if !self.enqueue_activation_update(
                activation.session_id,
                slot,
                MessageContent::AccountsActivated(AccountsActivatedUpdate {
                    bank_id: None,
                    request_id: activation.request_id,
                    membership_generation: activation.membership_generation,
                    slot,
                    chunk_index: 0,
                    chunk_count: 1,
                    accounts: Vec::new(),
                    missing: Vec::new(),
                }),
            ) {
                return Ok(());
            }
            STREAM_ACTIVATION_DURATION_SECONDS
                .observe(activation.queued_at.elapsed().as_secs_f64());
            return Ok(());
        }
        let mut messages = Vec::with_capacity(chunk_count);
        let mut snapshot_bank = None;
        for (chunk_index, keys) in activation.accounts.chunks(SNAPSHOT_READ_CHUNK).enumerate() {
            let (accounts, missing, bank_id) = self.read_completed_bank_accounts(slot, keys)?;
            if snapshot_bank.is_some_and(|prior| prior != bank_id) {
                return Err("bank replaced while reading subscription activation".into());
            }
            snapshot_bank = Some(bank_id);
            messages.push(AccountsActivatedUpdate {
                bank_id: Some(bank_id),
                request_id: activation.request_id,
                membership_generation: activation.membership_generation,
                slot,
                chunk_index: u32::try_from(chunk_index).unwrap_or(u32::MAX),
                chunk_count: u32::try_from(chunk_count).unwrap_or(u32::MAX),
                accounts,
                missing,
            });
        }
        let abandoned = self.abandoned_banks.lock().unwrap();
        if snapshot_bank.is_some_and(|id| abandoned.contains_key(&id)) {
            return Err("snapshot bank abandoned before publication".into());
        }
        if let Some(id) = snapshot_bank {
            if self
                .tx_api
                .get()
                .and_then(|api| (api.get_bank_context)(slot, id))
                .is_none()
            {
                return Err("snapshot bank replaced before publication".into());
            }
        }
        for message in messages {
            if !self.enqueue_activation_update(
                activation.session_id,
                slot,
                MessageContent::AccountsActivated(message),
            ) {
                return Ok(());
            }
        }
        STREAM_ACTIVATION_DURATION_SECONDS.observe(activation.queued_at.elapsed().as_secs_f64());
        Ok(())
    }

    fn process_outbound_event(&self, event: OutboundEvent) {
        if self.stream_poisoned.load(Ordering::Acquire) {
            self.close_updates_stream_for_session(
                Some(Self::outbound_event_session(&event)),
                "stream poisoned before outbound send",
            );
            return;
        }
        match event {
            OutboundEvent::Message {
                session_id,
                slot,
                is_leader,
                content,
            } => {
                let subscriptions = self.subscriptions.load();
                if subscriptions.session_id != Some(session_id) {
                    return;
                }
                let Some((_, sender)) = subscriptions.updates_sender.clone() else {
                    return;
                };
                drop(subscriptions);

                let (sequence, bytes) = {
                    let mut state = self.outbound_state.lock().unwrap();
                    if state.session_id != Some(session_id) {
                        return;
                    }
                    let sequence = state.next_sequence.max(1);
                    let Some(next_sequence) = sequence.checked_add(1) else {
                        drop(state);
                        self.poison_stream("outbound sequence exhausted");
                        return;
                    };
                    let message = UpdateMessage {
                        session_id,
                        sequence,
                        slot,
                        is_leader,
                        content,
                    };
                    let Ok(serialized) = bincode::serialize(&message) else {
                        drop(state);
                        self.poison_stream("failed to serialize outbound update");
                        return;
                    };
                    state.next_sequence = next_sequence;
                    let bytes = Arc::new(serialized);
                    if let Err(ring_error) = state.push_frame(
                        sequence,
                        Arc::clone(&bytes),
                        OUTBOUND_RING_MAX_MESSAGES,
                        OUTBOUND_RING_MAX_BYTES,
                    ) {
                        drop(state);
                        self.poison_stream(ring_error);
                        return;
                    }
                    STREAM_RING_MESSAGES.set(state.ring.len().try_into().unwrap_or(i64::MAX));
                    STREAM_RING_BYTES.set(state.ring_bytes.try_into().unwrap_or(i64::MAX));
                    (sequence, bytes)
                };

                if MESSAGES_SENT_SINCE_KEEPALIVE.fetch_add(1, Ordering::Relaxed)
                    >= vault_mev_api::MAX_MESSAGES_PER_KEEPALIVE
                {
                    self.poison_stream("keepalive message budget exceeded");
                    return;
                }
                if let Err(send_error) = sender.send(bytes) {
                    self.close_updates_stream_for_session(
                        Some(session_id),
                        &format!("outbound sequence {sequence} send failed: {send_error}"),
                    );
                } else {
                    STREAM_FRAMES_TOTAL.inc();
                }
            }
            OutboundEvent::ReplayFrom {
                session_id,
                sequence,
            } => {
                STREAM_REPLAY_REQUESTS_TOTAL.inc();
                let subscriptions = self.subscriptions.load();
                if subscriptions.session_id != Some(session_id) {
                    return;
                }
                let Some((_, sender)) = subscriptions.updates_sender.clone() else {
                    return;
                };
                drop(subscriptions);
                let frames = {
                    let state = self.outbound_state.lock().unwrap();
                    let Some(frames) = state.replay_from(sequence) else {
                        drop(state);
                        self.close_updates_stream_for_session(
                            Some(session_id),
                            "requested replay sequence is unavailable",
                        );
                        return;
                    };
                    frames
                };
                for frame in frames {
                    if let Err(send_error) = sender.send(frame) {
                        self.close_updates_stream_for_session(
                            Some(session_id),
                            &format!("replay send failed: {send_error}"),
                        );
                        return;
                    }
                    STREAM_REPLAY_FRAMES_TOTAL.inc();
                }
            }
        }
    }

    fn close_updates_stream_for_session(
        &self,
        expected_session: Option<StreamSessionId>,
        reason: &str,
    ) {
        let _stream_state_guard = self.stream_state_lock.lock().unwrap();
        let current = self.subscriptions.load_full();
        if expected_session.is_some() && current.session_id != expected_session {
            return;
        }
        self.stream_ready.store(false, Ordering::Release);
        self.simulation_results_sink.store(None);
        self.standing.clear();
        STANDING_ENTRIES.set(0);
        if current.updates_sender.is_none() {
            return;
        }
        self.subscriptions.store(Arc::new(Subscriptions {
            filter_data: Arc::clone(&current.filter_data),
            filter_version: current.filter_version,
            exact_accounts: Arc::clone(&current.exact_accounts),
            membership_generation: current.membership_generation,
            pumpfun_hints: Arc::clone(&current.pumpfun_hints),
            pumpfun_hint_generation: current.pumpfun_hint_generation,
            session_id: None,
            updates_sender: None,
        }));
        let mut state = self.outbound_state.lock().unwrap();
        *state = OutboundState::default();
        STREAM_RING_MESSAGES.set(0);
        STREAM_RING_BYTES.set(0);
        MESSAGES_SENT_SINCE_KEEPALIVE.store(0, Ordering::Relaxed);
        info!("vault-mev: updates stream closed: {reason}");
    }

    fn spawn_transaction_workers(self: &Arc<Self>) -> Result<()> {
        if self.transaction_channels.get().is_some() {
            return Err(err("transaction IPC workers already started"));
        }
        let (submit, submit_rx) = ipc_channel::ipc::channel::<SubmitTxRequest>()
            .map_err(|e| err(format!("create submit IPC channel failed: {e}")))?;
        let mut simulation_senders = Vec::with_capacity(SIMULATION_CHANNEL_COUNT);
        let mut simulation_receivers = Vec::with_capacity(SIMULATION_CHANNEL_COUNT);
        for _ in 0..SIMULATION_CHANNEL_COUNT {
            let (sender, receiver) = ipc_channel::ipc::channel::<SimulateTxRequest>()
                .map_err(|e| err(format!("create simulation IPC channel failed: {e}")))?;
            simulation_senders.push(sender);
            simulation_receivers.push(receiver);
        }
        self.transaction_channels
            .set(TransactionControlChannels {
                submit,
                simulations: simulation_senders
                    .try_into()
                    .expect("fixed simulation channel count"),
            })
            .map_err(|_| err("transaction IPC workers already started"))?;

        // Submissions execute on plugin-owned workers so the IPC receiver never blocks behind
        // an AccountInUse retry window, and so each outcome can be streamed back to the client.
        let submit_queue_rx = Arc::new(submit_queue::PriorityQueue::new(SUBMIT_QUEUE_CAPACITY));
        self.submit_queue
            .set(Arc::clone(&submit_queue_rx))
            .map_err(|_| err("submit workers already started"))?;
        let submit_worker_count = submit_worker_count();
        info!("vault-mev: starting {submit_worker_count} submit worker(s)");
        for index in 0..submit_worker_count {
            let service = Arc::clone(self);
            let receiver = Arc::clone(&submit_queue_rx);
            let handle = thread::Builder::new()
                .name(format!("vault-mev-submit-{index}"))
                .spawn(move || {
                    while !service.exit.load(Ordering::Acquire) {
                        if let Some(request) = receiver.pop_timeout(Duration::from_millis(100)) {
                            service.process_submit_request(request);
                        }
                    }
                })
                .map_err(|e| err(format!("spawn submit worker failed: {e}")))?;
            self.worker_handles.lock().unwrap().push(handle);
        }

        let (standing_wakeup, standing_signals) =
            bounded::<StandingSignal>(STANDING_SIGNAL_QUEUE_CAPACITY);
        self.standing_wakeup
            .set(standing_wakeup)
            .map_err(|_| err("standing executor already started"))?;
        let service = Arc::clone(self);
        let handle = thread::Builder::new()
            .name("vault-mev-standing".into())
            .spawn(move || service.run_standing_executor(&standing_signals))
            .map_err(|e| err(format!("spawn standing executor failed: {e}")))?;
        self.worker_handles.lock().unwrap().push(handle);

        let service = Arc::clone(self);
        let handle = thread::Builder::new()
            .name("vault-mev-ipc-submit".into())
            .spawn(move || {
                while !service.exit.load(Ordering::Acquire) {
                    match submit_rx.try_recv_timeout(Duration::from_millis(100)) {
                        Ok(request) => service.handle_submit_tx_request(request),
                        Err(IpcTryRecvError::Empty) => {}
                        Err(IpcTryRecvError::IpcError(error)) => {
                            error!("vault-mev: submit IPC receiver failed: {error}");
                            service.poison_stream("submit IPC receiver failed");
                            break;
                        }
                    }
                }
            })
            .map_err(|e| err(format!("spawn submit IPC receiver failed: {e}")))?;
        self.worker_handles.lock().unwrap().push(handle);

        for (index, receiver) in simulation_receivers.into_iter().enumerate() {
            let service = Arc::clone(self);
            let handle = thread::Builder::new()
                .name(format!("vault-mev-ipc-sim-{index}"))
                .spawn(move || {
                    let mut session = ValidatorSimulationSession::with_cache_budget_share(
                        SIMULATION_CHANNEL_COUNT,
                    );
                    while !service.exit.load(Ordering::Acquire) {
                        match receiver.try_recv_timeout(Duration::from_millis(100)) {
                            Ok(request) => {
                                service.handle_simulate_tx_request(&mut session, request)
                            }
                            Err(IpcTryRecvError::Empty) => {}
                            Err(IpcTryRecvError::IpcError(error)) => {
                                error!(
                                    "vault-mev: simulation IPC receiver {index} failed: {error}"
                                );
                                service.poison_stream("simulation IPC receiver failed");
                                break;
                            }
                        }
                    }
                })
                .map_err(|e| err(format!("spawn simulation IPC receiver failed: {e}")))?;
            self.worker_handles.lock().unwrap().push(handle);
        }
        Ok(())
    }

    fn spawn_slot_update_worker(self: &Arc<Self>) -> Result<()> {
        if self.slot_update_queue.get().is_some() {
            return Err(err("slot update worker already started"));
        }
        let (sender, receiver) = bounded(SLOT_UPDATE_QUEUE_CAPACITY);
        self.slot_update_queue
            .set(sender)
            .map_err(|_| err("slot update worker already started"))?;
        let service = Arc::clone(self);
        let handle = thread::Builder::new()
            .name("vault-mev-slot-updates".into())
            .spawn(move || {
                while !service.exit.load(Ordering::Acquire) {
                    match receiver.recv_timeout(Duration::from_millis(100)) {
                        Ok(update) => service.process_slot_update(update),
                        Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
                        Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                    }
                }
                info!("vault-mev: slot update worker exiting");
            })
            .map_err(|e| err(format!("spawn slot update worker failed: {e}")))?;
        self.worker_handles.lock().unwrap().push(handle);
        Ok(())
    }

    fn spawn_control_listener(self: &Arc<Self>) -> Result<()> {
        let control_path = self.ipc_control_path.clone();
        let service = Arc::clone(self);
        let handle = thread::Builder::new()
            .name("vault-mev-ipc-control".into())
            .spawn(move || {
                while !service.exit.load(Ordering::Acquire) {
                    let bound = control_socket::bind::<ControlMessage>(Path::new(&control_path));
                    let (server, name) = match bound {
                        Ok(res) => res,
                        Err(e) => {
                            error!("vault-mev: ipc server create failed: {e:?}");
                            thread::sleep(Duration::from_millis(100));
                            continue;
                        }
                    };
                    *service.control_server_name.lock().unwrap() = Some(name.clone());
                    if let Err(e) = std::fs::write(&control_path, &name) {
                        error!("vault-mev: write control channel name failed: {e}");
                        thread::sleep(Duration::from_millis(100));
                        continue;
                    }
                    service.control_path_written.store(true, Ordering::Release);
                    if service.exit.load(Ordering::Acquire) {
                        *service.control_server_name.lock().unwrap() = None;
                        break;
                    }

                    match server.accept() {
                        Ok((rx, first_msg)) => {
                            *service.control_server_name.lock().unwrap() = None;
                            if service.exit.load(Ordering::Acquire) {
                                break;
                            }
                            info!("vault-mev: control client connected");
                            service.handle_control_message(first_msg);
                            while !service.exit.load(Ordering::Acquire) {
                                match rx.try_recv_timeout(Duration::from_millis(100)) {
                                    Ok(msg) => service.handle_control_message(msg),
                                    Err(IpcTryRecvError::Empty) => {}
                                    Err(IpcTryRecvError::IpcError(_)) => break,
                                }
                            }
                            service.close_updates_stream_for_session(
                                None,
                                "control client disconnected",
                            );
                            info!("vault-mev: control client disconnected");
                        }
                        Err(e) => error!("vault-mev: control IPC accept failed: {e:?}"),
                    }
                }
                *service.control_server_name.lock().unwrap() = None;
                service.remove_control_path_if_written();
                info!("vault-mev: control listener exiting");
            })
            .map_err(|e| err(format!("spawn control listener failed: {e}")))?;
        self.worker_handles.lock().unwrap().push(handle);
        Ok(())
    }

    /// Process a transaction batch directly, bypassing the Geyser channel.
    /// This is the high-performance path for transaction-with-accounts notifications.
    ///
    /// This function is designed to be fast and non-blocking:
    /// 1. Rejects only explicit per-batch limits before doing meaningful work
    /// 2. Queues raw owned inputs to a bounded channel
    /// 3. Handles coverage-only hints without touching filter data
    /// 4. Returns immediately - filtering, serialization, and IPC send happen on worker threads
    ///
    /// For bundles (bundle_id is Some), all transactions in the batch are collected
    /// and sent together. For regular transactions, they are batched per-slot.
    pub fn notify_transaction_batch_direct(&self, batch: TransactionWithAccountsBatch) {
        if !self.stream_ready.load(Ordering::Acquire) {
            return;
        }
        let callback_started = Instant::now();
        self.observe_standing_touches(&batch);

        let Some(batch_queue_sender) = self.relevant_batch_queue.get() else {
            return;
        };
        let coverage_queue_sender = self.coverage_queue.get();

        match batch.is_leader {
            TransactionLeaderStatus::NotLeader => {}
            _ => {
                log::trace!(
                    "vault-mev: processing {:?} transaction batch for slot {} txs {} tx indexes \
                     {:?}",
                    batch.is_leader,
                    batch.slot,
                    batch.transactions.len(),
                    batch.transaction_index
                );
            }
        }

        let subscriptions = self.subscriptions.load();
        if subscriptions.updates_sender.is_none() {
            return;
        }
        drop(subscriptions);

        let (full_range_start, full_range_end) = transaction_index_range(&batch.transaction_index);
        let arrival_seq = BATCH_ARRIVAL_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let enqueued_at = Instant::now();
        let now_ms = current_time_millis();

        if let Some(reason) = notifier_fast_drop_reason(&batch) {
            record_fast_drop(
                reason,
                &batch,
                now_ms,
                batch_queue_sender,
                coverage_queue_sender,
            );
            self.poison_stream("relevant notification exceeded direct callback batch limits");
            return;
        }

        if is_coverage_only_batch(&batch) {
            if let (Some(coverage_sender), Some(coverage)) = (
                coverage_queue_sender,
                coverage_event_from_batch(
                    &batch,
                    full_range_start,
                    full_range_end,
                    arrival_seq,
                    enqueued_at,
                ),
            ) {
                try_enqueue_coverage_event(coverage_sender, coverage);
            }
            let elapsed_us = callback_started.elapsed().as_micros();
            if elapsed_us > NOTIFIER_MAX_DIRECT_CALLBACK_US {
                record_callback_budget_exceeded(&batch, elapsed_us);
            }
            return;
        }

        if batch.writable_accounts.iter().all(Vec::is_empty) {
            if let (Some(coverage_sender), Some(coverage)) = (
                coverage_queue_sender,
                coverage_event_from_batch(
                    &batch,
                    full_range_start,
                    full_range_end,
                    arrival_seq,
                    enqueued_at,
                ),
            ) {
                try_enqueue_coverage_event(coverage_sender, coverage);
            }
            let elapsed_us = callback_started.elapsed().as_micros();
            if elapsed_us > NOTIFIER_MAX_DIRECT_CALLBACK_US {
                record_callback_budget_exceeded(&batch, elapsed_us);
            }
            return;
        }

        let raw_batch = RawTransactionBatch {
            batch,
            full_range_start,
            full_range_end,
            arrival_seq,
            enqueued_at,
        };

        // The producer transfers ownership into the queue, so measure and report the callback
        // before the nonblocking send. This remains diagnostic only and never gates traffic.
        let elapsed_us = callback_started.elapsed().as_micros();
        if elapsed_us > NOTIFIER_MAX_DIRECT_CALLBACK_US {
            record_callback_budget_exceeded(&raw_batch.batch, elapsed_us);
        }

        match batch_queue_sender.try_send(QueuedBatchEvent::RawBatch(raw_batch)) {
            Ok(()) => {
                TX_WITH_ACCOUNTS_BATCHES_SENT_TOTAL.inc();
            }
            Err(TrySendError::Full(QueuedBatchEvent::RawBatch(raw_batch))) => {
                let dropped = BATCHES_DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
                let dropped_transactions = RELEVANT_DROPPED_TRANSACTIONS
                    .fetch_add(raw_batch.batch.transactions.len() as u64, Ordering::Relaxed)
                    + raw_batch.batch.transactions.len() as u64;
                let matched_accounts = raw_batch
                    .batch
                    .writable_accounts
                    .iter()
                    .map(Vec::len)
                    .sum::<usize>() as u64;
                let dropped_matched_accounts = RELEVANT_DROPPED_MATCHED_ACCOUNTS
                    .fetch_add(matched_accounts, Ordering::Relaxed)
                    + matched_accounts;
                if dropped <= 10 || dropped % 100 == 0 {
                    warn!(
                        "vault-mev: relevant notification queue full dropped_batches_total={} \
                         dropped_transactions_total={} dropped_matched_accounts_total={} slot={} \
                         source={} source_batch_seq={} current_transactions={} \
                         current_matched_accounts={}",
                        dropped,
                        dropped_transactions,
                        dropped_matched_accounts,
                        raw_batch.batch.slot,
                        source_name(raw_batch.batch.producer_source),
                        raw_batch.batch.source_batch_seq,
                        raw_batch.batch.transactions.len(),
                        matched_accounts,
                    );
                }
                if let (Some(coverage_sender), Some(coverage)) = (
                    coverage_queue_sender,
                    coverage_event_from_batch(
                        &raw_batch.batch,
                        raw_batch.full_range_start,
                        raw_batch.full_range_end,
                        raw_batch.arrival_seq,
                        raw_batch.enqueued_at,
                    ),
                ) {
                    try_enqueue_coverage_event(coverage_sender, coverage);
                }
                self.poison_stream("relevant notification queue is full");
            }
            Err(TrySendError::Full(_)) => unreachable!("only raw batches are sent here"),
            Err(TrySendError::Disconnected(QueuedBatchEvent::RawBatch(raw_batch))) => {
                let dropped = BATCHES_DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
                let transactions = raw_batch.batch.transactions.len() as u64;
                let matched_accounts = raw_batch
                    .batch
                    .writable_accounts
                    .iter()
                    .map(Vec::len)
                    .sum::<usize>() as u64;
                let dropped_transactions = RELEVANT_DROPPED_TRANSACTIONS
                    .fetch_add(transactions, Ordering::Relaxed)
                    + transactions;
                let dropped_matched_accounts = RELEVANT_DROPPED_MATCHED_ACCOUNTS
                    .fetch_add(matched_accounts, Ordering::Relaxed)
                    + matched_accounts;
                warn!(
                    "vault-mev: relevant notification queue disconnected dropped_batches_total={} \
                     dropped_transactions_total={} dropped_matched_accounts_total={} slot={} \
                     source={} source_batch_seq={} current_transactions={} \
                     current_matched_accounts={}",
                    dropped,
                    dropped_transactions,
                    dropped_matched_accounts,
                    raw_batch.batch.slot,
                    source_name(raw_batch.batch.producer_source),
                    raw_batch.batch.source_batch_seq,
                    transactions,
                    matched_accounts,
                );
                self.poison_stream("relevant notification queue is disconnected");
            }
            Err(TrySendError::Disconnected(_)) => unreachable!("only raw batches are sent here"),
        }
    }

    fn process_raw_transaction_batch(
        &self,
        raw: RawTransactionBatch,
    ) -> Option<RawBatchProcessResult> {
        let RawTransactionBatch {
            batch,
            full_range_start,
            full_range_end,
            arrival_seq,
            enqueued_at,
        } = raw;

        record_replay_stage_timing(
            batch.replay_commit_to_cost_gate_us,
            batch.replay_cost_gate_to_notifier_us,
            u64::try_from(enqueued_at.elapsed().as_micros()).unwrap_or(u64::MAX),
        );

        let (bank_context, executing_timestamp) = wire_batch_context(&batch);
        let tx_count = batch.transactions.len();
        let account_count = batch.writable_accounts.iter().map(Vec::len).sum::<usize>();
        if tx_count > NOTIFIER_MAX_WORKER_TRANSACTIONS_PER_BATCH {
            record_worker_drop(
                &batch,
                "tx_budget_exceeded",
                format!(
                    "txs={} max={}",
                    tx_count, NOTIFIER_MAX_WORKER_TRANSACTIONS_PER_BATCH
                ),
            );
            self.poison_stream("transaction worker batch transaction budget exceeded");
            return coverage_event_from_batch(
                &batch,
                full_range_start,
                full_range_end,
                arrival_seq,
                enqueued_at,
            )
            .map(RawBatchProcessResult::Coverage);
        }
        if account_count > NOTIFIER_MAX_WORKER_ACCOUNTS_PER_BATCH {
            record_worker_drop(
                &batch,
                "account_budget_exceeded",
                format!(
                    "accounts={} max={}",
                    account_count, NOTIFIER_MAX_WORKER_ACCOUNTS_PER_BATCH
                ),
            );
            self.poison_stream("transaction worker batch account budget exceeded");
            return coverage_event_from_batch(
                &batch,
                full_range_start,
                full_range_end,
                arrival_seq,
                enqueued_at,
            )
            .map(RawBatchProcessResult::Coverage);
        }

        let Some(filter_data) = self.filter_data_for_version(batch.account_filter_version) else {
            warn!(
                "vault-mev: dropping tx-with-accounts batch with expired filter snapshot version \
                 {}",
                batch.account_filter_version
            );
            self.poison_stream("transaction worker filter version expired");
            return None;
        };
        let subscriptions = self.subscriptions.load();
        let exact_accounts = Arc::clone(&subscriptions.exact_accounts);
        let pumpfun_hints = Arc::clone(&subscriptions.pumpfun_hints);
        drop(subscriptions);

        let mut owned_transactions: Vec<OwnedTransactionInfo> = Vec::with_capacity(tx_count);
        let mut copied_account_data_bytes = 0usize;
        let mut budget_exceeded = false;

        for ((transaction, (commit_result, writable_accounts)), tx_index) in batch
            .transactions
            .iter()
            .zip(
                batch
                    .commit_results
                    .iter()
                    .zip(batch.writable_accounts.iter()),
            )
            .zip(batch.transaction_index.iter())
        {
            let tx_processing_start = Instant::now();
            let owned_tx = (|| -> Option<OwnedTransactionInfo> {
                let Ok(committed_tx) = commit_result else {
                    return None;
                };

                if transaction.is_simple_vote_transaction() || committed_tx.status.is_err() {
                    return None;
                }

                let mut matched_accounts: Vec<AccountInfo> =
                    Vec::with_capacity(writable_accounts.len());
                for account in writable_accounts {
                    if !exact_accounts.contains(&account.pubkey)
                        && !matches_pumpfun_hint(&pumpfun_hints, &account.account)
                        && !filter_data.matches_account(account)
                    {
                        continue;
                    }

                    let account_data = account.account.data();
                    let next_copied_bytes =
                        copied_account_data_bytes.saturating_add(account_data.len());
                    if next_copied_bytes > NOTIFIER_MAX_WORKER_ACCOUNT_DATA_BYTES_PER_BATCH {
                        budget_exceeded = true;
                        return None;
                    }
                    copied_account_data_bytes = next_copied_bytes;

                    matched_accounts.push(AccountInfo {
                        pubkey: account.pubkey,
                        owner: *account.account.owner(),
                        lamports: account.account.lamports(),
                        data: account_data.to_vec(),
                    });
                }

                if matched_accounts.is_empty() {
                    return None;
                }

                Some(OwnedTransactionInfo {
                    signature: transaction.signature().to_string(),
                    index: *tx_index,
                    chain_unix_timestamp: executing_timestamp,
                    writable_accounts: matched_accounts,
                })
            })();

            record_tx_processing_duration(tx_processing_start.elapsed());
            if budget_exceeded {
                break;
            }
            if let Some(owned_tx) = owned_tx {
                owned_transactions.push(owned_tx);
            }
        }

        if budget_exceeded {
            record_worker_drop(
                &batch,
                "account_data_budget_exceeded",
                format!(
                    "copied_bytes={} max={}",
                    copied_account_data_bytes, NOTIFIER_MAX_WORKER_ACCOUNT_DATA_BYTES_PER_BATCH
                ),
            );
            self.poison_stream("transaction worker account-data budget exceeded");
            return coverage_event_from_batch(
                &batch,
                full_range_start,
                full_range_end,
                arrival_seq,
                enqueued_at,
            )
            .map(RawBatchProcessResult::Coverage);
        }

        let (mut relevant_range_start, mut relevant_range_end) = owned_transactions
            .iter()
            .filter_map(|tx| tx.index)
            .fold((None, None), |(current_start, current_end), index| {
                let next_start = Some(current_start.map_or(index, |start: usize| start.min(index)));
                let next_end = Some(current_end.map_or(index, |end: usize| end.max(index)));
                (next_start, next_end)
            });

        let has_relevant_payload = !owned_transactions.is_empty();
        if !has_relevant_payload {
            let coverage_policy =
                decide_coverage_enqueue_policy(full_range_start, full_range_end, false);
            record_coverage_policy_decision(coverage_policy);
            return match coverage_policy {
                CoverageEnqueuePolicy::EnqueueCoverageOnly => coverage_event_from_batch(
                    &batch,
                    full_range_start,
                    full_range_end,
                    arrival_seq,
                    enqueued_at,
                )
                .map(RawBatchProcessResult::Coverage),
                CoverageEnqueuePolicy::SkipForRelevantPayload
                | CoverageEnqueuePolicy::SkipMissingRange => None,
            };
        }

        if full_range_start.is_none() || full_range_end.is_none() {
            warn!(
                "vault-mev: relevant payload missing full tx-index range slot={} source={} txs={}",
                batch.slot,
                source_name(batch.producer_source),
                owned_transactions.len()
            );
            relevant_range_start = None;
            relevant_range_end = None;
        }

        record_coverage_policy_decision(CoverageEnqueuePolicy::SkipForRelevantPayload);

        Some(RawBatchProcessResult::Relevant(OwnedTransactionBatch {
            bank: bank_context,
            slot: batch.slot,
            bundle_id: batch.bundle_id,
            leader_status: batch.is_leader,
            full_range_start,
            full_range_end,
            relevant_range_start,
            relevant_range_end,
            source_batch_seq: batch.source_batch_seq,
            producer_source: batch.producer_source,
            producer_recorded_at_ms: batch.producer_recorded_at_ms,
            producer_sent_at_ms: batch.producer_sent_at_ms,
            replay_commit_to_cost_gate_us: batch.replay_commit_to_cost_gate_us,
            replay_cost_gate_to_notifier_us: batch.replay_cost_gate_to_notifier_us,
            replay_entry_index: batch.replay_entry_index,
            unified_scheduler_task_id: batch.unified_scheduler_task_id,
            unified_scheduler_thread_id: batch.unified_scheduler_thread_id,
            arrival_seq,
            enqueued_at,
            transactions: owned_transactions,
        }))
    }

    fn process_reorder_emits(
        &self,
        emits: Vec<ReorderEmit>,
        last_emitted_index_by_slot: &mut HashMap<BankKey, usize>,
        dedupe_cache_by_slot: &mut HashMap<BankKey, SlotDedupeCache>,
    ) {
        for emit in emits {
            self.send_ordered_batch_update(
                emit.batch,
                emit.reason,
                emit.gap_waited_us,
                emit.timeout_flush_boundary_exclusive,
                last_emitted_index_by_slot,
                dedupe_cache_by_slot,
            );
        }
    }

    /// Convert one queued batch into an IPC update and send to the subscriber.
    fn send_ordered_batch_update(
        &self,
        mut batch: OwnedTransactionBatch,
        reason: ReorderEmitReason,
        gap_waited_us: Option<u128>,
        timeout_flush_boundary_exclusive: Option<usize>,
        last_emitted_index_by_slot: &mut HashMap<BankKey, usize>,
        dedupe_cache_by_slot: &mut HashMap<BankKey, SlotDedupeCache>,
    ) {
        let abandoned = self.abandoned_banks.lock().unwrap();
        if batch.slot
            < self
                .rooted_bank_slot
                .load(Ordering::Acquire)
                .saturating_sub(128)
            || batch
                .bank
                .is_some_and(|b| abandoned.contains_key(&b.bank_id))
        {
            return;
        }
        drop(abandoned);
        let bank_key = BankKey::new(batch.slot, batch.bank.map(|b| b.bank_id));
        let producer_lag_ms = batch
            .producer_sent_at_ms
            .saturating_sub(batch.producer_recorded_at_ms);
        if matches!(reason, ReorderEmitReason::UnorderedFallback) {
            let fallback_count =
                REORDER_UNORDERED_FALLBACK_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
            maybe_log_reorder_stats_event();
            if should_log_reorder_detail(fallback_count) {
                warn!(
                    "vault-mev: unordered fallback emit slot={} source={} source_batch_seq={} \
                     full_range={:?}..{:?} relevant_range={:?}..{:?} replay_entry_index={:?} \
                     unified_scheduler_task_id={:?} unified_scheduler_thread_id={:?} bundle={:?} \
                     txs={} producer_lag_ms={} replay_commit_to_cost_gate_us={:?} \
                     replay_cost_gate_to_notifier_us={:?} queue_latency_us={} fallback_total={}",
                    batch.slot,
                    source_name(batch.producer_source),
                    batch.source_batch_seq,
                    batch.full_range_start,
                    batch.full_range_end,
                    batch.relevant_range_start,
                    batch.relevant_range_end,
                    batch.replay_entry_index,
                    batch.unified_scheduler_task_id,
                    batch.unified_scheduler_thread_id,
                    batch.bundle_id,
                    batch.transactions.len(),
                    producer_lag_ms,
                    batch.replay_commit_to_cost_gate_us,
                    batch.replay_cost_gate_to_notifier_us,
                    batch.enqueued_at.elapsed().as_micros(),
                    fallback_count,
                );
            }
        }

        let mut tx_updates: Vec<TxWithAccountsUpdate> = batch
            .transactions
            .drain(..)
            .map(|tx| TxWithAccountsUpdate {
                bank: batch.bank,
                signature: tx.signature,
                is_vote: false,
                status: "Ok(())".to_string(),
                slot: batch.slot,
                index: tx.index,
                writable_accounts: tx.writable_accounts,
                chain_unix_timestamp: tx.chain_unix_timestamp,
            })
            .collect();

        tx_updates.sort_by(|left, right| match (left.index, right.index) {
            (Some(left_index), Some(right_index)) => left_index.cmp(&right_index),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        });

        let dedupe_cache = dedupe_cache_by_slot.entry(bank_key).or_default();
        let mut deduped_updates = 0u64;
        tx_updates.retain(|tx| {
            if dedupe_cache.insert_if_new(tx.index, &tx.signature) {
                true
            } else {
                deduped_updates = deduped_updates.saturating_add(1);
                false
            }
        });
        if deduped_updates > 0 {
            REORDER_DEDUPE_DROPPED_UPDATES.fetch_add(deduped_updates, Ordering::Relaxed);
            maybe_log_reorder_stats_event();
        }

        let ordered_like_reason = matches!(
            reason,
            ReorderEmitReason::Ordered | ReorderEmitReason::GapTimeout
        );
        if ordered_like_reason {
            REORDER_ORDERED_UPDATES_EMITTED.fetch_add(tx_updates.len() as u64, Ordering::Relaxed);
            maybe_log_reorder_stats_event();
            for tx in &tx_updates {
                let Some(current_index) = tx.index else {
                    continue;
                };
                if let Some(previous_index) = last_emitted_index_by_slot.get(&bank_key).copied() {
                    if current_index < previous_index {
                        let violation_count =
                            REORDER_ORDER_VIOLATION_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
                        warn!(
                            "vault-mev: reorder order violation slot={} previous_index={} \
                             current_index={} violations_total={}",
                            batch.slot, previous_index, current_index, violation_count
                        );
                        maybe_log_reorder_stats_event();
                    }
                }
                let slot_last_index = last_emitted_index_by_slot
                    .entry(bank_key)
                    .or_insert(current_index);
                *slot_last_index = (*slot_last_index).max(current_index);
            }
        } else if matches!(
            reason,
            ReorderEmitReason::UnorderedFallback
                | ReorderEmitReason::TerminalSlot
                | ReorderEmitReason::StaleCleanup
                | ReorderEmitReason::CapacityCleanup
        ) {
            last_emitted_index_by_slot.remove(&bank_key);
        }

        if matches!(reason, ReorderEmitReason::LateAfterTimeout) {
            let late_updates = REORDER_LATE_OUT_OF_ORDER_UPDATES
                .fetch_add(tx_updates.len() as u64, Ordering::Relaxed)
                + tx_updates.len() as u64;
            late_updates_by_source()[source_index(batch.producer_source)]
                .fetch_add(tx_updates.len() as u64, Ordering::Relaxed);
            maybe_log_reorder_stats_event();
            if should_log_reorder_detail(late_updates) {
                warn!(
                    "vault-mev: late-after-timeout emit slot={} source={} source_batch_seq={} \
                     full_range={:?}..{:?} relevant_range={:?}..{:?} replay_entry_index={:?} \
                     unified_scheduler_task_id={:?} unified_scheduler_thread_id={:?} txs={} \
                     producer_lag_ms={} replay_commit_to_cost_gate_us={:?} \
                     replay_cost_gate_to_notifier_us={:?} queue_latency_us={} \
                     timeout_flush_boundary={:?} late_updates_total={}",
                    batch.slot,
                    source_name(batch.producer_source),
                    batch.source_batch_seq,
                    batch.full_range_start,
                    batch.full_range_end,
                    batch.relevant_range_start,
                    batch.relevant_range_end,
                    batch.replay_entry_index,
                    batch.unified_scheduler_task_id,
                    batch.unified_scheduler_thread_id,
                    tx_updates.len(),
                    producer_lag_ms,
                    batch.replay_commit_to_cost_gate_us,
                    batch.replay_cost_gate_to_notifier_us,
                    batch.enqueued_at.elapsed().as_micros(),
                    timeout_flush_boundary_exclusive,
                    late_updates,
                );
            }
        }

        if matches!(reason, ReorderEmitReason::GapTimeout) {
            let timeout_emitted_updates = REORDER_TIMEOUT_EMITTED_UPDATES
                .fetch_add(tx_updates.len() as u64, Ordering::Relaxed)
                + tx_updates.len() as u64;
            timeout_updates_by_source()[source_index(batch.producer_source)]
                .fetch_add(tx_updates.len() as u64, Ordering::Relaxed);
            maybe_log_reorder_stats_event();
            if should_log_reorder_detail(timeout_emitted_updates) {
                warn!(
                    "vault-mev: gap-timeout emit slot={} source={} source_batch_seq={} \
                     full_range={:?}..{:?} relevant_range={:?}..{:?} replay_entry_index={:?} \
                     unified_scheduler_task_id={:?} unified_scheduler_thread_id={:?} txs={} \
                     waited_us={:?} producer_lag_ms={} replay_commit_to_cost_gate_us={:?} \
                     replay_cost_gate_to_notifier_us={:?} queue_latency_us={} \
                     timeout_flush_boundary={:?} timeout_emitted_updates_total={}",
                    batch.slot,
                    source_name(batch.producer_source),
                    batch.source_batch_seq,
                    batch.full_range_start,
                    batch.full_range_end,
                    batch.relevant_range_start,
                    batch.relevant_range_end,
                    batch.replay_entry_index,
                    batch.unified_scheduler_task_id,
                    batch.unified_scheduler_thread_id,
                    tx_updates.len(),
                    gap_waited_us,
                    producer_lag_ms,
                    batch.replay_commit_to_cost_gate_us,
                    batch.replay_cost_gate_to_notifier_us,
                    batch.enqueued_at.elapsed().as_micros(),
                    timeout_flush_boundary_exclusive,
                    timeout_emitted_updates,
                );
            }
        }

        if self.subscriptions.load().updates_sender.is_none() {
            if matches!(
                reason,
                ReorderEmitReason::TerminalSlot
                    | ReorderEmitReason::StaleCleanup
                    | ReorderEmitReason::CapacityCleanup
            ) {
                dedupe_cache_by_slot.remove(&bank_key);
            }
            return;
        }

        let is_leader = matches!(
            batch.leader_status,
            TransactionLeaderStatus::LeaderUnifiedScheduler
                | TransactionLeaderStatus::LeaderBanking
                | TransactionLeaderStatus::LeaderBundle
        );

        if tx_updates.is_empty() {
            if matches!(
                reason,
                ReorderEmitReason::TerminalSlot
                    | ReorderEmitReason::StaleCleanup
                    | ReorderEmitReason::CapacityCleanup
            ) {
                dedupe_cache_by_slot.remove(&bank_key);
                info!(
                    "vault-mev: flushed empty reorder batch slot {} due to {:?}",
                    batch.slot, reason
                );
            }
            return;
        }

        let enqueue_to_ipc = batch.enqueued_at.elapsed();
        let ipc_send_started = Instant::now();
        {
            let mut abandoned = self.abandoned_banks.lock().unwrap();
            if batch
                .bank
                .is_some_and(|b| abandoned.contains_key(&b.bank_id))
            {
                return;
            }
            // UpdateParent notifications themselves traverse an entry-notifier queue.
            // Check the current BankForks identity under this publication mutex as well:
            // old/new producers cannot overtake one another between this check and enqueue.
            if let Some(bank) = batch.bank {
                let api = self.tx_api.get();
                if api
                    .and_then(|api| (api.get_bank_context)(batch.slot, bank.bank_id))
                    .is_none()
                {
                    let verdict = api.map_or(MissingBankVerdict::Unknown, |api| {
                        (api.missing_bank_verdict)(batch.slot, bank.bank_id)
                    });
                    match verdict {
                        // Back in BankForks, or rooted and pruned below the root: its writes
                        // are the chain's.
                        MissingBankVerdict::Present | MissingBankVerdict::Rooted => {}
                        // Ignore late batches from abandoned banks.
                        MissingBankVerdict::Abandoned => {
                            if abandoned.insert(bank.bank_id, batch.slot).is_none() {
                                STREAM_BANK_RETIRED_TOTAL.inc();
                                warn!(
                                    "vault-mev: retired bank {} of slot {} missing from BankForks \
                                     at publication",
                                    bank.bank_id, batch.slot
                                );
                                self.enqueue_update(
                                    batch.slot,
                                    self.is_leader_slot(batch.slot),
                                    MessageContent::Bank(BankEvent {
                                        recent_blockhash: None,
                                        alpenglow: true,
                                        block_id: None,
                                        slot: batch.slot,
                                        bank_id: bank.bank_id,
                                        parent_slot: Some(bank.parent_slot),
                                        parent_bank_id: bank.parent_bank_id,
                                        clock: None,
                                        kind: BankEventKind::Abandoned,
                                    }),
                                );
                            }
                            return;
                        }
                        MissingBankVerdict::Unknown => {
                            drop(abandoned);
                            self.poison_stream(
                                "outbound transaction bank is no longer authoritative",
                            );
                            return;
                        }
                    }
                }
            }
            self.enqueue_update(
                batch.slot,
                is_leader,
                MessageContent::TransactionWithAccounts(tx_updates),
            );
        }
        let ipc_send_duration = ipc_send_started.elapsed();
        record_delivery_timing(enqueue_to_ipc, ipc_send_duration);
        if matches!(
            reason,
            ReorderEmitReason::TerminalSlot
                | ReorderEmitReason::StaleCleanup
                | ReorderEmitReason::CapacityCleanup
        ) {
            dedupe_cache_by_slot.remove(&bank_key);
        }
    }
}

/// Small Geyser adapter owned by the generic Geyser manager. The validator
/// remains the authoritative owner of the shared vault service lifecycle.
#[derive(Debug)]
pub struct VaultMevGeyserAdapter {
    service: Arc<VaultMevService>,
}

impl VaultMevGeyserAdapter {
    fn bank_status_event(
        &self,
        slot: Slot,
        parent: Option<Slot>,
        status: &GeyserSlotStatus,
        bank_id: u64,
    ) -> Option<BankEvent> {
        let kind = match status {
            GeyserSlotStatus::CreatedBank => BankEventKind::Created,
            GeyserSlotStatus::Processed => BankEventKind::Frozen,
            GeyserSlotStatus::Confirmed => BankEventKind::Confirmed,
            GeyserSlotStatus::Rooted => BankEventKind::Rooted,
            GeyserSlotStatus::PrunedConfirmed => BankEventKind::Abandoned,
            _ => return None,
        };
        let context = self
            .service
            .tx_api
            .get()
            .and_then(|api| (api.get_bank_context)(slot, bank_id));
        Some(BankEvent {
            recent_blockhash: None,
            alpenglow: context.as_ref().is_some_and(|b| b.alpenglow),
            block_id: context.as_ref().and_then(|b| b.block_id),
            slot,
            bank_id,
            parent_slot: context.as_ref().map(|b| b.parent_slot).or(parent),
            parent_bank_id: context.as_ref().and_then(|b| b.parent_bank_id),
            clock: context.as_ref().and_then(|b| match kind {
                BankEventKind::Created => b.executing_clock.as_ref().map(wire_clock),
                _ => Some(wire_clock(&b.clock)),
            }),
            kind,
        })
    }

    fn enqueue_bank_event(&self, event: BankEvent) -> Result<()> {
        // Fence producer payloads synchronously at UpdateParent. The lifecycle worker may
        // lag behind new-bank execution; a late old batch must never follow that new bank.
        if event.kind == BankEventKind::Abandoned {
            self.service
                .abandoned_banks
                .lock()
                .unwrap()
                .insert(event.bank_id, event.slot);
        }
        let Some(queue) = self.service.slot_update_queue.get() else {
            return Ok(());
        };
        if queue
            .try_send(QueuedSlotUpdate {
                generation: self.service.standing_generation.load(Ordering::Acquire),
                slot: event.slot,
                parent: event.parent_slot,
                status: SlotStatus::CreatedBank,
                bank_event: Some(event),
            })
            .is_err()
        {
            self.service
                .poison_stream("bank lifecycle event queue unavailable");
        }
        Ok(())
    }

    fn enqueue_bank_status(
        &self,
        slot: Slot,
        parent: Option<Slot>,
        status: &GeyserSlotStatus,
        bank_id: Option<u64>,
    ) -> Result<()> {
        if self.service.exit.load(Ordering::Acquire) {
            return Ok(());
        }
        if matches!(status, GeyserSlotStatus::PrunedConfirmed) {
            if let Some(event) =
                bank_id.and_then(|id| self.bank_status_event(slot, parent, status, id))
            {
                return self.enqueue_bank_event(event);
            }
        }
        if matches!(status, GeyserSlotStatus::Processed)
            && self.service.stream_ready.load(Ordering::Acquire)
        {
            let subscriptions = self.service.subscriptions.load();
            let activation_fence = subscriptions
                .session_id
                .filter(|_| subscriptions.updates_sender.is_some())
                .map(|session_id| (session_id, subscriptions.membership_generation));
            drop(subscriptions);
            if self.service.stream_ready.load(Ordering::Acquire)
                && !self.service.stream_poisoned.load(Ordering::Acquire)
            {
                if let (Some((session_id, membership_generation)), Some(queue)) =
                    (activation_fence, self.service.activation_queue.get())
                {
                    if queue
                        .try_send(ActivationEvent::BankProcessed {
                            session_id,
                            membership_generation,
                            slot,
                        })
                        .is_err()
                    {
                        self.service.poison_stream_for_session(
                            session_id,
                            "subscription activation queue is full",
                        );
                    }
                }
            }
        }
        if is_terminal_geyser_status(status) {
            if let Some(queue_sender) = self.service.relevant_batch_queue.get() {
                match queue_sender.try_send(QueuedBatchEvent::SlotTerminal(slot)) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        let dropped = SLOT_TERMINALS_DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
                        if dropped % 100 == 0 {
                            warn!(
                                "vault-mev: slot terminal queue full, dropped {} terminal \
                                 notifications",
                                dropped
                            );
                        }
                    }
                    Err(TrySendError::Disconnected(_)) => {
                        warn!("vault-mev: slot terminal queue disconnected");
                    }
                }
            }
        }

        if self.service.subscriptions.load().updates_sender.is_some() {
            let Some(queue_sender) = self.service.slot_update_queue.get() else {
                return Ok(());
            };
            match queue_sender.try_send(QueuedSlotUpdate {
                bank_event: bank_id.and_then(|id| self.bank_status_event(slot, parent, status, id)),
                generation: self.service.standing_generation.load(Ordering::Acquire),
                slot,
                parent,
                status: map_slot_status(status),
            }) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    if bank_id.is_some() {
                        self.service.poison_stream("bank status queue overflow");
                    }
                    let dropped = SLOT_UPDATES_DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
                    if dropped % 100 == 0 {
                        warn!(
                            "vault-mev: slot update queue full, dropped {} slot updates",
                            dropped
                        );
                    }
                }
                Err(TrySendError::Disconnected(_)) => {
                    warn!("vault-mev: slot update queue disconnected");
                }
            }
        }
        Ok(())
    }

    pub fn new(service: Arc<VaultMevService>) -> Self {
        Self { service }
    }
}

impl GeyserPlugin for VaultMevGeyserAdapter {
    fn name(&self) -> &'static str {
        "vault-mev"
    }

    fn update_bank_status(
        &self,
        slot: Slot,
        parent: Option<Slot>,
        status: &GeyserSlotStatus,
        bank_id: u64,
    ) -> Result<()> {
        self.enqueue_bank_status(slot, parent, status, Some(bank_id))
    }

    fn notify_entry_update_parent(&self, info: ReplicaEntryUpdateParentInfoVersions) -> Result<()> {
        let ReplicaEntryUpdateParentInfoVersions::V0_0_1(info) = info;
        self.enqueue_bank_event(BankEvent {
            recent_blockhash: None,
            alpenglow: true,
            block_id: None,
            slot: info.slot,
            bank_id: info.cleared_bank_id,
            parent_slot: Some(info.parent_slot),
            parent_bank_id: None,
            clock: None,
            kind: BankEventKind::Abandoned,
        })
    }

    /// Called when a slot status is updated
    fn update_slot_status(
        &self,
        slot: Slot,
        parent: Option<u64>,
        status: &GeyserSlotStatus,
    ) -> Result<()> {
        self.enqueue_bank_status(slot, parent, status, None)
    }

    /// Called when block's metadata is updated.
    fn notify_block_metadata(&self, blockinfo: ReplicaBlockInfoVersions) -> Result<()> {
        if self.service.exit.load(Ordering::Acquire) {
            return Ok(());
        }
        let ReplicaBlockInfoVersions::V0_0_5(info) = blockinfo;
        let (slot, parent_slot, blockhash) = (info.slot, info.parent_slot, info.blockhash);
        let mut guard = self.service.blockhash_history.lock().unwrap();
        guard.record(slot, parent_slot, blockhash);
        Ok(())
    }

    fn account_data_notifications_enabled(&self) -> bool {
        false
    }

    /// Check if the plugin is interested in account data from snapshot
    /// Default is true -- if the plugin is not interested in
    /// account data snapshot, please return false because startup would be
    /// improved significantly.
    fn account_data_snapshot_notifications_enabled(&self) -> bool {
        false
    }

    /// Check if the plugin is interested in transaction data
    /// Default is false -- if the plugin is interested in
    /// transaction data, please return true.
    fn transaction_notifications_enabled(&self) -> bool {
        false
    }

    /// Check if the plugin is interested in entry data
    /// Default is false -- if the plugin is interested in
    /// entry data, return true.
    fn entry_notifications_enabled(&self) -> bool {
        false
    }

    fn deshred_transaction_notifications_enabled(&self) -> bool {
        false
    }
}

fn load_config(config_path: &Path) -> Result<Config> {
    let contents = read_config_file(config_path)?;
    let mut config: Config = parse_config_contents(config_path, &contents)?;
    arber_program_index::extend(
        &mut config.program_accounts,
        std::mem::take(&mut config.arber_program_index),
    );
    validate_program_accounts(&config.program_accounts)?;
    Ok(config)
}

fn read_config_file(config_path: &Path) -> Result<String> {
    let mut contents = String::new();
    File::open(config_path)
        .and_then(|mut f| f.read_to_string(&mut contents))
        .map_err(|e| err(format!("read config failed: {e}")))?;
    Ok(contents)
}

fn parse_config_contents<T: DeserializeOwned>(config_path: &Path, contents: &str) -> Result<T> {
    json5::from_str(contents).map_err(|e| {
        error!(
            "vault-mev: failed to parse config {}: {e}",
            config_path.display()
        );
        err(format!("parse config failed: {e}"))
    })
}

impl VaultMevService {
    fn spawn_metrics_server(self: &Arc<Self>, addr: SocketAddr) -> Result<()> {
        use std::{io::Write, net::TcpListener};

        let listener = TcpListener::bind(addr)
            .map_err(|e| err(format!("failed to bind metrics server on {addr}: {e}")))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| err(format!("failed to configure metrics listener: {e}")))?;
        info!("vault-mev: metrics server listening on {}", addr);

        let service = Arc::clone(self);
        let handle = thread::Builder::new()
            .name("vault-mev-metrics".to_string())
            .spawn(move || {
                while !service.exit.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                            let encoder = TextEncoder::new();
                            let metric_families = prometheus::gather();
                            let mut buffer = Vec::new();
                            if let Err(e) = encoder.encode(&metric_families, &mut buffer) {
                                error!("vault-mev: metrics encode error: {}", e);
                                continue;
                            }

                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\n\r\n",
                                encoder.format_type(),
                                buffer.len(),
                            );
                            let _ = stream.write_all(response.as_bytes());
                            let _ = stream.write_all(&buffer);
                            let _ = stream.flush();
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(100));
                        }
                        Err(e) => warn!("vault-mev: metrics server accept error: {}", e),
                    }
                }
                info!("vault-mev: metrics server exiting");
            })
            .map_err(|e| err(format!("spawn metrics server failed: {e}")))?;
        self.worker_handles.lock().unwrap().push(handle);
        Ok(())
    }
}

#[derive(Debug, Default)]
struct PriorityDrainResult {
    coverage_events: Vec<CoverageEvent>,
    batch_events: Vec<QueuedBatchEvent>,
    coverage_disconnected: bool,
    batch_disconnected: bool,
}

fn drain_priority_events(
    coverage_receiver: &Receiver<CoverageEvent>,
    batch_receiver: &Receiver<QueuedBatchEvent>,
    coverage_connected: bool,
    batch_connected: bool,
) -> PriorityDrainResult {
    let mut result = PriorityDrainResult::default();

    if coverage_connected {
        for _ in 0..COVERAGE_DRAIN_BURST {
            match coverage_receiver.try_recv() {
                Ok(coverage) => result.coverage_events.push(coverage),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    result.coverage_disconnected = true;
                    break;
                }
            }
        }
    }

    if batch_connected {
        for _ in 0..BATCH_DRAIN_BURST {
            match batch_receiver.try_recv() {
                Ok(event) => result.batch_events.push(event),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    result.batch_disconnected = true;
                    break;
                }
            }
        }
    }

    result
}

fn process_worker_maintenance(
    worker_instance: &VaultMevService,
    reorder_state: &mut ReorderStateManager,
    last_emitted_index_by_slot: &mut HashMap<BankKey, usize>,
    dedupe_cache_by_slot: &mut HashMap<BankKey, SlotDedupeCache>,
    now: Instant,
) {
    let grace_emits = reorder_state.flush_coverage_grace_expired(now);
    worker_instance.process_reorder_emits(
        grace_emits,
        last_emitted_index_by_slot,
        dedupe_cache_by_slot,
    );
    let timeout_emits = reorder_state.flush_gap_timeouts(now);
    worker_instance.process_reorder_emits(
        timeout_emits,
        last_emitted_index_by_slot,
        dedupe_cache_by_slot,
    );
    let cleanup_emits = reorder_state.cleanup_stale_and_excess(now);
    worker_instance.process_reorder_emits(
        cleanup_emits,
        last_emitted_index_by_slot,
        dedupe_cache_by_slot,
    );
    prune_delivery_state(last_emitted_index_by_slot, dedupe_cache_by_slot);
}

/// Slot-terminal notifications are best-effort on the validator callback. Bound the two delivery
/// journals independently so a dropped terminal can delay cleanup but can never leak per-slot
/// state for the lifetime of the process.
fn prune_delivery_state(
    last_emitted_index_by_slot: &mut HashMap<BankKey, usize>,
    dedupe_cache_by_slot: &mut HashMap<BankKey, SlotDedupeCache>,
) {
    let Some(max_slot) = last_emitted_index_by_slot
        .keys()
        .map(|key| key.slot)
        .chain(dedupe_cache_by_slot.keys().map(|key| key.slot))
        .max()
    else {
        return;
    };
    let retained_span =
        u64::try_from(REORDER_MAX_RETAINED_SLOTS.saturating_sub(1)).unwrap_or(u64::MAX);
    let min_slot = max_slot.saturating_sub(retained_span);
    last_emitted_index_by_slot.retain(|key, _| key.slot >= min_slot);
    dedupe_cache_by_slot.retain(|key, _| key.slot >= min_slot);
}

fn process_worker_coverage_event(
    worker_instance: &VaultMevService,
    reorder_state: &mut ReorderStateManager,
    last_emitted_index_by_slot: &mut HashMap<BankKey, usize>,
    dedupe_cache_by_slot: &mut HashMap<BankKey, SlotDedupeCache>,
    coverage: CoverageEvent,
) {
    let now = Instant::now();
    let emits = reorder_state.push_coverage(coverage, now);
    worker_instance.process_reorder_emits(emits, last_emitted_index_by_slot, dedupe_cache_by_slot);
}

fn process_worker_batch_event(
    worker_instance: &VaultMevService,
    reorder_state: &mut ReorderStateManager,
    last_emitted_index_by_slot: &mut HashMap<BankKey, usize>,
    dedupe_cache_by_slot: &mut HashMap<BankKey, SlotDedupeCache>,
    event: QueuedBatchEvent,
) {
    let now = Instant::now();
    match event {
        QueuedBatchEvent::RawBatch(raw) => {
            match worker_instance.process_raw_transaction_batch(raw) {
                Some(RawBatchProcessResult::Relevant(batch)) => {
                    let emits = reorder_state.push_batch(batch, now);
                    worker_instance.process_reorder_emits(
                        emits,
                        last_emitted_index_by_slot,
                        dedupe_cache_by_slot,
                    );
                }
                Some(RawBatchProcessResult::Coverage(coverage)) => {
                    let emits = reorder_state.push_coverage(coverage, now);
                    worker_instance.process_reorder_emits(
                        emits,
                        last_emitted_index_by_slot,
                        dedupe_cache_by_slot,
                    );
                }
                None => {}
            }
        }
        QueuedBatchEvent::Batch(batch) => {
            let emits = reorder_state.push_batch(batch, now);
            worker_instance.process_reorder_emits(
                emits,
                last_emitted_index_by_slot,
                dedupe_cache_by_slot,
            );
        }
        QueuedBatchEvent::SlotTerminal(slot) => {
            let emits = reorder_state.on_terminal_slot(slot, now);
            worker_instance.process_reorder_emits(
                emits,
                last_emitted_index_by_slot,
                dedupe_cache_by_slot,
            );
            last_emitted_index_by_slot.retain(|key, _| key.slot != slot);
            dedupe_cache_by_slot.retain(|key, _| key.slot != slot);
        }
    }
}

/// Initialize the batch queue and worker thread for transaction notifications.
/// This is called internally and sets up the async processing infrastructure.
impl VaultMevService {
    fn initialize_batch_queue(self: &Arc<Self>) -> Result<()> {
        // Create bounded channels for payload and coverage events.
        let (batch_sender, batch_receiver) =
            bounded::<QueuedBatchEvent>(RELEVANT_BATCH_QUEUE_CAPACITY);
        let (coverage_sender, coverage_receiver) =
            bounded::<CoverageEvent>(COVERAGE_QUEUE_CAPACITY);

        if self.relevant_batch_queue.get().is_some() || self.coverage_queue.get().is_some() {
            return Err(err("vault-mev: notifier queues are already initialized"));
        }
        self.relevant_batch_queue
            .set(batch_sender)
            .map_err(|_| err("relevant batch queue already initialized"))?;
        self.coverage_queue
            .set(coverage_sender)
            .map_err(|_| err("coverage queue already initialized"))?;

        // Spawn worker thread to process batches off the critical path
        let worker_instance = Arc::clone(self);
        let handle = thread::Builder::new()
            .name("vault-mev-notifier".to_string())
            .spawn(move || {
                info!("vault-mev: notification worker thread started");
                let mut reorder_state = ReorderStateManager::default();
                let mut last_emitted_index_by_slot: HashMap<BankKey, usize> = HashMap::new();
                let mut dedupe_cache_by_slot: HashMap<BankKey, SlotDedupeCache> = HashMap::new();
                let mut coverage_connected = true;
                let mut batch_connected = true;
                while !worker_instance.exit.load(Ordering::Acquire) {
                    let drained = drain_priority_events(
                        &coverage_receiver,
                        &batch_receiver,
                        coverage_connected,
                        batch_connected,
                    );
                    if drained.coverage_disconnected {
                        coverage_connected = false;
                    }
                    if drained.batch_disconnected {
                        batch_connected = false;
                    }

                    let mut made_progress = false;
                    for event in drained.batch_events {
                        made_progress = true;
                        process_worker_batch_event(
                            &worker_instance,
                            &mut reorder_state,
                            &mut last_emitted_index_by_slot,
                            &mut dedupe_cache_by_slot,
                            event,
                        );
                    }
                    for coverage in drained.coverage_events {
                        made_progress = true;
                        process_worker_coverage_event(
                            &worker_instance,
                            &mut reorder_state,
                            &mut last_emitted_index_by_slot,
                            &mut dedupe_cache_by_slot,
                            coverage,
                        );
                    }
                    if made_progress {
                        process_worker_maintenance(
                            &worker_instance,
                            &mut reorder_state,
                            &mut last_emitted_index_by_slot,
                            &mut dedupe_cache_by_slot,
                            Instant::now(),
                        );
                        if !coverage_connected && !batch_connected {
                            info!("vault-mev: notification worker thread exiting");
                            break;
                        }
                        continue;
                    }

                    if !coverage_connected && !batch_connected {
                        info!("vault-mev: notification worker thread exiting");
                        break;
                    }

                    let coverage_never: Receiver<CoverageEvent> = crossbeam_channel::never();
                    let batch_never: Receiver<QueuedBatchEvent> = crossbeam_channel::never();
                    let coverage_wait = if coverage_connected {
                        &coverage_receiver
                    } else {
                        &coverage_never
                    };
                    let batch_wait = if batch_connected {
                        &batch_receiver
                    } else {
                        &batch_never
                    };

                    if let Some(timeout) = reorder_state.next_poll_timeout(Instant::now()) {
                        let timeout_receiver =
                            crossbeam_channel::after(timeout.min(Duration::from_millis(100)));
                        crossbeam_channel::select_biased! {
                            recv(batch_wait) -> msg => match msg {
                                Ok(event) => {
                                    process_worker_batch_event(
                                        &worker_instance,
                                        &mut reorder_state,
                                        &mut last_emitted_index_by_slot,
                                        &mut dedupe_cache_by_slot,
                                        event,
                                    );
                                    process_worker_maintenance(
                                        &worker_instance,
                                        &mut reorder_state,
                                        &mut last_emitted_index_by_slot,
                                        &mut dedupe_cache_by_slot,
                                        Instant::now(),
                                    );
                                }
                                Err(_) => batch_connected = false,
                            },
                            recv(coverage_wait) -> msg => match msg {
                                Ok(coverage) => {
                                    process_worker_coverage_event(
                                        &worker_instance,
                                        &mut reorder_state,
                                        &mut last_emitted_index_by_slot,
                                        &mut dedupe_cache_by_slot,
                                        coverage,
                                    );
                                    process_worker_maintenance(
                                        &worker_instance,
                                        &mut reorder_state,
                                        &mut last_emitted_index_by_slot,
                                        &mut dedupe_cache_by_slot,
                                        Instant::now(),
                                    );
                                }
                                Err(_) => coverage_connected = false,
                            },
                            recv(timeout_receiver) -> _ => {
                                process_worker_maintenance(
                                    &worker_instance,
                                    &mut reorder_state,
                                    &mut last_emitted_index_by_slot,
                                    &mut dedupe_cache_by_slot,
                                    Instant::now(),
                                );
                            }
                        }
                    } else {
                        let shutdown_poll = crossbeam_channel::after(Duration::from_millis(100));
                        crossbeam_channel::select_biased! {
                            recv(batch_wait) -> msg => match msg {
                                Ok(event) => {
                                    process_worker_batch_event(
                                        &worker_instance,
                                        &mut reorder_state,
                                        &mut last_emitted_index_by_slot,
                                        &mut dedupe_cache_by_slot,
                                        event,
                                    );
                                    process_worker_maintenance(
                                        &worker_instance,
                                        &mut reorder_state,
                                        &mut last_emitted_index_by_slot,
                                        &mut dedupe_cache_by_slot,
                                        Instant::now(),
                                    );
                                }
                                Err(_) => batch_connected = false,
                            },
                            recv(coverage_wait) -> msg => match msg {
                                Ok(coverage) => {
                                    process_worker_coverage_event(
                                        &worker_instance,
                                        &mut reorder_state,
                                        &mut last_emitted_index_by_slot,
                                        &mut dedupe_cache_by_slot,
                                        coverage,
                                    );
                                    process_worker_maintenance(
                                        &worker_instance,
                                        &mut reorder_state,
                                        &mut last_emitted_index_by_slot,
                                        &mut dedupe_cache_by_slot,
                                        Instant::now(),
                                    );
                                }
                                Err(_) => coverage_connected = false,
                            },
                            recv(shutdown_poll) -> _ => {}
                        }
                    }
                }
                info!("vault-mev: notification worker thread exiting");
            })
            .map_err(|e| err(format!("spawn notification worker failed: {e}")))?;

        self.worker_handles.lock().unwrap().push(handle);

        info!(
            "vault-mev: notifier queues initialized (batch_capacity={}, coverage_capacity={}, \
             batch_drain_burst={}, coverage_drain_burst={})",
            RELEVANT_BATCH_QUEUE_CAPACITY,
            COVERAGE_QUEUE_CAPACITY,
            BATCH_DRAIN_BURST,
            COVERAGE_DRAIN_BURST
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_account::{AccountSharedData, WritableAccount},
        solana_core::tx_submit_api::{
            LeaderSlotsResult, SubmitTransactionResult, WorkingBankAccountsCallback,
            WorkingBankAccountsResult, WorkingBankAccountsStatus,
        },
        std::{
            fs,
            path::PathBuf,
            time::{SystemTime, UNIX_EPOCH},
        },
        vault_mev_api::MemcmpFilter,
    };

    #[test]
    fn standing_followup_uses_first_lock_even_after_a_recorder_retry() {
        let timing = Some(SubmitTiming {
            first_lock_attempt_us: Some(10),
            first_locked_us: Some(20),
            locked_us: Some(100),
            ..SubmitTiming::default()
        });
        let status = SubmitTransactionStatus::Success;
        let before_lock = |us| followup_before_first_lock(Some(us), Some(10), timing, status);
        assert_eq!(before_lock(25), Some(true));
        assert_eq!(before_lock(50), Some(false));
        assert_eq!(before_lock(30), None);
    }

    #[test]
    fn standing_followup_distinguishes_an_observed_lock_refusal_from_missing_timing() {
        let timing = Some(SubmitTiming {
            first_lock_attempt_us: Some(10),
            ..SubmitTiming::default()
        });
        let status = SubmitTransactionStatus::AccountInUse;
        assert_eq!(
            followup_before_first_lock(Some(50), Some(10), timing, status),
            Some(true),
        );
        assert_eq!(
            followup_before_first_lock(Some(50), Some(10), None, status),
            None,
        );
        assert_eq!(
            followup_before_first_lock(
                Some(50),
                Some(10),
                timing,
                SubmitTransactionStatus::ExecutionFailed,
            ),
            None,
        );
    }

    fn tx_account(pubkey: Pubkey, owner: Pubkey, data: &[u8]) -> TransactionAccountInfo {
        let mut account = AccountSharedData::new(1, data.len(), &owner);
        account.set_data_from_slice(data);
        TransactionAccountInfo { pubkey, account }
    }

    fn temp_config_path(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "vault-mev-{name}-{}-{nanos}.json5",
            std::process::id()
        ))
    }

    #[test]
    fn alpenglow_handoff_rewinds_standing_clock_and_fences_old_work() {
        let service = VaultMevService::new(&test_config());
        let old_generation = service.standing_generation.load(Ordering::Acquire);
        service.latest_slot.store(150, Ordering::Relaxed);
        let cancel = Arc::new(AtomicBool::new(false));
        service
            .held_submissions
            .lock()
            .unwrap()
            .insert(99, (Default::default(), cancel.clone()));
        let initial_ready = Arc::new(AtomicBool::new(false));
        service
            .initial_standing_results
            .lock()
            .unwrap()
            .insert(98, initial_ready.clone());
        service
            .standing
            .register(
                Default::default(),
                98,
                Arc::new(vec![]),
                0,
                vault_mev_api::StandingPolicy {
                    until_slot: 160,
                    max_attempts: 5,
                    watch: vec![[7; 32].into()],
                },
                None,
                150,
            )
            .unwrap();
        service.reset_standing_for_alpenglow(100);
        assert_eq!(
            service.pending_handoff_notices.lock().unwrap().len(),
            1,
            "replay must queue cancellation without performing IPC"
        );
        service.flush_handoff_notices();
        assert_eq!(
            service.pending_handoff_notices.lock().unwrap().len(),
            1,
            "cancellation must wait for the initial result"
        );
        initial_ready.store(true, Ordering::Release);
        service.flush_handoff_notices();
        assert!(service.pending_handoff_notices.lock().unwrap().is_empty());
        assert!(cancel.load(Ordering::Acquire));
        assert_eq!(service.latest_slot.load(Ordering::Relaxed), 100);
        service.process_slot_update(QueuedSlotUpdate {
            bank_event: None,
            generation: old_generation,
            slot: 150,
            parent: Some(149),
            status: SlotStatus::Processed,
        });
        assert_eq!(
            service.latest_slot.load(Ordering::Relaxed),
            100,
            "queued Tower events cannot restore the old clock"
        );
        let generation = service.standing_generation.load(Ordering::Acquire);
        service.process_slot_update(QueuedSlotUpdate {
            bank_event: None,
            generation,
            slot: 102,
            parent: Some(101),
            status: SlotStatus::Processed,
        });
        service.process_slot_update(QueuedSlotUpdate {
            bank_event: None,
            generation,
            slot: 101,
            parent: Some(100),
            status: SlotStatus::Processed,
        });
        assert_eq!(
            service.latest_slot.load(Ordering::Relaxed),
            102,
            "ordinary out-of-order updates stay monotonic"
        );
        let policy = || vault_mev_api::StandingPolicy {
            until_slot: 104,
            max_attempts: 5,
            watch: vec![[7; 32].into()],
        };
        let initial = submit_result_message(
            1,
            LeaderSubmitTransactionResult {
                bank_id: None,
                status: SubmitTransactionStatus::ExecutionFailed,
                slot: 101,
                units_consumed: 0,
                profit_lamports: None,
                net_profit_lamports: None,
                priority_fee_payment: None,
                cost_refund_watch: None,
                err: Some("Custom(6001)".into()),
                failure_provenance: None,
                signature: None,
                untouched_lock_conflict: false,
                bundle_lock_blockers: Vec::new(),
                bank_lock_blockers: None,
            },
        );
        let _handoff = service.standing_handoff.read().unwrap();
        assert!(!service.register_standing(
            Default::default(),
            1,
            Arc::new(vec![]),
            0,
            policy(),
            SubmitTransactionStatus::ExecutionFailed,
            &initial,
            false,
            &[],
            None,
            None,
            old_generation,
            0,
            false,
        ));
        assert!(service.register_standing(
            Default::default(),
            1,
            Arc::new(vec![]),
            0,
            policy(),
            SubmitTransactionStatus::ExecutionFailed,
            &initial,
            false,
            &[],
            None,
            None,
            generation,
            0,
            false,
        ));
        assert!(service.standing.expire(102).is_empty());
    }

    #[test]
    #[ignore = "requires a generated validator config in VAULT_TEST_CONFIG"]
    fn vault_program_index_accepts_generated_rules() {
        let path = std::env::var("VAULT_TEST_CONFIG").unwrap();
        let config = load_config(Path::new(&path)).unwrap();
        assert!(!config.program_accounts.is_empty());
        validate_program_accounts(&config.program_accounts).unwrap();
    }

    #[test]
    fn vault_program_index_is_opt_in_and_rejects_bad_config() {
        let config: Config = json5::from_str("{ipc_control_path: 'control'}").unwrap();
        assert!(config.program_accounts.is_empty());
        let program = Pubkey::new_unique();
        let parse = |rule: &str| {
            let text = format!("{{ipc_control_path:'control', program_accounts:[{rule}]}}");
            json5::from_str::<Config>(&text)
        };
        let rule = format!("program:'{program}',data_size:64");
        let text =
            format!("{{{rule},memcmp:[[2,[5,6]]],partition_pubkey_offset:32,protected:true}}");
        let mut rules = parse(&text).unwrap().program_accounts;
        validate_program_accounts(&rules).unwrap();
        assert_eq!(rules[0].program, program);
        assert!(rules[0].protected);
        assert_eq!(rules[0].memcmp, [(2, vec![5, 6])]);
        let bulk = parse(&format!("{{{rule},data_slice:[0,0]}}")).unwrap();
        assert!(!bulk.program_accounts[0].protected);
        rules.extend(bulk.program_accounts);
        assert!(validate_program_accounts(&rules).is_err());
        for extra in [
            "partition_pubkey_offset:33",
            "memcmp:[[63,[1,2]]]",
            "memcmp:[[0,[]]]",
            "memcmp:[[0,[1]],[1,[2]],[2,[3]],[3,[4]]]",
        ] {
            let bad = parse(&format!("{{{rule},{extra}}}")).unwrap();
            assert!(
                validate_program_accounts(&bad.program_accounts).is_err(),
                "{extra}"
            );
        }
        assert!(parse("{program:'invalid'}").is_err());
        assert!(parse(&format!("{{{rule},typo:true}}")).is_err());
        assert!(parse(&format!("{{{rule},memcmp:[[0,[256]]]}}")).is_err());
    }

    fn test_config() -> Config {
        Config {
            ipc_control_path: String::new(),
            metrics_port: None,
            metrics_bind_ip: default_metrics_bind_ip(),
            get_account_socket: get_account_socket::GetAccountSocketConfig::default(),
            arber_program_index: Vec::new(),
            program_accounts: Vec::new(),
            snapshot_new_subscribed_accounts_max: default_snapshot_new_subscribed_accounts_max(),
        }
    }

    extern "C" fn test_submit(
        _tx: *const u8,
        _len: usize,
        _enqueue: bool,
        _simulate: bool,
        _threshold: u16,
    ) -> SubmitTransactionResult {
        SubmitTransactionResult {
            status: SubmitTransactionStatus::NotInitialized,
        }
    }

    extern "C" fn test_identity(out: *mut u8) -> SubmitTransactionResult {
        if !out.is_null() {
            // Safety: this test API obeys the production contract of a 32-byte output buffer.
            unsafe { ptr::copy_nonoverlapping([2u8; 32].as_ptr(), out, 32) };
        }
        SubmitTransactionResult {
            status: SubmitTransactionStatus::Success,
        }
    }

    extern "C" fn test_not_initialized_blockhash(_out: *mut u8) -> SubmitTransactionResult {
        SubmitTransactionResult {
            status: SubmitTransactionStatus::NotInitialized,
        }
    }

    extern "C" fn test_zero_profit() -> i64 {
        0
    }

    extern "C" fn test_zero_sequence() -> u64 {
        0
    }

    extern "C" fn test_leader_slots_failure(_out: *mut u64, _max_len: usize) -> LeaderSlotsResult {
        LeaderSlotsResult {
            status: SubmitTransactionStatus::RecordFailed,
            identity: [2u8; 32],
            current_epoch: 0,
            current_len: 0,
            next_epoch: 0,
            next_len: 0,
            written: 0,
        }
    }

    #[cfg(target_os = "linux")]
    extern "C" fn test_empty_leader_slots(_out: *mut u64, _max_len: usize) -> LeaderSlotsResult {
        LeaderSlotsResult {
            status: SubmitTransactionStatus::Success,
            identity: [2u8; 32],
            current_epoch: 1,
            current_len: 0,
            next_epoch: 2,
            next_len: 0,
            written: 0,
        }
    }

    fn test_simulate(
        _session: &mut ValidatorSimulationSession,
        _tx: Vec<u8>,
        _sig_verify: bool,
        _replace_recent_blockhash: bool,
        _record_full_logs: bool,
        _post_accounts: Vec<Pubkey>,
    ) -> LeaderSimulateTransactionResult {
        LeaderSimulateTransactionResult {
            status: SubmitTransactionStatus::NotInitialized,
            slot: 0,
            is_leader: false,
            units_consumed: 0,
            loaded_accounts_data_size: 0,
            fee: None,
            err: Some("tx-submit API not initialized".to_string()),
            logs: Vec::new(),
            failure_provenance: None,
            post_accounts: Vec::new(),
            timing_summary: None,
        }
    }

    static PRIORITY_CONTROL_TEST_LOCK: Mutex<()> = Mutex::new(());
    static PRIORITY_SIMULATION_STARTED: AtomicU64 = AtomicU64::new(0);
    static PRIORITY_SIMULATION_RELEASE: AtomicBool = AtomicBool::new(false);
    static PRIORITY_SUBMIT_CALLS: AtomicU64 = AtomicU64::new(0);

    struct PriorityTestCleanup(Arc<VaultMevService>);

    impl Drop for PriorityTestCleanup {
        fn drop(&mut self) {
            PRIORITY_SIMULATION_RELEASE.store(true, Ordering::Release);
            self.0.shutdown();
            self.0.join().unwrap();
        }
    }

    fn wait_for_priority_count(counter: &AtomicU64, expected: u64) {
        let start = Instant::now();
        while counter.load(Ordering::Acquire) != expected {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "worker did not progress"
            );
            thread::yield_now();
        }
    }

    #[test]
    fn parallel_simulations_and_submit_bypass_administration() {
        let _guard = PRIORITY_CONTROL_TEST_LOCK.lock().unwrap();
        PRIORITY_SIMULATION_STARTED.store(0, Ordering::Release);
        PRIORITY_SIMULATION_RELEASE.store(false, Ordering::Release);
        PRIORITY_SUBMIT_CALLS.store(0, Ordering::Release);
        let service = Arc::new(VaultMevService::new(&test_config()));
        let _cleanup = PriorityTestCleanup(Arc::clone(&service));
        assert!(
            service
                .tx_api
                .set(ValidatorTxApi {
                    get_bank_context: test_bank_context,
                    submit_transaction_when_leader_detailed: counting_test_submit_detailed,
                    simulate_transaction_when_leader: blocking_test_simulate,
                    ..failing_refresh_api()
                })
                .is_ok()
        );
        service.spawn_transaction_workers().unwrap();
        service.spawn_outbound_worker().unwrap();
        let (updates, updates_rx) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        let (results, results_rx) = ipc_channel::ipc::channel().unwrap();
        let session_id = [27; 16];
        service.install_open_stream(
            session_id,
            "test".into(),
            updates,
            results,
            vec![],
            vec![],
            vec![],
        );
        let SimulationStreamMessage::Opened {
            transaction_channels,
            ..
        } = results_rx.try_recv_timeout(Duration::from_secs(5)).unwrap()
        else {
            panic!("missing transaction channel handshake")
        };
        updates_rx.try_recv_timeout(Duration::from_secs(5)).unwrap();

        // Even an administration operation holding its mutation lock cannot
        // prevent either simulation receiver or the submit receiver progressing.
        let admin_guard = service.stream_state_lock.lock().unwrap();
        for (index, sender) in transaction_channels.simulations.iter().enumerate() {
            sender
                .send(SimulateTxRequest {
                    session_id,
                    request_id: index as u64,
                    tx: vec![],
                    sig_verify: false,
                    replace_recent_blockhash: false,
                    result_mode: SimulationResultMode::Classification,
                    post_accounts: Vec::new(),
                })
                .unwrap();
        }
        wait_for_priority_count(&PRIORITY_SIMULATION_STARTED, 2);
        transaction_channels
            .submit
            .send(SubmitTxRequest {
                pay_profit_as_priority_fee: false,
                priority: 0,
                session_id,
                request_id: 7,
                tx: vec![],
                simulate: false,
                threshold_bps: 1_000,
                standing: None,
            })
            .unwrap();
        wait_for_priority_count(&PRIORITY_SUBMIT_CALLS, 1);
        drop(admin_guard);
        service.handle_control_message(ControlMessage::SetFilters {
            session_id,
            request_id: 3,
            filters: vec![],
        });
        let frame = updates_rx.try_recv_timeout(Duration::from_secs(5)).unwrap();
        let update: UpdateMessage = bincode::deserialize(&frame).unwrap();
        assert!(matches!(update.content, MessageContent::ControlApplied(_)));
        assert!(!PRIORITY_SIMULATION_RELEASE.load(Ordering::Acquire));

        // Requests carrying an obsolete session never enter either execution API.
        service.handle_submit_tx_request(SubmitTxRequest {
            pay_profit_as_priority_fee: false,
            priority: 0,
            session_id: [28; 16],
            request_id: 8,
            tx: vec![],
            simulate: false,
            threshold_bps: 1_000,
            standing: None,
        });
        let mut session = ValidatorSimulationSession::with_cache_budget_share(2);
        service.handle_simulate_tx_request(
            &mut session,
            SimulateTxRequest {
                session_id: [28; 16],
                request_id: 4,
                tx: vec![],
                sig_verify: false,
                replace_recent_blockhash: false,
                result_mode: SimulationResultMode::Classification,
                post_accounts: Vec::new(),
            },
        );
        assert_eq!(PRIORITY_SUBMIT_CALLS.load(Ordering::Acquire), 1);
        assert_eq!(PRIORITY_SIMULATION_STARTED.load(Ordering::Acquire), 2);

        PRIORITY_SIMULATION_RELEASE.store(true, Ordering::Release);
        let mut ids = Vec::new();
        let mut submit_results = Vec::new();
        while ids.len() < 2 || submit_results.is_empty() {
            match results_rx.try_recv_timeout(Duration::from_secs(5)).unwrap() {
                SimulationStreamMessage::Response {
                    session_id: response_session,
                    update,
                } => {
                    assert_eq!(response_session, session_id);
                    ids.push(update.request_id);
                }
                SimulationStreamMessage::SubmitResult {
                    session_id: response_session,
                    result,
                } => {
                    assert_eq!(response_session, session_id);
                    submit_results.push(result);
                }
                SimulationStreamMessage::Opened { .. } => panic!("unexpected second handshake"),
            }
        }
        ids.sort_unstable();
        assert_eq!(ids, [0, 1]);
        // The admitted submission reported its terminal outcome with its request id; the
        // obsolete-session submission produced nothing.
        assert_eq!(submit_results.len(), 1);
        assert_eq!(submit_results[0].request_id, 7);
        assert_eq!(submit_results[0].status, "success");
        assert_eq!(submit_results[0].slot, 99);
        assert_eq!(submit_results[0].units_consumed, 123);
        service.close_updates_stream_for_session(Some(session_id), "test disconnect");
        assert!(!service.transaction_session_is_active(session_id));
    }

    static STANDING_SUBMIT_CALLS: AtomicU64 = AtomicU64::new(0);

    /// Reverts on the profit guard twice, then lands: the shape of a standing envelope whose
    /// edge appears on the third touch.
    fn standing_test_submit_detailed(
        _tx: Vec<u8>,
        _simulate: bool,
        _cancel: Option<Arc<AtomicBool>>,
        _options: SubmitOptions,
    ) -> LeaderSubmitTransactionResult {
        let call = STANDING_SUBMIT_CALLS.fetch_add(1, Ordering::Relaxed);
        if call < 2 {
            LeaderSubmitTransactionResult {
                bank_id: None,
                status: SubmitTransactionStatus::ExecutionFailed,
                slot: 100,
                units_consumed: 50_000,
                profit_lamports: None,
                net_profit_lamports: None,
                priority_fee_payment: None,
                cost_refund_watch: None,
                err: Some("InstructionError(2, Custom(6001))".to_string()),
                failure_provenance: None,
                signature: Some("standing-signature".to_string()),
                untouched_lock_conflict: false,
                bundle_lock_blockers: Vec::new(),
                bank_lock_blockers: None,
            }
        } else {
            LeaderSubmitTransactionResult {
                bank_id: None,
                status: SubmitTransactionStatus::Success,
                slot: 101,
                units_consumed: 60_000,
                profit_lamports: Some(9_000),
                net_profit_lamports: None,
                priority_fee_payment: None,
                cost_refund_watch: None,
                err: None,
                failure_provenance: None,
                signature: Some("standing-signature".to_string()),
                untouched_lock_conflict: false,
                bundle_lock_blockers: Vec::new(),
                bank_lock_blockers: None,
            }
        }
    }

    fn standing_touch_batch(
        slot: Slot,
        producer_source: TxWithAccountsProducerSource,
        written: Pubkey,
    ) -> TransactionWithAccountsBatch {
        TransactionWithAccountsBatch {
            bank: None,
            writable_accounts: vec![vec![TransactionAccountInfo {
                pubkey: written,
                account: AccountSharedData::default(),
            }]],
            transaction_index: vec![Some(3)],
            ..coverage_batch(
                slot,
                TransactionLeaderStatus::LeaderBanking,
                producer_source,
            )
        }
    }

    fn next_submit_result(
        results_rx: &ipc_channel::ipc::IpcReceiver<SimulationStreamMessage>,
        session_id: StreamSessionId,
    ) -> SubmitTxResult {
        loop {
            match results_rx.try_recv_timeout(Duration::from_secs(5)).unwrap() {
                SimulationStreamMessage::SubmitResult {
                    session_id: response_session,
                    result,
                } => {
                    assert_eq!(response_session, session_id);
                    return result;
                }
                SimulationStreamMessage::Response { .. } => continue,
                SimulationStreamMessage::Opened { .. } => panic!("unexpected second handshake"),
            }
        }
    }

    static LOCK_WAITS_SEEN: Mutex<Vec<Option<Duration>>> = Mutex::new(Vec::new());

    /// Times out on its locks twice, then lands: a standing envelope on a contended pool.
    fn lock_then_land_submit_detailed(
        _tx: Vec<u8>,
        _simulate: bool,
        _cancel: Option<Arc<AtomicBool>>,
        _options: SubmitOptions,
    ) -> LeaderSubmitTransactionResult {
        assert_eq!(
            _options.until_slot,
            _options.lock_wait.map(|_| 103),
            "initial and unprepared standing retries carry the policy expiry; one-shots do not"
        );
        assert_eq!(
            _options.pay_profit_as_priority_fee,
            _options.lock_wait.is_some()
        );
        let mut seen = LOCK_WAITS_SEEN.lock().unwrap();
        seen.push(_options.lock_wait);
        let call = seen.len();
        drop(seen);
        if call <= 2 {
            LeaderSubmitTransactionResult {
                bank_id: None,
                status: SubmitTransactionStatus::AccountInUse,
                slot: 100,
                units_consumed: 0,
                profit_lamports: None,
                net_profit_lamports: None,
                priority_fee_payment: None,
                cost_refund_watch: None,
                err: Some("account in use for the whole retry window".to_string()),
                failure_provenance: None,
                signature: Some("locked-signature".to_string()),
                untouched_lock_conflict: false,
                bundle_lock_blockers: Vec::new(),
                bank_lock_blockers: None,
            }
        } else {
            LeaderSubmitTransactionResult {
                bank_id: None,
                status: SubmitTransactionStatus::Success,
                slot: 100,
                units_consumed: 60_000,
                profit_lamports: Some(7_000),
                net_profit_lamports: None,
                priority_fee_payment: None,
                cost_refund_watch: None,
                err: None,
                failure_provenance: None,
                signature: Some("locked-signature".to_string()),
                untouched_lock_conflict: false,
                bundle_lock_blockers: Vec::new(),
                bank_lock_blockers: None,
            }
        }
    }

    #[test]
    fn a_locked_standing_submission_waits_for_a_touch_on_a_short_lock_wait() {
        let _guard = PRIORITY_CONTROL_TEST_LOCK.lock().unwrap();
        LOCK_WAITS_SEEN.lock().unwrap().clear();
        let service = Arc::new(VaultMevService::new(&test_config()));
        let _cleanup = PriorityTestCleanup(Arc::clone(&service));
        assert!(
            service
                .tx_api
                .set(ValidatorTxApi {
                    get_bank_context: test_bank_context,
                    submit_transaction_when_leader_detailed: lock_then_land_submit_detailed,
                    ..failing_refresh_api()
                })
                .is_ok()
        );
        service.spawn_transaction_workers().unwrap();
        service.spawn_outbound_worker().unwrap();
        let (updates, updates_rx) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        let (results, results_rx) = ipc_channel::ipc::channel().unwrap();
        let session_id = [31; 16];
        service.install_open_stream(
            session_id,
            "test".into(),
            updates,
            results,
            vec![],
            vec![],
            vec![],
        );
        let SimulationStreamMessage::Opened {
            transaction_channels,
            ..
        } = results_rx.try_recv_timeout(Duration::from_secs(5)).unwrap()
        else {
            panic!("missing transaction channel handshake")
        };
        updates_rx.try_recv_timeout(Duration::from_secs(5)).unwrap();
        service.latest_slot.store(100, Ordering::Relaxed);

        // One attempt only: landing on the third execution proves the two lock timeouts spent
        // none of it. Lock timeouts are not retried on a timer: each re-execution below is the
        // lock holder's commit touching the watched pool.
        let watched = Pubkey::new_unique();
        transaction_channels
            .submit
            .send(SubmitTxRequest {
                pay_profit_as_priority_fee: true,
                priority: 0,
                session_id,
                request_id: 31,
                tx: vec![5],
                simulate: false,
                threshold_bps: 0,
                standing: Some(vault_mev_api::StandingPolicy {
                    until_slot: 103,
                    max_attempts: 1,
                    watch: vec![watched],
                }),
            })
            .unwrap();
        let initial = next_submit_result(&results_rx, session_id);
        assert_eq!(initial.request_id, 31);
        assert_eq!(initial.status, "account_in_use");
        assert_eq!(initial.attempt, 0);
        assert!(initial.standing, "a locked initial submission stands");
        thread::sleep(Duration::from_millis(50));
        assert_eq!(
            LOCK_WAITS_SEEN.lock().unwrap().len(),
            1,
            "no timed lock retry"
        );

        let touch = || {
            service.notify_transaction_batch_direct(standing_touch_batch(
                100,
                TxWithAccountsProducerSource::LeaderBankingEarly,
                watched,
            ))
        };
        touch();
        let still_locked = next_submit_result(&results_rx, session_id);
        assert_eq!(still_locked.request_id, 31);
        assert_eq!(still_locked.attempt, 1);
        assert_eq!(still_locked.status, "account_in_use");
        assert!(still_locked.standing, "a lock timeout spends no attempt");

        touch();
        let landed = next_submit_result(&results_rx, session_id);
        assert_eq!(landed.request_id, 31);
        assert_eq!(landed.attempt, 2);
        assert_eq!(landed.status, "success");
        assert!(!landed.standing);
        assert!(service.standing.is_empty());

        // The initial submission asked tx-submit for the standing lock wait; re-executions on
        // the executor (no prepared transaction in this test: the bytes path) for the shorter
        // execution lock wait.
        let initial_wait = Some(standing::standing_lock_wait());
        let execution_wait = Some(standing::standing_execution_lock_wait());
        assert_eq!(
            *LOCK_WAITS_SEEN.lock().unwrap(),
            vec![initial_wait, execution_wait, execution_wait]
        );

        // A one-shot submission keeps tx-submit's configured window.
        transaction_channels
            .submit
            .send(SubmitTxRequest {
                pay_profit_as_priority_fee: false,
                priority: 0,
                session_id,
                request_id: 32,
                tx: vec![6],
                simulate: false,
                threshold_bps: 0,
                standing: None,
            })
            .unwrap();
        let one_shot = next_submit_result(&results_rx, session_id);
        assert_eq!(one_shot.request_id, 32);
        assert_eq!(LOCK_WAITS_SEEN.lock().unwrap().last().copied(), Some(None));
    }

    static BUNDLE_LOCK_HELD: AtomicBool = AtomicBool::new(true);
    static BUNDLE_LOCKED_SUBMITS: AtomicUsize = AtomicUsize::new(0);
    const BUNDLE_LOCKED_VAULT: Pubkey = Pubkey::new_from_array([42; 32]);

    static BUNDLE_LOCKED_INITIAL_FAILS_FAST: AtomicBool = AtomicBool::new(false);

    /// Refused on a queued bundle's lock on one vault, then lands.
    fn bundle_locked_then_land_submit_detailed(
        _tx: Vec<u8>,
        _simulate: bool,
        _cancel: Option<Arc<AtomicBool>>,
        _options: SubmitOptions,
    ) -> LeaderSubmitTransactionResult {
        let landed = BUNDLE_LOCKED_SUBMITS.fetch_add(1, Ordering::AcqRel) > 0;
        if !landed {
            BUNDLE_LOCKED_INITIAL_FAILS_FAST
                .store(_options.bundle_conflict_fails_fast, Ordering::Release);
        }
        LeaderSubmitTransactionResult {
            bank_id: None,
            status: if landed {
                SubmitTransactionStatus::Success
            } else {
                SubmitTransactionStatus::AccountInUse
            },
            slot: 100,
            units_consumed: 0,
            profit_lamports: None,
            net_profit_lamports: None,
            priority_fee_payment: None,
            cost_refund_watch: None,
            err: (!landed).then(|| "account in use for the whole retry window".to_string()),
            failure_provenance: None,
            signature: Some("bundle-locked-signature".to_string()),
            untouched_lock_conflict: !landed,
            bundle_lock_blockers: if landed {
                Vec::new()
            } else {
                vec![BundleLockBlocker {
                    pubkey: BUNDLE_LOCKED_VAULT,
                    writable: true,
                }]
            },
            bank_lock_blockers: None,
        }
    }

    fn bundle_lock_test_held(blockers: &[BundleLockBlocker]) -> Vec<bool> {
        let held = BUNDLE_LOCK_HELD.load(Ordering::Acquire);
        blockers
            .iter()
            .map(|blocker| held && blocker.pubkey == BUNDLE_LOCKED_VAULT)
            .collect()
    }

    /// A refused standing submission can retry when a queued bundle releases its locks.
    #[test]
    fn a_standing_copy_refused_on_bundle_locks_runs_when_the_locker_releases_them() {
        let _guard = PRIORITY_CONTROL_TEST_LOCK.lock().unwrap();
        BUNDLE_LOCK_HELD.store(true, Ordering::Release);
        BUNDLE_LOCKED_SUBMITS.store(0, Ordering::Release);
        let service = Arc::new(VaultMevService::new(&test_config()));
        let _cleanup = PriorityTestCleanup(Arc::clone(&service));
        assert!(service.standing.bundle_release_wake());
        assert!(
            service
                .tx_api
                .set(ValidatorTxApi {
                    get_bank_context: test_bank_context,
                    submit_transaction_when_leader_detailed:
                        bundle_locked_then_land_submit_detailed,
                    bundle_lock_blockers_held: bundle_lock_test_held,
                    ..failing_refresh_api()
                })
                .is_ok()
        );
        service.spawn_transaction_workers().unwrap();
        service.spawn_outbound_worker().unwrap();
        let (updates, updates_rx) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        let (results, results_rx) = ipc_channel::ipc::channel().unwrap();
        let session_id = [33; 16];
        service.install_open_stream(
            session_id,
            "test".into(),
            updates,
            results,
            vec![],
            vec![],
            vec![],
        );
        let SimulationStreamMessage::Opened {
            transaction_channels,
            ..
        } = results_rx.try_recv_timeout(Duration::from_secs(5)).unwrap()
        else {
            panic!("missing transaction channel handshake")
        };
        updates_rx.try_recv_timeout(Duration::from_secs(5)).unwrap();
        service.latest_slot.store(100, Ordering::Relaxed);

        let watched = BUNDLE_LOCKED_VAULT;
        transaction_channels
            .submit
            .send(SubmitTxRequest {
                pay_profit_as_priority_fee: false,
                priority: 0,
                session_id,
                request_id: 33,
                tx: vec![7],
                simulate: false,
                threshold_bps: 0,
                standing: Some(vault_mev_api::StandingPolicy {
                    until_slot: 103,
                    max_attempts: 1,
                    watch: vec![watched],
                }),
            })
            .unwrap();
        let initial = next_submit_result(&results_rx, session_id);
        assert_eq!(initial.request_id, 33);
        assert_eq!(initial.status, "account_in_use");
        assert!(initial.standing);
        // It will stand and wait for the release, so it gave up at once on the bundle's locks,
        // and its error names them for the client.
        assert!(BUNDLE_LOCKED_INITIAL_FAILS_FAST.load(Ordering::Acquire));
        assert_eq!(
            initial.err.as_deref(),
            Some(
                format!(
                    "account in use for the whole retry window; bundle_lock_blockers={}:w",
                    BUNDLE_LOCKED_VAULT
                )
                .as_str()
            )
        );
        // Held: no timed retry, and a touch (another bundle's commit on the vault) is parked.
        thread::sleep(Duration::from_millis(20));
        service.notify_transaction_batch_direct(standing_touch_batch(
            100,
            TxWithAccountsProducerSource::LeaderBundleEarly,
            watched,
        ));
        thread::sleep(Duration::from_millis(20));
        assert_eq!(BUNDLE_LOCKED_SUBMITS.load(Ordering::Acquire), 1);
        assert_eq!(service.standing.len(), 1);

        // The bundle stage releases the vault: the copy runs, on its one attempt.
        BUNDLE_LOCK_HELD.store(false, Ordering::Release);
        let landed = next_submit_result(&results_rx, session_id);
        assert_eq!(landed.request_id, 33);
        assert_eq!(landed.attempt, 1);
        assert_eq!(landed.status, "success");
        assert!(!landed.standing);
        assert_eq!(BUNDLE_LOCKED_SUBMITS.load(Ordering::Acquire), 2);
        assert!(service.standing.is_empty());
    }

    static BANK_LOCKED_SUBMITS: AtomicUsize = AtomicUsize::new(0);
    static BANK_LOCK_HELD: AtomicBool = AtomicBool::new(true);
    const BANK_LOCKED_VAULT: Pubkey = Pubkey::new_from_array([43; 32]);
    const BANK_LOCKED_BANK_ID: u64 = 9;

    /// Refused on the leader bank's own lock on one vault (another batch held it), then lands.
    fn bank_locked_then_land_submit_detailed(
        _tx: Vec<u8>,
        _simulate: bool,
        _cancel: Option<Arc<AtomicBool>>,
        _options: SubmitOptions,
    ) -> LeaderSubmitTransactionResult {
        let landed = BANK_LOCKED_SUBMITS.fetch_add(1, Ordering::AcqRel) > 0;
        LeaderSubmitTransactionResult {
            bank_id: Some(BANK_LOCKED_BANK_ID),
            status: if landed {
                SubmitTransactionStatus::Success
            } else {
                SubmitTransactionStatus::AccountInUse
            },
            slot: 100,
            units_consumed: 0,
            profit_lamports: None,
            net_profit_lamports: None,
            priority_fee_payment: None,
            cost_refund_watch: None,
            err: (!landed).then(|| "account in use for the whole retry window".to_string()),
            failure_provenance: None,
            signature: Some("bank-locked-signature".to_string()),
            untouched_lock_conflict: false,
            bundle_lock_blockers: Vec::new(),
            bank_lock_blockers: (!landed).then(|| {
                vec![BundleLockBlocker {
                    pubkey: BANK_LOCKED_VAULT,
                    writable: true,
                }]
            }),
        }
    }

    fn bank_lock_test_held(bank_id: u64, blockers: &[BundleLockBlocker]) -> Option<Vec<bool>> {
        assert_eq!(bank_id, BANK_LOCKED_BANK_ID);
        let held = BANK_LOCK_HELD.load(Ordering::Acquire);
        Some(
            blockers
                .iter()
                .map(|blocker| held && blocker.pubkey == BANK_LOCKED_VAULT)
                .collect(),
        )
    }

    /// A refused standing submission can retry when the bank releases its locks.
    #[test]
    fn a_standing_copy_refused_on_bank_locks_runs_when_the_bank_releases_them() {
        let _guard = PRIORITY_CONTROL_TEST_LOCK.lock().unwrap();
        BANK_LOCK_HELD.store(true, Ordering::Release);
        BANK_LOCKED_SUBMITS.store(0, Ordering::Release);
        let service = Arc::new(VaultMevService::new(&test_config()));
        let _cleanup = PriorityTestCleanup(Arc::clone(&service));
        assert!(service.standing.bank_release_wake());
        assert!(
            service
                .tx_api
                .set(ValidatorTxApi {
                    get_bank_context: test_bank_context,
                    submit_transaction_when_leader_detailed: bank_locked_then_land_submit_detailed,
                    bank_lock_blockers_held: bank_lock_test_held,
                    ..failing_refresh_api()
                })
                .is_ok()
        );
        service.spawn_transaction_workers().unwrap();
        service.spawn_outbound_worker().unwrap();
        let (updates, updates_rx) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        let (results, results_rx) = ipc_channel::ipc::channel().unwrap();
        let session_id = [34; 16];
        service.install_open_stream(
            session_id,
            "test".into(),
            updates,
            results,
            vec![],
            vec![],
            vec![],
        );
        let SimulationStreamMessage::Opened {
            transaction_channels,
            ..
        } = results_rx.try_recv_timeout(Duration::from_secs(5)).unwrap()
        else {
            panic!("missing transaction channel handshake")
        };
        updates_rx.try_recv_timeout(Duration::from_secs(5)).unwrap();
        service.latest_slot.store(100, Ordering::Relaxed);

        let watched = BANK_LOCKED_VAULT;
        transaction_channels
            .submit
            .send(SubmitTxRequest {
                pay_profit_as_priority_fee: false,
                priority: 0,
                session_id,
                request_id: 34,
                tx: vec![7],
                simulate: false,
                threshold_bps: 0,
                standing: Some(vault_mev_api::StandingPolicy {
                    until_slot: 103,
                    max_attempts: 1,
                    watch: vec![watched],
                }),
            })
            .unwrap();
        let initial = next_submit_result(&results_rx, session_id);
        assert_eq!(initial.request_id, 34);
        assert_eq!(initial.status, "account_in_use");
        assert!(initial.standing);
        assert_eq!(
            initial.err.as_deref(),
            Some("account in use for the whole retry window"),
            "bank-lock blockers are not appended: there is nothing to route around"
        );
        // Held: no timed retry, and a touch (a commit on the vault) is parked.
        thread::sleep(Duration::from_millis(20));
        service.notify_transaction_batch_direct(standing_touch_batch(
            100,
            TxWithAccountsProducerSource::LeaderBankingEarly,
            watched,
        ));
        thread::sleep(Duration::from_millis(20));
        assert_eq!(BANK_LOCKED_SUBMITS.load(Ordering::Acquire), 1);
        assert_eq!(service.standing.len(), 1);

        // The holder's batch unlocks: the copy runs, on its one attempt.
        BANK_LOCK_HELD.store(false, Ordering::Release);
        let landed = next_submit_result(&results_rx, session_id);
        assert_eq!(landed.request_id, 34);
        assert_eq!(landed.attempt, 1);
        assert_eq!(landed.status, "success");
        assert!(!landed.standing);
        assert_eq!(BANK_LOCKED_SUBMITS.load(Ordering::Acquire), 2);
        assert!(service.standing.is_empty());
    }

    static BANK_WAKES_ENABLED: AtomicBool = AtomicBool::new(true);
    static BAM_TEST_BANK_RELEASES: AccountLockReleases = AccountLockReleases::new();

    fn bank_wakes_enabled_flag() -> bool {
        BANK_WAKES_ENABLED.load(Ordering::Acquire)
    }

    fn bam_test_bank_lock_watch() -> Option<&'static AccountLockReleases> {
        Some(&BAM_TEST_BANK_RELEASES)
    }

    #[test]
    fn bam_ownership_fences_bank_release_wakes_and_drops_watcher() {
        let _guard = PRIORITY_CONTROL_TEST_LOCK.lock().unwrap();
        BANK_LOCK_HELD.store(true, Ordering::Release);
        BANK_LOCKED_SUBMITS.store(0, Ordering::Release);
        BANK_WAKES_ENABLED.store(true, Ordering::Release);
        let service = Arc::new(VaultMevService::new(&test_config()));
        let _cleanup = PriorityTestCleanup(Arc::clone(&service));
        assert!(
            service
                .tx_api
                .set(ValidatorTxApi {
                    get_bank_context: test_bank_context,
                    submit_transaction_when_leader_detailed: bank_locked_then_land_submit_detailed,
                    cost_refund_wakes_enabled: bank_wakes_enabled_flag,
                    bank_lock_release_watch: bam_test_bank_lock_watch,
                    bank_lock_blockers_held: bank_lock_test_held,
                    ..failing_refresh_api()
                })
                .is_ok()
        );
        service.spawn_transaction_workers().unwrap();
        service.spawn_outbound_worker().unwrap();
        let (updates, updates_rx) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        let (results, results_rx) = ipc_channel::ipc::channel().unwrap();
        let session_id = [35; 16];
        service.install_open_stream(
            session_id,
            "test".into(),
            updates,
            results,
            vec![],
            vec![],
            vec![],
        );
        let SimulationStreamMessage::Opened {
            transaction_channels,
            ..
        } = results_rx.try_recv_timeout(Duration::from_secs(5)).unwrap()
        else {
            panic!("missing transaction channel handshake")
        };
        updates_rx.try_recv_timeout(Duration::from_secs(5)).unwrap();
        service.latest_slot.store(100, Ordering::Relaxed);

        // Register a pre-takeover wait while wakes are allowed.
        transaction_channels
            .submit
            .send(SubmitTxRequest {
                pay_profit_as_priority_fee: false,
                priority: 0,
                session_id,
                request_id: 35,
                tx: vec![7],
                simulate: false,
                threshold_bps: 0,
                standing: Some(vault_mev_api::StandingPolicy {
                    until_slot: 103,
                    max_attempts: 1,
                    watch: vec![BANK_LOCKED_VAULT],
                }),
            })
            .unwrap();
        let initial = next_submit_result(&results_rx, session_id);
        assert_eq!(initial.status, "account_in_use");
        assert!(initial.standing);
        let wait_deadline = Instant::now() + Duration::from_secs(1);
        while !BAM_TEST_BANK_RELEASES.has_waiters() && Instant::now() < wait_deadline {
            thread::sleep(Duration::from_millis(2));
        }
        assert!(BAM_TEST_BANK_RELEASES.has_waiters());

        // BAM takes ownership before unlock: watcher drops and unlocking does not submit.
        BANK_WAKES_ENABLED.store(false, Ordering::Release);
        BANK_LOCK_HELD.store(false, Ordering::Release);
        BAM_TEST_BANK_RELEASES.note_freed(1);
        if let Some(wakeup) = service.standing_wakeup.get() {
            let _ = wakeup.try_send(StandingSignal::BankWait);
        }
        let drop_deadline = Instant::now() + Duration::from_secs(1);
        while (BAM_TEST_BANK_RELEASES.has_waiters() || service.standing.bank_waiting_hint() > 0)
            && Instant::now() < drop_deadline
        {
            thread::sleep(Duration::from_millis(2));
        }
        assert!(!BAM_TEST_BANK_RELEASES.has_waiters());
        assert_eq!(service.standing.bank_waiting_hint(), 0);
        thread::sleep(Duration::from_millis(25));
        assert_eq!(BANK_LOCKED_SUBMITS.load(Ordering::Acquire), 1);

        // A direct submission under BAM ownership still runs and lands; a new refusal does not arm
        // a bank-lock wait.
        transaction_channels
            .submit
            .send(SubmitTxRequest {
                pay_profit_as_priority_fee: false,
                priority: 0,
                session_id,
                request_id: 36,
                tx: vec![8],
                simulate: false,
                threshold_bps: 0,
                standing: None,
            })
            .unwrap();
        let direct = next_submit_result(&results_rx, session_id);
        assert_eq!(direct.request_id, 36);
        assert_eq!(direct.status, "success");
        assert_eq!(BANK_LOCKED_SUBMITS.load(Ordering::Acquire), 2);
        assert!(!BAM_TEST_BANK_RELEASES.has_waiters());

        // A new standing refusal while BAM already owns scheduling does not arm a bank-lock wait.
        BANK_LOCKED_SUBMITS.store(0, Ordering::Release);
        transaction_channels
            .submit
            .send(SubmitTxRequest {
                pay_profit_as_priority_fee: false,
                priority: 0,
                session_id,
                request_id: 37,
                tx: vec![9],
                simulate: false,
                threshold_bps: 0,
                standing: Some(vault_mev_api::StandingPolicy {
                    until_slot: 103,
                    max_attempts: 1,
                    watch: vec![BANK_LOCKED_VAULT],
                }),
            })
            .unwrap();
        let refused_under_bam = next_submit_result(&results_rx, session_id);
        assert_eq!(refused_under_bam.request_id, 37);
        assert_eq!(refused_under_bam.status, "account_in_use");
        assert!(refused_under_bam.standing);
        assert_eq!(service.standing.bank_waiting_hint(), 0);
        BAM_TEST_BANK_RELEASES.note_freed(1);
        thread::sleep(Duration::from_millis(25));
        assert_eq!(BANK_LOCKED_SUBMITS.load(Ordering::Acquire), 1);
        assert!(!BAM_TEST_BANK_RELEASES.has_waiters());
    }

    static EMPTY_TEST_BANK_RELEASES: AccountLockReleases = AccountLockReleases::new();

    fn empty_test_bank_lock_watch() -> Option<&'static AccountLockReleases> {
        Some(&EMPTY_TEST_BANK_RELEASES)
    }

    #[test]
    fn bank_release_watcher_unregisters_when_last_standing_copy_lands() {
        let _guard = PRIORITY_CONTROL_TEST_LOCK.lock().unwrap();
        BANK_LOCK_HELD.store(true, Ordering::Release);
        BANK_LOCKED_SUBMITS.store(0, Ordering::Release);
        let service = Arc::new(VaultMevService::new(&test_config()));
        let _cleanup = PriorityTestCleanup(Arc::clone(&service));
        assert!(
            service
                .tx_api
                .set(ValidatorTxApi {
                    get_bank_context: test_bank_context,
                    submit_transaction_when_leader_detailed: bank_locked_then_land_submit_detailed,
                    bank_lock_release_watch: empty_test_bank_lock_watch,
                    bank_lock_blockers_held: bank_lock_test_held,
                    ..failing_refresh_api()
                })
                .is_ok()
        );
        service.spawn_transaction_workers().unwrap();
        service.spawn_outbound_worker().unwrap();
        let (updates, updates_rx) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        let (results, results_rx) = ipc_channel::ipc::channel().unwrap();
        let session_id = [36; 16];
        service.install_open_stream(
            session_id,
            "test".into(),
            updates,
            results,
            vec![],
            vec![],
            vec![],
        );
        let SimulationStreamMessage::Opened {
            transaction_channels,
            ..
        } = results_rx.try_recv_timeout(Duration::from_secs(5)).unwrap()
        else {
            panic!("missing transaction channel handshake")
        };
        updates_rx.try_recv_timeout(Duration::from_secs(5)).unwrap();
        service.latest_slot.store(100, Ordering::Relaxed);

        transaction_channels
            .submit
            .send(SubmitTxRequest {
                pay_profit_as_priority_fee: false,
                priority: 0,
                session_id,
                request_id: 38,
                tx: vec![7],
                simulate: false,
                threshold_bps: 0,
                standing: Some(vault_mev_api::StandingPolicy {
                    until_slot: 103,
                    max_attempts: 1,
                    watch: vec![BANK_LOCKED_VAULT],
                }),
            })
            .unwrap();
        let initial = next_submit_result(&results_rx, session_id);
        assert_eq!(initial.status, "account_in_use");
        assert!(initial.standing);
        let wait_deadline = Instant::now() + Duration::from_secs(1);
        while !EMPTY_TEST_BANK_RELEASES.has_waiters() && Instant::now() < wait_deadline {
            thread::sleep(Duration::from_millis(2));
        }
        assert!(EMPTY_TEST_BANK_RELEASES.has_waiters());

        // Release and let the sole standing entry land, emptying the registry.
        BANK_LOCK_HELD.store(false, Ordering::Release);
        EMPTY_TEST_BANK_RELEASES.note_freed(1);
        let landed = next_submit_result(&results_rx, session_id);
        assert_eq!(landed.status, "success");
        assert!(!landed.standing);
        assert!(service.standing.is_empty());

        let drop_deadline = Instant::now() + Duration::from_secs(1);
        while EMPTY_TEST_BANK_RELEASES.has_waiters() && Instant::now() < drop_deadline {
            thread::sleep(Duration::from_millis(2));
        }
        assert!(!EMPTY_TEST_BANK_RELEASES.has_waiters());
        let gen_after = EMPTY_TEST_BANK_RELEASES.generation();
        EMPTY_TEST_BANK_RELEASES.note_freed(3);
        assert_eq!(
            EMPTY_TEST_BANK_RELEASES.generation(),
            gen_after,
            "unlocks with zero standing entries must stay on the idle relaxed-load path"
        );
    }

    #[test]
    fn bank_open_job_skips_stale_bank_lock_probe_while_previous_bank_holds_locks() {
        let _guard = PRIORITY_CONTROL_TEST_LOCK.lock().unwrap();
        BANK_LOCK_HELD.store(true, Ordering::Release);
        BANK_LOCKED_SUBMITS.store(0, Ordering::Release);
        let service = Arc::new(VaultMevService::new(&test_config()));
        let _cleanup = PriorityTestCleanup(Arc::clone(&service));
        assert!(
            service
                .tx_api
                .set(ValidatorTxApi {
                    get_bank_context: test_bank_context,
                    submit_transaction_when_leader_detailed: bank_locked_then_land_submit_detailed,
                    bank_lock_blockers_held: bank_lock_test_held,
                    ..failing_refresh_api()
                })
                .is_ok()
        );
        service.spawn_transaction_workers().unwrap();
        service.spawn_outbound_worker().unwrap();
        let (updates, updates_rx) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        let (results, results_rx) = ipc_channel::ipc::channel().unwrap();
        let session_id = [37; 16];
        service.install_open_stream(
            session_id,
            "test".into(),
            updates,
            results,
            vec![],
            vec![],
            vec![],
        );
        let SimulationStreamMessage::Opened {
            transaction_channels,
            ..
        } = results_rx.try_recv_timeout(Duration::from_secs(5)).unwrap()
        else {
            panic!("missing transaction channel handshake")
        };
        updates_rx.try_recv_timeout(Duration::from_secs(5)).unwrap();
        service.latest_slot.store(100, Ordering::Relaxed);

        transaction_channels
            .submit
            .send(SubmitTxRequest {
                pay_profit_as_priority_fee: false,
                priority: 0,
                session_id,
                request_id: 39,
                tx: vec![7],
                simulate: false,
                threshold_bps: 0,
                standing: Some(vault_mev_api::StandingPolicy {
                    until_slot: 103,
                    max_attempts: 1,
                    watch: vec![standing::BANK_OPEN_WATCH, BANK_LOCKED_VAULT],
                }),
            })
            .unwrap();
        let initial = next_submit_result(&results_rx, session_id);
        assert_eq!(initial.status, "account_in_use");
        assert!(initial.standing);

        // Queue bank-open for slot 101 while bank 100's lock is still held: it must not park on
        // bank 100's stale blockers.
        assert_eq!(service.standing.queue_bank_open(101, Instant::now()), 1);
        if let Some(wakeup) = service.standing_wakeup.get() {
            let _ = wakeup.try_send(StandingSignal::Touched);
        }
        let landed = next_submit_result(&results_rx, session_id);
        assert_eq!(landed.request_id, 39);
        assert_eq!(landed.status, "success");
        assert!(!landed.standing);
        assert_eq!(BANK_LOCKED_SUBMITS.load(Ordering::Acquire), 2);
    }

    static HELD_SUBMIT_CALLS: AtomicUsize = AtomicUsize::new(0);

    /// The hold-for-leader shim: like the real hold it polls the cancel token every
    /// millisecond, reporting `Cancelled` without executing when it is set; if nothing cancels
    /// it within the bound it "executes" and lands.
    fn held_until_cancelled_submit_detailed(
        _tx: Vec<u8>,
        _simulate: bool,
        cancel: Option<Arc<AtomicBool>>,
        _options: SubmitOptions,
    ) -> LeaderSubmitTransactionResult {
        HELD_SUBMIT_CALLS.fetch_add(1, Ordering::Relaxed);
        let cancel = cancel.expect("the plugin hands every submission a cancel token");
        let started = Instant::now();
        while !cancel.load(Ordering::Acquire) {
            if started.elapsed() > Duration::from_secs(3) {
                return LeaderSubmitTransactionResult {
                    bank_id: None,
                    status: SubmitTransactionStatus::Success,
                    slot: 100,
                    units_consumed: 60_000,
                    profit_lamports: Some(9_000),
                    net_profit_lamports: None,
                    priority_fee_payment: None,
                    cost_refund_watch: None,
                    err: None,
                    failure_provenance: None,
                    signature: Some("held-signature".to_string()),
                    untouched_lock_conflict: false,
                    bundle_lock_blockers: Vec::new(),
                    bank_lock_blockers: None,
                };
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        LeaderSubmitTransactionResult {
            bank_id: None,
            status: SubmitTransactionStatus::Cancelled,
            slot: 0,
            units_consumed: 0,
            profit_lamports: None,
            net_profit_lamports: None,
            priority_fee_payment: None,
            cost_refund_watch: None,
            err: Some("held for leader bank but the submission was cancelled".to_string()),
            failure_provenance: None,
            signature: Some("held-signature".to_string()),
            untouched_lock_conflict: false,
            bundle_lock_blockers: Vec::new(),
            bank_lock_blockers: None,
        }
    }

    #[test]
    fn cancel_withdraws_a_submission_held_for_the_leader_bank() {
        let _guard = PRIORITY_CONTROL_TEST_LOCK.lock().unwrap();
        HELD_SUBMIT_CALLS.store(0, Ordering::Release);
        let service = Arc::new(VaultMevService::new(&test_config()));
        let _cleanup = PriorityTestCleanup(Arc::clone(&service));
        assert!(
            service
                .tx_api
                .set(ValidatorTxApi {
                    get_bank_context: test_bank_context,
                    submit_transaction_when_leader_detailed: held_until_cancelled_submit_detailed,
                    ..failing_refresh_api()
                })
                .is_ok()
        );
        service.spawn_transaction_workers().unwrap();
        service.spawn_outbound_worker().unwrap();
        let (updates, updates_rx) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        let (results, results_rx) = ipc_channel::ipc::channel().unwrap();
        let session_id = [31; 16];
        service.install_open_stream(
            session_id,
            "test".into(),
            updates,
            results,
            vec![],
            vec![],
            vec![],
        );
        let SimulationStreamMessage::Opened {
            transaction_channels,
            ..
        } = results_rx.try_recv_timeout(Duration::from_secs(5)).unwrap()
        else {
            panic!("missing transaction channel handshake")
        };
        updates_rx.try_recv_timeout(Duration::from_secs(5)).unwrap();
        service.latest_slot.store(100, Ordering::Relaxed);

        // A standing submission goes into the hold (the worker is inside the API call).
        transaction_channels
            .submit
            .send(SubmitTxRequest {
                pay_profit_as_priority_fee: false,
                priority: 0,
                session_id,
                request_id: 41,
                tx: vec![9],
                simulate: false,
                threshold_bps: 0,
                standing: Some(vault_mev_api::StandingPolicy {
                    until_slot: 103,
                    max_attempts: 5,
                    watch: vec![Pubkey::new_unique()],
                }),
            })
            .unwrap();
        let started = Instant::now();
        while !service.held_submissions.lock().unwrap().contains_key(&41) {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "the worker never took the submission"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        // A cancel from another session is ignored; the owner's cancel withdraws it.
        service.handle_control_message(ControlMessage::CancelStanding {
            session_id: [32; 16],
            request_id: 41,
        });
        assert!(service.held_submissions.lock().unwrap().contains_key(&41));
        service.handle_control_message(ControlMessage::CancelStanding {
            session_id,
            request_id: 41,
        });
        let cancelled = next_submit_result(&results_rx, session_id);
        assert_eq!(cancelled.request_id, 41);
        assert_eq!(cancelled.status, STANDING_CANCELLED_STATUS);
        assert!(!cancelled.standing, "a cancelled hold never stands");
        assert_eq!(cancelled.attempt, 0);
        assert!(service.standing.is_empty());
        assert!(service.held_submissions.lock().unwrap().is_empty());
        assert_eq!(HELD_SUBMIT_CALLS.load(Ordering::Acquire), 1);
    }

    #[test]
    fn standing_submission_is_re_executed_on_touch_until_it_lands_expires_or_is_cancelled() {
        let _guard = PRIORITY_CONTROL_TEST_LOCK.lock().unwrap();
        STANDING_SUBMIT_CALLS.store(0, Ordering::Release);
        let service = Arc::new(VaultMevService::new(&test_config()));
        let _cleanup = PriorityTestCleanup(Arc::clone(&service));
        assert!(
            service
                .tx_api
                .set(ValidatorTxApi {
                    get_bank_context: test_bank_context,
                    submit_transaction_when_leader_detailed: standing_test_submit_detailed,
                    ..failing_refresh_api()
                })
                .is_ok()
        );
        service.spawn_transaction_workers().unwrap();
        service.spawn_outbound_worker().unwrap();
        let (updates, updates_rx) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        let (results, results_rx) = ipc_channel::ipc::channel().unwrap();
        let session_id = [29; 16];
        service.install_open_stream(
            session_id,
            "test".into(),
            updates,
            results,
            vec![],
            vec![],
            vec![],
        );
        let SimulationStreamMessage::Opened {
            transaction_channels,
            ..
        } = results_rx.try_recv_timeout(Duration::from_secs(5)).unwrap()
        else {
            panic!("missing transaction channel handshake")
        };
        updates_rx.try_recv_timeout(Duration::from_secs(5)).unwrap();
        service.latest_slot.store(100, Ordering::Relaxed);
        let watched = Pubkey::new_unique();
        let policy = || vault_mev_api::StandingPolicy {
            until_slot: 103,
            max_attempts: 5,
            watch: vec![watched],
        };

        transaction_channels
            .submit
            .send(SubmitTxRequest {
                pay_profit_as_priority_fee: false,
                priority: 0,
                session_id,
                request_id: 11,
                tx: vec![1, 2, 3],
                simulate: false,
                threshold_bps: 0,
                standing: Some(policy()),
            })
            .unwrap();
        let first = next_submit_result(&results_rx, session_id);
        assert_eq!(first.request_id, 11);
        assert_eq!(first.status, "execution_failed");
        assert_eq!(first.attempt, 0);
        assert!(
            first.standing,
            "a guard revert leaves the envelope standing"
        );
        assert_eq!(service.standing.len(), 1);
        assert_eq!(STANDING_SUBMIT_CALLS.load(Ordering::Acquire), 1);

        // Neither a replayed block that writes the watched account nor a leader-bank batch on
        // an unrelated account is a trigger.
        service.notify_transaction_batch_direct(standing_touch_batch(
            100,
            TxWithAccountsProducerSource::ReplayBlockstore,
            watched,
        ));
        service.notify_transaction_batch_direct(standing_touch_batch(
            100,
            TxWithAccountsProducerSource::LeaderBankingEarly,
            Pubkey::new_unique(),
        ));
        thread::sleep(Duration::from_millis(150));
        assert_eq!(STANDING_SUBMIT_CALLS.load(Ordering::Acquire), 1);
        assert!(results_rx.try_recv().is_err());

        // A leader-bank write to the watched account re-executes it. The banking consumer's
        // early batch is the shape production delivers (the committer batch is skipped once
        // the early one went out): attempt 1 reverts and the entry stays; a bundle's early
        // batch then lands attempt 2 and the entry is gone.
        service.notify_transaction_batch_direct(standing_touch_batch(
            100,
            TxWithAccountsProducerSource::LeaderBankingEarly,
            watched,
        ));
        let second = next_submit_result(&results_rx, session_id);
        assert_eq!(second.request_id, 11);
        assert_eq!(second.attempt, 1);
        assert_eq!(second.status, "execution_failed");
        assert!(second.standing);
        service.notify_transaction_batch_direct(standing_touch_batch(
            101,
            TxWithAccountsProducerSource::LeaderBundleEarly,
            watched,
        ));
        let third = next_submit_result(&results_rx, session_id);
        assert_eq!(third.request_id, 11);
        assert_eq!(third.attempt, 2);
        assert_eq!(third.status, "success");
        assert_eq!(third.slot, 101);
        assert_eq!(third.profit_lamports, Some(9_000));
        assert!(!third.standing);
        assert!(service.standing.is_empty());
        assert_eq!(STANDING_SUBMIT_CALLS.load(Ordering::Acquire), 3);

        // Once landed, further touches do nothing.
        service.notify_transaction_batch_direct(standing_touch_batch(
            101,
            TxWithAccountsProducerSource::LeaderBankingCommitter,
            watched,
        ));
        thread::sleep(Duration::from_millis(150));
        assert_eq!(STANDING_SUBMIT_CALLS.load(Ordering::Acquire), 3);

        // A standing entry whose window passes is reported expired without executing again.
        STANDING_SUBMIT_CALLS.store(0, Ordering::Release);
        transaction_channels
            .submit
            .send(SubmitTxRequest {
                pay_profit_as_priority_fee: false,
                priority: 0,
                session_id,
                request_id: 12,
                tx: vec![4],
                simulate: false,
                threshold_bps: 0,
                standing: Some(policy()),
            })
            .unwrap();
        let initial = next_submit_result(&results_rx, session_id);
        assert_eq!(initial.request_id, 12);
        assert!(initial.standing);
        service.process_slot_update(QueuedSlotUpdate {
            bank_event: None,
            generation: service.standing_generation.load(Ordering::Acquire),
            slot: 104,
            parent: Some(103),
            status: SlotStatus::Processed,
        });
        let expired = next_submit_result(&results_rx, session_id);
        assert_eq!(expired.request_id, 12);
        assert_eq!(expired.status, STANDING_EXPIRED_STATUS);
        assert_eq!(expired.attempt, 0);
        assert!(!expired.standing);
        assert!(service.standing.is_empty());
        assert_eq!(STANDING_SUBMIT_CALLS.load(Ordering::Acquire), 1);

        // A policy that is already expired at registration is refused: the initial result is
        // final.
        transaction_channels
            .submit
            .send(SubmitTxRequest {
                pay_profit_as_priority_fee: false,
                priority: 0,
                session_id,
                request_id: 13,
                tx: vec![5],
                simulate: false,
                threshold_bps: 0,
                standing: Some(vault_mev_api::StandingPolicy {
                    until_slot: 103,
                    max_attempts: 5,
                    watch: vec![watched],
                }),
            })
            .unwrap();
        let refused = next_submit_result(&results_rx, session_id);
        assert_eq!(refused.request_id, 13);
        assert!(!refused.standing);
        assert!(service.standing.is_empty());

        STANDING_SUBMIT_CALLS.store(0, Ordering::Release);
        // Cancel withdraws an idle entry with a final notice.
        transaction_channels
            .submit
            .send(SubmitTxRequest {
                pay_profit_as_priority_fee: false,
                priority: 0,
                session_id,
                request_id: 14,
                tx: vec![6],
                simulate: false,
                threshold_bps: 0,
                standing: Some(vault_mev_api::StandingPolicy {
                    until_slot: 110,
                    max_attempts: 5,
                    watch: vec![watched],
                }),
            })
            .unwrap();
        let initial = next_submit_result(&results_rx, session_id);
        assert!(initial.standing);
        service.handle_control_message(ControlMessage::CancelStanding {
            session_id,
            request_id: 14,
        });
        let cancelled = next_submit_result(&results_rx, session_id);
        assert_eq!(cancelled.request_id, 14);
        assert_eq!(cancelled.status, STANDING_CANCELLED_STATUS);
        assert!(!cancelled.standing);
        assert!(service.standing.is_empty());

        STANDING_SUBMIT_CALLS.store(0, Ordering::Release);
        // A dry run never stands, and a replaced session drops what it held.
        transaction_channels
            .submit
            .send(SubmitTxRequest {
                pay_profit_as_priority_fee: false,
                priority: 0,
                session_id,
                request_id: 15,
                tx: vec![7],
                simulate: true,
                threshold_bps: 0,
                standing: Some(vault_mev_api::StandingPolicy {
                    until_slot: 110,
                    max_attempts: 5,
                    watch: vec![watched],
                }),
            })
            .unwrap();
        let dry_run = next_submit_result(&results_rx, session_id);
        assert_eq!(dry_run.request_id, 15);
        assert!(!dry_run.standing);
        transaction_channels
            .submit
            .send(SubmitTxRequest {
                pay_profit_as_priority_fee: false,
                priority: 0,
                session_id,
                request_id: 16,
                tx: vec![8],
                simulate: false,
                threshold_bps: 0,
                standing: Some(vault_mev_api::StandingPolicy {
                    until_slot: 110,
                    max_attempts: 5,
                    watch: vec![watched],
                }),
            })
            .unwrap();
        assert!(next_submit_result(&results_rx, session_id).standing);
        assert_eq!(service.standing.len(), 1);
        service.close_updates_stream_for_session(Some(session_id), "test disconnect");
        assert!(service.standing.is_empty());
    }

    #[test]
    fn submission_wire_result_preserves_wsol_profit_and_failure_evidence() {
        let inner = Pubkey::new_unique();
        let guard = Pubkey::new_unique();
        let mut result = LeaderSubmitTransactionResult {
            bank_id: Some(1),
            status: SubmitTransactionStatus::ExecutionFailed,
            slot: 99,
            units_consumed: 123,
            profit_lamports: Some(4_567),
            net_profit_lamports: Some(-433),
            priority_fee_payment: None,
            cost_refund_watch: None,
            err: Some("InstructionError(5, Custom(6026))".into()),
            failure_provenance: None,
            signature: None,
            untouched_lock_conflict: false,
            bundle_lock_blockers: Vec::new(),
            bank_lock_blockers: None,
        };
        result.failure_provenance =
            Some(solana_core::tx_submit_api::LeaderSubmitFailureProvenance {
                instruction_index: Some(5),
                instruction_program_id: Some(Pubkey::new_unique()),
                instruction_discriminator: Some([1; 8]),
                custom_error: Some(6026),
                failed_program_id: Some(inner),
                profit_guard_program_id: Some(guard),
            });
        let message = submit_result_message(42, result);
        assert_eq!(message.profit_lamports, Some(4_567));
        assert_eq!(message.request_id, 42);
        let provenance = message.failure_provenance.unwrap();
        assert_eq!(provenance.instruction_index, Some(5));
        assert_eq!(provenance.custom_error, Some(6026));
        assert_eq!(provenance.failed_program_id, Some(inner));
        assert_eq!(provenance.profit_guard_program_id, Some(guard));
    }

    fn blocking_test_simulate(
        _session: &mut ValidatorSimulationSession,
        _tx: Vec<u8>,
        _sig_verify: bool,
        _replace_recent_blockhash: bool,
        _record_full_logs: bool,
        _post_accounts: Vec<Pubkey>,
    ) -> LeaderSimulateTransactionResult {
        PRIORITY_SIMULATION_STARTED.fetch_add(1, Ordering::Release);
        while !PRIORITY_SIMULATION_RELEASE.load(Ordering::Acquire) {
            thread::yield_now();
        }
        test_simulate(_session, Vec::new(), false, false, false, Vec::new())
    }

    fn counting_test_submit_detailed(
        _tx: Vec<u8>,
        _simulate: bool,
        _cancel: Option<Arc<AtomicBool>>,
        _options: SubmitOptions,
    ) -> LeaderSubmitTransactionResult {
        PRIORITY_SUBMIT_CALLS.fetch_add(1, Ordering::Relaxed);
        LeaderSubmitTransactionResult {
            bank_id: None,
            status: SubmitTransactionStatus::Success,
            slot: 99,
            units_consumed: 123,
            profit_lamports: Some(4_567),
            net_profit_lamports: None,
            priority_fee_payment: None,
            cost_refund_watch: None,
            err: None,
            failure_provenance: None,
            signature: Some("test-signature".to_string()),
            untouched_lock_conflict: false,
            bundle_lock_blockers: Vec::new(),
            bank_lock_blockers: None,
        }
    }

    extern "C" fn test_working_bank_accounts(
        _pubkeys: *const u8,
        _count: usize,
        _callback: Option<WorkingBankAccountsCallback>,
        _callback_data: *mut c_void,
    ) -> WorkingBankAccountsResult {
        WorkingBankAccountsResult {
            bank_id: 0,
            status: WorkingBankAccountsStatus::NotInitialized,
            working_bank_slot: 0,
        }
    }

    extern "C" fn test_completed_bank_accounts(
        slot: Slot,
        _pubkeys: *const u8,
        _count: usize,
        _callback: Option<WorkingBankAccountsCallback>,
        _callback_data: *mut c_void,
    ) -> WorkingBankAccountsResult {
        WorkingBankAccountsResult {
            bank_id: 0,
            status: WorkingBankAccountsStatus::NotInitialized,
            working_bank_slot: slot,
        }
    }

    extern "C" fn test_completed_bank_accounts_with_data(
        slot: Slot,
        pubkeys: *const u8,
        count: usize,
        callback: Option<WorkingBankAccountsCallback>,
        callback_data: *mut c_void,
    ) -> WorkingBankAccountsResult {
        if slot == 99 {
            return WorkingBankAccountsResult {
                bank_id: 0,
                status: WorkingBankAccountsStatus::BankUnavailable,
                working_bank_slot: slot,
            };
        }
        if slot == 0 {
            return WorkingBankAccountsResult {
                bank_id: 0,
                status: WorkingBankAccountsStatus::BankNotComplete,
                working_bank_slot: slot,
            };
        }
        let Some(callback) = callback else {
            return WorkingBankAccountsResult {
                bank_id: 0,
                status: WorkingBankAccountsStatus::InvalidArgument,
                working_bank_slot: slot,
            };
        };
        let bytes = if count == 0 {
            &[][..]
        } else {
            // Safety: the test service passes exactly `count * 32` bytes.
            unsafe { std::slice::from_raw_parts(pubkeys, count * 32) }
        };
        for (index, key) in bytes.chunks_exact(32).enumerate() {
            if key[0] == 0 {
                callback(
                    index,
                    WorkingBankAccountView {
                        status: WorkingBankAccountStatus::Missing,
                        working_bank_slot: slot,
                        lamports: 0,
                        owner: [0; 32],
                        executable: 0,
                        rent_epoch: 0,
                        data_ptr: ptr::null(),
                        data_len: 0,
                        last_write_slot: slot,
                    },
                    callback_data,
                );
                continue;
            }
            let owner = Pubkey::new_from_array([3; 32]);
            let account = AccountSharedData::new_with_data(
                7,
                bincode::serialize(&vec![key[0]; 4]).unwrap(),
                &owner,
            );
            let view = |status, data_ptr| WorkingBankAccountView {
                status,
                working_bank_slot: slot,
                lamports: account.lamports(),
                owner: account.owner().to_bytes(),
                executable: u8::from(account.executable()),
                rent_epoch: account.rent_epoch(),
                data_ptr,
                data_len: account.data().len(),
                last_write_slot: slot,
            };
            let metadata = view(WorkingBankAccountStatus::FoundMetadata, ptr::null());
            if callback(index, metadata, callback_data) == WORKING_BANK_ACCOUNT_LOAD_DATA {
                let data = view(WorkingBankAccountStatus::FoundData, account.data().as_ptr());
                callback(index, data, callback_data);
            }
        }
        WorkingBankAccountsResult {
            bank_id: 0,
            status: WorkingBankAccountsStatus::Success,
            working_bank_slot: slot,
        }
    }

    #[test]
    fn parent_clear_fences_late_payloads_before_the_lifecycle_worker_runs() {
        let service = Arc::new(VaultMevService::new(&test_config()));
        let adapter = VaultMevGeyserAdapter::new(service.clone());
        adapter
            .enqueue_bank_event(BankEvent {
                recent_blockhash: None,
                alpenglow: true,
                block_id: None,
                slot: 100,
                bank_id: 99,
                parent_slot: Some(98),
                parent_bank_id: None,
                clock: None,
                kind: BankEventKind::Abandoned,
            })
            .unwrap();
        assert_eq!(service.abandoned_banks.lock().unwrap().get(&99), Some(&100));
    }

    #[test]
    fn confirmed_bank_status_supplies_parent_even_when_notification_omits_it() {
        let service = Arc::new(VaultMevService::new(&test_config()));
        assert!(service.tx_api.set(failing_refresh_api()).is_ok());
        let adapter = VaultMevGeyserAdapter::new(service);
        let event = adapter
            .bank_status_event(100, None, &GeyserSlotStatus::Confirmed, 3)
            .unwrap();
        assert_eq!(event.bank_id, 3);
        assert_eq!(event.parent_slot, Some(99));
        assert_eq!(event.clock.unwrap().slot, 100);
    }

    fn test_bank_context(
        slot: Slot,
        bank_id: u64,
    ) -> Option<solana_ledger::blockstore_processor::TransactionWithAccountsBank> {
        Some(
            solana_ledger::blockstore_processor::TransactionWithAccountsBank {
                executing_clock: None,
                alpenglow: false,
                block_id: None,
                parent_block_id: None,
                bank_id,
                parent_bank_id: None,
                parent_slot: slot.saturating_sub(1),
                clock: solana_clock::Clock {
                    slot,
                    ..solana_clock::Clock::default()
                },
            },
        )
    }

    fn completed_data_api() -> ValidatorTxApi {
        ValidatorTxApi {
            get_bank_context: test_bank_context,
            get_completed_bank_accounts: test_completed_bank_accounts_with_data,
            ..failing_refresh_api()
        }
    }

    fn test_submit_detailed(
        _tx: Vec<u8>,
        _simulate: bool,
        _cancel: Option<Arc<AtomicBool>>,
        _options: SubmitOptions,
    ) -> LeaderSubmitTransactionResult {
        LeaderSubmitTransactionResult {
            bank_id: None,
            status: SubmitTransactionStatus::NotInitialized,
            slot: 0,
            units_consumed: 0,
            profit_lamports: None,
            net_profit_lamports: None,
            priority_fee_payment: None,
            cost_refund_watch: None,
            err: Some("test".to_string()),
            failure_provenance: None,
            signature: None,
            untouched_lock_conflict: false,
            bundle_lock_blockers: Vec::new(),
            bank_lock_blockers: None,
        }
    }

    fn failing_refresh_api() -> ValidatorTxApi {
        ValidatorTxApi {
            get_bank_context: test_bank_context,
            missing_bank_verdict: |_, _| MissingBankVerdict::Unknown,
            submit_transaction_when_leader: test_submit,
            submit_transaction_when_leader_detailed: test_submit_detailed,
            // Unprepared in tests: standing re-executions take the bytes path.
            prepare_transaction: |_| Err("no tx-submit api in tests".to_string()),
            submit_prepared_when_leader: |_, _| unreachable!("nothing is prepared in tests"),
            get_leader_blockhash: test_not_initialized_blockhash,
            get_leader_slots: test_leader_slots_failure,
            get_validator_identity: test_identity,
            simulate_transaction_when_leader: test_simulate,
            get_last_mev_profit: test_zero_profit,
            get_last_mev_profit_sequence: test_zero_sequence,
            get_working_bank_accounts: test_working_bank_accounts,
            get_completed_bank_accounts: test_completed_bank_accounts,
            // No bundle stage in tests: the locker never holds anything.
            bundle_lock_release_watch: || None,
            cost_refund_wakes_enabled: || true,
            bundle_lock_blockers_held: |blockers| vec![false; blockers.len()],
            // Nor any other batch: the bank's locks never hold anything either.
            bank_lock_release_watch: || None,
            bank_lock_blockers_held: |_, blockers| Some(vec![false; blockers.len()]),
        }
    }

    #[cfg(target_os = "linux")]
    fn successful_empty_api() -> ValidatorTxApi {
        ValidatorTxApi {
            get_bank_context: test_bank_context,
            get_leader_slots: test_empty_leader_slots,
            ..failing_refresh_api()
        }
    }

    #[test]
    fn default_config_keeps_network_listeners_off() {
        let config: Config =
            json5::from_str(r#"{ipc_control_path: "/run/vault-ipc/control"}"#).unwrap();
        assert_eq!(config.metrics_port, None);
        assert!(!config.get_account_socket.enabled);
    }

    #[test]
    fn metrics_config_preserves_defaults() {
        let config: Config =
            json5::from_str(r#"{ipc_control_path: "control", metrics_port: 9463}"#).unwrap();
        assert_eq!(
            config.metrics_addr(),
            Some("127.0.0.1:9463".parse().unwrap())
        );

        let ip_only: Config =
            json5::from_str(r#"{ipc_control_path: "control", metrics_bind_ip: "0.0.0.0"}"#)
                .unwrap();
        assert_eq!(ip_only.metrics_addr(), None);
    }

    #[test]
    fn metrics_config_uses_explicit_bind_ip() {
        for (ip, expected) in [
            ("0.0.0.0", "0.0.0.0:9463"),
            ("127.0.0.1", "127.0.0.1:9463"),
            ("::1", "[::1]:9463"),
        ] {
            let config: Config = json5::from_str(&format!(
                r#"{{ipc_control_path: "control", metrics_port: 9463, metrics_bind_ip: "{ip}"}}"#
            ))
            .unwrap();
            assert_eq!(config.metrics_addr(), Some(expected.parse().unwrap()));
        }

        let disabled: Config = json5::from_str(
            r#"{ipc_control_path: "control", metrics_port: null, metrics_bind_ip: "0.0.0.0"}"#,
        )
        .unwrap();
        assert_eq!(disabled.metrics_addr(), None);
    }

    #[test]
    fn metrics_config_rejects_invalid_bind_ip() {
        let config =
            r#"{ipc_control_path: "control", metrics_port: 9463, metrics_bind_ip: "localhost"}"#;
        assert!(json5::from_str::<Config>(config).is_err());
    }

    #[test]
    fn config_rejects_old_libpath() {
        let path = temp_config_path("old-libpath");
        fs::write(
            &path,
            r#"{
                ipc_control_path: "/tmp/vault-control",
                metrics_port: null,
                libpath: "/tmp/libvault_mev.so",
            }"#,
        )
        .unwrap();

        let error = load_config(&path).unwrap_err().to_string();
        let _ = fs::remove_file(path);
        assert!(error.contains("libpath"), "unexpected error: {error}");
    }

    #[test]
    fn service_starts_workers_once_and_shuts_down_cleanly() {
        let control_path = temp_config_path("lifecycle-control");
        let config_path = temp_config_path("lifecycle-config");
        fs::write(
            &config_path,
            format!(
                r#"{{
                    ipc_control_path: {:?},
                    metrics_port: null,
                    get_account_socket: {{ enabled: false }},
                }}"#,
                control_path
            ),
        )
        .unwrap();

        let service = VaultMevService::from_config(&config_path).unwrap();
        // Seven stream/simulation workers plus the `SUBMIT_WORKERS_DEFAULT` submit pool
        // (protocol v6) and the standing executor (protocol v8); the batch queue adds one more.
        let base_workers = 8 + submit_worker_count();
        assert_eq!(service.worker_handles.lock().unwrap().len(), base_workers);
        assert!(service.spawn_transaction_workers().is_err());
        assert_eq!(service.worker_handles.lock().unwrap().len(), base_workers);
        service.initialize_batch_queue().unwrap();
        assert_eq!(
            service.worker_handles.lock().unwrap().len(),
            base_workers + 1
        );
        assert!(service.initialize_batch_queue().is_err());
        assert_eq!(
            service.worker_handles.lock().unwrap().len(),
            base_workers + 1
        );

        service.shutdown();
        service.shutdown();
        service.join().unwrap();
        assert!(service.worker_handles.lock().unwrap().is_empty());
        assert!(!control_path.exists());
        let _ = fs::remove_file(config_path);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn get_account_socket_starts_only_after_tx_api_attachment() {
        let control_path = temp_config_path("socket-order-control");
        let socket_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "v-{}-{}.sock",
            std::process::id() % 10_000,
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let config_path = temp_config_path("socket-order-config");
        fs::write(
            &config_path,
            format!(
                r#"{{
                    ipc_control_path: {:?},
                    metrics_port: null,
                    get_account_socket: {{
                        enabled: true,
                        socket_path: {:?},
                    }},
                }}"#,
                control_path, socket_path
            ),
        )
        .unwrap();

        let service = VaultMevService::from_config(&config_path).unwrap();
        assert!(!socket_path.exists());
        service.attach_tx_api(successful_empty_api()).unwrap();
        assert!(socket_path.exists());

        service.shutdown();
        service.join().unwrap();
        assert!(!socket_path.exists());
        let _ = fs::remove_file(config_path);
    }

    #[test]
    fn geyser_adapter_enables_only_slot_and_block_delivery() {
        let service = Arc::new(VaultMevService::new(&test_config()));
        let adapter = VaultMevGeyserAdapter::new(service);

        assert!(!adapter.account_data_notifications_enabled());
        assert!(!adapter.account_data_snapshot_notifications_enabled());
        assert!(!adapter.transaction_notifications_enabled());
        assert!(!adapter.entry_notifications_enabled());
        assert!(!adapter.deshred_transaction_notifications_enabled());
    }

    #[test]
    fn processed_slots_skip_activation_queue_without_an_open_stream() {
        let service = Arc::new(VaultMevService::new(&test_config()));
        let (sender, receiver) = bounded(1);
        service.activation_queue.set(sender).unwrap();
        let adapter = VaultMevGeyserAdapter::new(service);

        adapter
            .update_slot_status(7, None, &GeyserSlotStatus::Processed)
            .unwrap();

        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn processed_slots_capture_the_current_activation_fence() {
        let service = Arc::new(VaultMevService::new(&test_config()));
        let (activation_sender, activation_receiver) = bounded(1);
        service.activation_queue.set(activation_sender).unwrap();
        let session_id = [7; 16];
        let (updates_sender, _updates_receiver) =
            ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        service.subscriptions.store(Arc::new(Subscriptions {
            membership_generation: 9,
            session_id: Some(session_id),
            updates_sender: Some(("test".into(), updates_sender)),
            ..Subscriptions::default()
        }));
        service.stream_ready.store(true, Ordering::Release);
        let adapter = VaultMevGeyserAdapter::new(service);

        adapter
            .update_slot_status(7, None, &GeyserSlotStatus::Processed)
            .unwrap();

        let event = activation_receiver.try_recv().unwrap();
        assert!(matches!(
            event,
            ActivationEvent::BankProcessed {
                session_id: event_session,
                membership_generation: 9,
                slot: 7,
            } if event_session == session_id
        ));
    }

    #[test]
    fn all_transaction_hooks_capture_the_same_service() {
        let service = Arc::new(VaultMevService::new(&test_config()));
        let hooks = service.transaction_hooks();
        assert_eq!(Arc::strong_count(&service), 5);
        assert!(!(hooks.should_notify)());
        assert_eq!((hooks.filter_version)(), 0);
        assert!(!(hooks.account_filter)(
            0,
            &Pubkey::new_unique(),
            &AccountSharedData::default(),
        ));
        drop(hooks);
        assert_eq!(Arc::strong_count(&service), 1);
    }

    fn service_with_active_subscription() -> Arc<VaultMevService> {
        let service = Arc::new(VaultMevService::new(&test_config()));
        let (updates_sender, _updates_receiver) =
            ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        let exact_account = Pubkey::new_unique();
        service.subscriptions.store(Arc::new(Subscriptions {
            filter_data: Arc::new(SubscriptionFilters::from_raw(Vec::new())),
            filter_version: 1,
            exact_accounts: Arc::new(ShardedAccountSet::from_accounts([exact_account])),
            membership_generation: 1,
            pumpfun_hints: Arc::new(AHashSet::new()),
            pumpfun_hint_generation: 1,
            session_id: Some([7; 16]),
            updates_sender: Some(("test".into(), updates_sender)),
        }));
        service.stream_ready.store(true, Ordering::Release);
        service
    }

    fn coverage_batch(
        slot: Slot,
        is_leader: TransactionLeaderStatus,
        producer_source: TxWithAccountsProducerSource,
    ) -> TransactionWithAccountsBatch {
        TransactionWithAccountsBatch {
            bank: None,
            slot,
            unix_timestamp: 0,
            transactions: Vec::new(),
            commit_results: Vec::new(),
            writable_accounts: Vec::new(),
            account_filter_version: 1,
            transaction_index: vec![Some(10), Some(11)],
            is_leader,
            bundle_id: None,
            is_last_in_bundle: false,
            source_batch_seq: slot,
            producer_source,
            producer_recorded_at_ms: 1,
            producer_sent_at_ms: 2,
            replay_commit_to_cost_gate_us: None,
            replay_cost_gate_to_notifier_us: None,
            replay_entry_index: None,
            unified_scheduler_task_id: None,
            unified_scheduler_thread_id: None,
        }
    }

    #[test]
    fn direct_hooks_preserve_leader_coverage_sources_and_stay_ready_under_pressure() {
        let service = service_with_active_subscription();
        let (batch_sender, batch_receiver) = bounded(RELEVANT_BATCH_QUEUE_CAPACITY);
        let (coverage_sender, coverage_receiver) = bounded(COVERAGE_QUEUE_CAPACITY);
        assert!(service.relevant_batch_queue.set(batch_sender).is_ok());
        assert!(service.coverage_queue.set(coverage_sender).is_ok());
        let hooks = service.transaction_hooks();

        for (slot, status, source) in [
            (
                80,
                TransactionLeaderStatus::LeaderBanking,
                TxWithAccountsProducerSource::LeaderBankingEarly,
            ),
            (
                81,
                TransactionLeaderStatus::LeaderBundle,
                TxWithAccountsProducerSource::LeaderBundleCommitter,
            ),
        ] {
            (hooks.notifier)(coverage_batch(slot, status, source));
            let event = coverage_receiver.try_recv().unwrap();
            assert_eq!(event.slot, slot);
            assert_eq!(event.producer_source, source);
            assert_eq!((event.full_range_start, event.full_range_end), (10, 11));
        }

        let batch_sender = service.relevant_batch_queue.get().unwrap();
        for slot in 0..RELEVANT_BATCH_QUEUE_CAPACITY {
            batch_sender
                .try_send(QueuedBatchEvent::SlotTerminal(slot as Slot))
                .unwrap();
        }
        let coverage_sender = service.coverage_queue.get().unwrap();
        for slot in 0..COVERAGE_QUEUE_CAPACITY {
            let batch = coverage_batch(
                slot as Slot,
                TransactionLeaderStatus::NotLeader,
                TxWithAccountsProducerSource::ReplayBlockstore,
            );
            coverage_sender
                .try_send(
                    coverage_event_from_batch(&batch, Some(10), Some(11), 0, Instant::now())
                        .unwrap(),
                )
                .unwrap();
        }

        // Queue pressure must never suppress producer-side account matching. The direct
        // callback independently drops best-effort coverage, while a relevant payload gets the
        // chance to use every slot in its own queue.
        assert!((hooks.should_notify)());
        (hooks.notifier)(coverage_batch(
            82,
            TransactionLeaderStatus::LeaderBanking,
            TxWithAccountsProducerSource::LeaderBankingCommitter,
        ));
        assert_eq!(batch_receiver.len(), RELEVANT_BATCH_QUEUE_CAPACITY);
        assert_eq!(coverage_receiver.len(), COVERAGE_QUEUE_CAPACITY);
    }

    fn relevant_test_batch() -> TransactionWithAccountsBatch {
        let mut batch = coverage_batch(
            90,
            TransactionLeaderStatus::NotLeader,
            TxWithAccountsProducerSource::ReplayBlockstore,
        );
        batch.writable_accounts = vec![vec![tx_account(
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            &[1],
        )]];
        batch
    }

    #[test]
    fn wire_transaction_timestamp_comes_from_its_executing_clock_even_after_the_footer() {
        let mut batch = relevant_test_batch();
        let executing = solana_clock::Clock {
            slot: batch.slot,
            unix_timestamp: 1000,
            ..solana_clock::Clock::default()
        };
        batch.unix_timestamp = 1001;
        batch.bank = Some(
            solana_ledger::blockstore_processor::TransactionWithAccountsBank {
                executing_clock: Some(executing.clone()),
                alpenglow: true,
                block_id: None,
                parent_block_id: None,
                bank_id: 3,
                parent_bank_id: Some(99),
                parent_slot: batch.slot - 1,
                clock: solana_clock::Clock {
                    unix_timestamp: 1001,
                    ..executing.clone()
                },
            },
        );
        let (bank, timestamp) = wire_batch_context(&batch);
        assert_eq!(bank.unwrap().clock, wire_clock(&executing));
        assert_eq!(timestamp, 1000);
        assert_ne!(timestamp, batch.unix_timestamp);
    }

    #[test]
    fn every_direct_relevant_rejection_poisons_the_stream() {
        let full = service_with_active_subscription();
        let (full_sender, full_receiver) = bounded(1);
        full_sender
            .try_send(QueuedBatchEvent::SlotTerminal(1))
            .unwrap();
        full.relevant_batch_queue.set(full_sender).unwrap();
        full.notify_transaction_batch_direct(relevant_test_batch());
        assert!(full.stream_poisoned.load(Ordering::Acquire));
        assert!(!full.transaction_notifications_ready());
        drop(full_receiver);

        let disconnected = service_with_active_subscription();
        let (disconnected_sender, disconnected_receiver) = bounded(1);
        drop(disconnected_receiver);
        disconnected
            .relevant_batch_queue
            .set(disconnected_sender)
            .unwrap();
        disconnected.notify_transaction_batch_direct(relevant_test_batch());
        assert!(disconnected.stream_poisoned.load(Ordering::Acquire));
        assert!(!disconnected.transaction_notifications_ready());

        let oversized = service_with_active_subscription();
        let (sender, _receiver) = bounded(1);
        oversized.relevant_batch_queue.set(sender).unwrap();
        let account = tx_account(Pubkey::new_unique(), Pubkey::new_unique(), &[1]);
        let mut batch = relevant_test_batch();
        batch.writable_accounts =
            vec![std::iter::repeat_n(account, NOTIFIER_MAX_DIRECT_CALLBACK_ACCOUNTS + 1).collect()];
        oversized.notify_transaction_batch_direct(batch);
        assert!(oversized.stream_poisoned.load(Ordering::Acquire));
        assert!(!oversized.transaction_notifications_ready());
    }

    #[test]
    fn oversized_irrelevant_batches_do_not_trigger_the_relevant_drop_policy() {
        assert!(
            notifier_fast_drop_reason_for_counts(NOTIFIER_MAX_DIRECT_CALLBACK_TRANSACTIONS + 1, 0,)
                .is_none()
        );
        assert!(matches!(
            notifier_fast_drop_reason_for_counts(NOTIFIER_MAX_DIRECT_CALLBACK_TRANSACTIONS + 1, 1,),
            Some(FastDropReason::BatchTooLarge)
        ));
    }

    #[test]
    fn pre_attach_slot_updates_never_poison_attach() {
        let service = Arc::new(VaultMevService::new(&test_config()));

        // Geyser slot updates arrive before attach_tx_api on a live validator.
        // They must report not-leader without arming the refresh backoff.
        assert!(!service.is_leader_slot(1));
        assert!(
            service
                .leader_slots
                .lock()
                .unwrap()
                .last_failed_refresh
                .is_none()
        );

        // Attach must succeed even when the initial schedule refresh fails;
        // is_leader_slot retries later with backoff.
        service.attach_tx_api(failing_refresh_api()).unwrap();
        assert!(service.tx_api.get().is_some());
    }

    #[test]
    fn failed_identity_change_refresh_never_reuses_old_leader_slots() {
        let service = VaultMevService::new(&test_config());
        assert!(service.tx_api.set(failing_refresh_api()).is_ok());
        let old_identity = Pubkey::new_from_array([1u8; 32]);
        {
            let mut cache = service.leader_slots.lock().unwrap();
            cache.slots.insert(100);
            cache.max_slot = Some(100);
            cache.last_refresh = Some(Instant::now());
            cache.cached_identity = Some((
                old_identity,
                Instant::now() - IDENTITY_CHECK_INTERVAL - Duration::from_secs(1),
            ));
        }

        assert!(!service.is_leader_slot(100));
        assert_eq!(
            service
                .leader_slots
                .lock()
                .unwrap()
                .cached_identity
                .map(|(identity, _)| identity),
            Some(old_identity)
        );
    }

    #[test]
    fn empty_generic_filters_match_nothing() {
        let filters = SubscriptionFilters::from_raw(Vec::new());
        let account = tx_account(Pubkey::new_unique(), Pubkey::new_unique(), &[1, 2, 3]);
        assert!(!filters.matches_account(&account));

        // Overflowing memcmp offsets are ignored without broadening membership.
        let invalid_filter = AccountFilter {
            owner: Pubkey::new_unique(),
            memcmp: vec![MemcmpFilter {
                offset: usize::MAX,
                bytes: vec![1],
            }],
            data_size: None,
        };
        let filters = SubscriptionFilters::from_raw(vec![invalid_filter]);

        assert!(!filters.matches_account(&account));
    }

    #[test]
    fn sharded_exact_accounts_match_and_add_idempotently() {
        let subscribed_account = Pubkey::new_unique();
        let accounts = ShardedAccountSet::from_accounts([subscribed_account]);
        assert!(accounts.contains(&subscribed_account));
        assert!(!accounts.contains(&Pubkey::new_unique()));
        let (accounts, added) = accounts.add([subscribed_account]);
        assert!(added.is_empty());
        assert_eq!(accounts.len, 1);
        let new_account = Pubkey::new_unique();
        let (accounts, added) = accounts.add([new_account, new_account]);
        assert_eq!(added, vec![new_account]);
        assert_eq!(accounts.len, 2);
        assert!(accounts.contains(&new_account));
    }

    fn benchmark_percentiles(mut samples: Vec<u128>, operations_per_sample: u128) -> (u128, u128) {
        samples.sort_unstable();
        let p50 = samples[samples.len() / 2] / operations_per_sample;
        let p99 = samples[samples.len() * 99 / 100] / operations_per_sample;
        (p50, p99)
    }

    fn sample_hot_path(
        mut operation: impl FnMut(),
        samples: usize,
        operations: usize,
    ) -> (u128, u128) {
        let mut timings = Vec::with_capacity(samples);
        for _ in 0..samples {
            let started = Instant::now();
            for _ in 0..operations {
                operation();
            }
            timings.push(started.elapsed().as_nanos());
        }
        benchmark_percentiles(timings, operations as u128)
    }

    /// Manual release-mode acceptance benchmark. It compares the old monolithic exact set with
    /// the new sharded set and conservatively compares the old/new callback gate around the same
    /// bounded crossbeam enqueue. Three repetitions expose scheduler noise without making timing
    /// a flaky unit-test assertion.
    #[test]
    #[ignore]
    fn benchmark_exact_matching_and_callback_enqueue() {
        const SAMPLES: usize = 4_000;
        const OPERATIONS: usize = 64;
        let accounts = (0..32_768)
            .map(|_| Pubkey::new_unique())
            .collect::<Vec<_>>();
        let legacy = AHashSet::from_iter(accounts.iter().copied());
        let sharded = ShardedAccountSet::from_accounts(accounts.iter().copied());
        let mut targets = accounts.iter().step_by(32).copied().collect::<Vec<_>>();
        targets.extend((0..targets.len()).map(|_| Pubkey::new_unique()));

        let service = service_with_active_subscription();
        let (batch_sender, _batch_receiver) = bounded(1);
        service.relevant_batch_queue.set(batch_sender).unwrap();
        let (enqueue_sender, enqueue_receiver) = bounded(1);

        for repetition in 1..=3 {
            let mut index = 0usize;
            let legacy_match = sample_hot_path(
                || {
                    let target = &targets[index % targets.len()];
                    std::hint::black_box(legacy.contains(target));
                    index += 1;
                },
                SAMPLES,
                OPERATIONS,
            );
            index = 0;
            let sharded_match = sample_hot_path(
                || {
                    let target = &targets[index % targets.len()];
                    std::hint::black_box(sharded.contains(target));
                    index += 1;
                },
                SAMPLES,
                OPERATIONS,
            );

            let old_callback_enqueue = sample_hot_path(
                || {
                    if !service.exit.load(Ordering::Acquire) {
                        let subscriptions = service.subscriptions.load();
                        if subscriptions.updates_sender.is_some()
                            && subscriptions.exact_accounts.len != 0
                        {
                            let _ = enqueue_sender.try_send(1u8);
                            let _ = enqueue_receiver.try_recv();
                        }
                    }
                },
                SAMPLES,
                OPERATIONS,
            );
            let new_callback_enqueue = sample_hot_path(
                || {
                    if service.transaction_notifications_ready() {
                        let _ = enqueue_sender.try_send(1u8);
                        let _ = enqueue_receiver.try_recv();
                    }
                },
                SAMPLES,
                OPERATIONS,
            );
            eprintln!(
                "vault_hot_path repetition={repetition} exact_legacy_p50_ns={} \
                 exact_legacy_p99_ns={} exact_sharded_p50_ns={} exact_sharded_p99_ns={} \
                 callback_old_p50_ns={} callback_old_p99_ns={} callback_new_p50_ns={} \
                 callback_new_p99_ns={}",
                legacy_match.0,
                legacy_match.1,
                sharded_match.0,
                sharded_match.1,
                old_callback_enqueue.0,
                old_callback_enqueue.1,
                new_callback_enqueue.0,
                new_callback_enqueue.1,
            );
        }
    }

    #[test]
    fn exact_additions_do_not_change_generic_filter_versions() {
        let owner = Pubkey::new_unique();
        let initial = Arc::new(SubscriptionFilters::from_raw(vec![AccountFilter {
            owner,
            memcmp: Vec::new(),
            data_size: None,
        }]));
        let registry = FilterSnapshotRegistry::default().next_with(Arc::clone(&initial));
        let version = registry.current_version;
        let exact = ShardedAccountSet::default();
        let (exact, added) = exact.add([Pubkey::new_unique()]);
        assert_eq!(added.len(), 1);
        assert_eq!(exact.len, 1);
        assert_eq!(registry.current_version, version);
        assert!(Arc::ptr_eq(&registry.get(version).unwrap(), &initial));
    }

    #[test]
    fn compaction_preserves_additions_newer_than_its_base_generation() {
        let retained = Pubkey::new_unique();
        let stale = Pubkey::new_unique();
        let concurrent_add = Pubkey::new_unique();
        let add_generations = AHashMap::from_iter([(stale, 3), (concurrent_add, 8)]);
        let compacted = compact_membership([retained], &add_generations, 7);
        assert!(compacted.contains(&retained));
        assert!(compacted.contains(&concurrent_add));
        assert!(!compacted.contains(&stale));
    }

    #[test]
    fn delivery_state_is_bounded_when_slot_terminal_is_dropped() {
        let newest = BankKey::new(REORDER_MAX_RETAINED_SLOTS as u64 + 100, None);
        let oldest = BankKey::new(1, None);
        let mut last_emitted_index_by_slot = HashMap::from([(oldest, 4), (newest, 8)]);
        let mut dedupe_cache_by_slot = HashMap::from([
            (oldest, SlotDedupeCache::default()),
            (newest, SlotDedupeCache::default()),
        ]);

        prune_delivery_state(&mut last_emitted_index_by_slot, &mut dedupe_cache_by_slot);

        assert!(!last_emitted_index_by_slot.contains_key(&oldest));
        assert!(!dedupe_cache_by_slot.contains_key(&oldest));
        assert!(last_emitted_index_by_slot.contains_key(&newest));
        assert!(dedupe_cache_by_slot.contains_key(&newest));
    }

    #[test]
    fn pending_activation_timeout_is_detected_without_another_processed_slot() {
        let now = Instant::now();
        let mut activation = PendingActivation {
            session_id: [1; 16],
            request_id: 1,
            membership_generation: 1,
            accounts: Vec::new(),
            queued_at: now,
            attempt_started_at: None,
        };
        assert!(!activation_has_expired(&activation, now));
        activation.attempt_started_at = Some(now.checked_sub(ACTIVATION_TIMEOUT).unwrap());
        assert!(activation_has_expired(&activation, now));
    }

    #[test]
    fn activation_timeout_is_not_armed_before_a_bank_read_attempt() {
        let now = Instant::now();
        let activation = PendingActivation {
            session_id: [1; 16],
            request_id: 1,
            membership_generation: 1,
            accounts: Vec::new(),
            queued_at: now.checked_sub(ACTIVATION_TIMEOUT * 2).unwrap(),
            attempt_started_at: None,
        };
        assert!(!activation_has_expired(&activation, now));
    }

    #[test]
    fn initial_activation_account_limit_fits_the_auxiliary_queue() {
        assert!(INITIAL_SUBSCRIPTION_ACCOUNTS_MAX >= 65_536);
        assert_eq!(
            INITIAL_SUBSCRIPTION_ACCOUNTS_MAX.div_ceil(SNAPSHOT_READ_CHUNK),
            OUTBOUND_AUX_QUEUE_CAPACITY,
        );
    }

    #[test]
    fn pumpfun_hints_match_spl_and_token_2022_owner_at_offset_32() {
        let hint = Pubkey::new_unique();
        let hints = AHashSet::from_iter([hint]);
        for owner in [spl_token_interface::ID, spl_token_2022_interface::ID] {
            let mut account = AccountSharedData::new(1, 72, &owner);
            account.data_as_mut_slice()[32..64].copy_from_slice(&hint.to_bytes());
            assert!(matches_pumpfun_hint(&hints, &account));
        }

        let mut wrong_hint = AccountSharedData::new(1, 72, &spl_token_interface::ID);
        wrong_hint.data_as_mut_slice()[32..64].copy_from_slice(&Pubkey::new_unique().to_bytes());
        assert!(!matches_pumpfun_hint(&hints, &wrong_hint));
        let wrong_owner = AccountSharedData::new(1, 72, &Pubkey::new_unique());
        assert!(!matches_pumpfun_hint(&hints, &wrong_owner));
        let short = AccountSharedData::new(1, 63, &spl_token_interface::ID);
        assert!(!matches_pumpfun_hint(&hints, &short));
    }

    #[test]
    fn outbound_ring_is_bounded_and_reports_unavailable_replay() {
        let mut state = OutboundState {
            session_id: Some([1; 16]),
            next_sequence: 5,
            ..OutboundState::default()
        };
        for sequence in 1..5 {
            state
                .push_frame(sequence, Arc::new(vec![sequence as u8; 3]), 3, 9)
                .unwrap();
        }
        assert_eq!(state.ring.len(), 3);
        assert_eq!(state.ring_bytes, 9);
        assert_eq!(state.ring.front().unwrap().sequence, 2);
        assert!(state.replay_from(1).is_none());
        assert!(state.replay_from(5).is_none());
        let replay = state.replay_from(3).unwrap();
        assert_eq!(replay.len(), 2);
        assert_eq!(replay[0].as_slice(), &[3; 3]);
        assert!(state.push_frame(5, Arc::new(vec![0; 10]), 3, 9).is_err());
    }

    #[test]
    fn outbound_worker_assigns_strict_sequences_and_replays_original_frames() {
        let service = Arc::new(VaultMevService::new(&test_config()));
        service.spawn_outbound_worker().unwrap();
        let session_id = [9; 16];
        let (sender, receiver) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        service.subscriptions.store(Arc::new(Subscriptions {
            session_id: Some(session_id),
            updates_sender: Some(("test".into(), sender)),
            ..Subscriptions::default()
        }));
        *service.outbound_state.lock().unwrap() = OutboundState {
            session_id: Some(session_id),
            // This test installs the session manually; model an already-sent StreamOpened frame.
            next_sequence: 2,
            ..OutboundState::default()
        };
        service.stream_ready.store(true, Ordering::Release);

        for request_id in 1..=3 {
            service.enqueue_update(
                7,
                false,
                MessageContent::ControlApplied(ControlAppliedUpdate {
                    request_id,
                    kind: AppliedControlKind::Filters,
                    generation: request_id,
                }),
            );
        }
        let mut original = Vec::new();
        for expected in 2..=4 {
            let bytes = receiver.try_recv_timeout(Duration::from_secs(1)).unwrap();
            let message: UpdateMessage = bincode::deserialize(&bytes).unwrap();
            assert_eq!(message.session_id, session_id);
            assert_eq!(message.sequence, expected);
            original.push(bytes);
        }

        service.handle_control_message(ControlMessage::ReplayFrom {
            session_id,
            sequence: 3,
        });
        for expected in &original[1..] {
            let replayed = receiver.try_recv_timeout(Duration::from_secs(1)).unwrap();
            assert_eq!(replayed.as_slice(), expected.as_slice());
        }

        service.close_updates_stream_for_session(Some(session_id), "test reset");
        assert!(service.subscriptions.load().session_id.is_none());
        let state = service.outbound_state.lock().unwrap();
        assert!(state.session_id.is_none());
        assert!(state.ring.is_empty());
        drop(state);
        service.shutdown();
        service.join().unwrap();
    }

    #[test]
    fn stale_session_close_cannot_invalidate_replacement_stream() {
        let service = VaultMevService::new(&test_config());
        let replacement_session = [10; 16];
        let (sender, _receiver) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        service.subscriptions.store(Arc::new(Subscriptions {
            session_id: Some(replacement_session),
            updates_sender: Some(("replacement".into(), sender)),
            ..Subscriptions::default()
        }));
        service.stream_ready.store(true, Ordering::Release);

        service.close_updates_stream_for_session(Some([9; 16]), "stale send failure");

        assert!(service.stream_ready.load(Ordering::Acquire));
        assert_eq!(
            service.subscriptions.load().session_id,
            Some(replacement_session)
        );
        assert!(service.subscriptions.load().updates_sender.is_some());
    }

    #[test]
    fn outbound_worker_cannot_apply_stale_poison_to_replacement_stream() {
        let service = Arc::new(VaultMevService::new(&test_config()));
        service.spawn_outbound_worker().unwrap();
        let old_session = [9; 16];
        let replacement_session = [10; 16];
        let (old_sender, _old_receiver) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        service.subscriptions.store(Arc::new(Subscriptions {
            session_id: Some(old_session),
            updates_sender: Some(("old".into(), old_sender)),
            ..Subscriptions::default()
        }));
        service.stream_ready.store(true, Ordering::Release);

        // Hold stream replacement synchronization until the outbound worker has observed the old
        // session's poison and is waiting to close it.
        let stream_state_guard = service.stream_state_lock.lock().unwrap();
        service.stream_poisoned.store(true, Ordering::Release);
        thread::sleep(Duration::from_millis(50));
        let (replacement_sender, _replacement_receiver) =
            ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        service.subscriptions.store(Arc::new(Subscriptions {
            session_id: Some(replacement_session),
            updates_sender: Some(("replacement".into(), replacement_sender)),
            ..Subscriptions::default()
        }));
        service.stream_poisoned.store(false, Ordering::Release);
        drop(stream_state_guard);
        thread::sleep(Duration::from_millis(50));

        assert_eq!(
            service.subscriptions.load().session_id,
            Some(replacement_session)
        );
        assert!(service.subscriptions.load().updates_sender.is_some());

        service.shutdown();
        service.join().unwrap();
    }

    #[test]
    fn stale_session_poison_cannot_invalidate_replacement_stream() {
        let service = VaultMevService::new(&test_config());
        let replacement_session = [10; 16];
        let (sender, _receiver) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        service.subscriptions.store(Arc::new(Subscriptions {
            session_id: Some(replacement_session),
            updates_sender: Some(("replacement".into(), sender)),
            ..Subscriptions::default()
        }));
        service.stream_ready.store(true, Ordering::Release);

        service.poison_stream_for_session([9; 16], "stale activation failure");

        assert!(!service.stream_poisoned.load(Ordering::Acquire));
        assert!(service.stream_ready.load(Ordering::Acquire));
        assert_eq!(
            service.subscriptions.load().session_id,
            Some(replacement_session)
        );
    }

    #[test]
    fn old_activation_cannot_be_relabelled_as_replacement_session() {
        let service = VaultMevService::new(&test_config());
        let (outbound_sender, outbound_receiver) = bounded(1);
        service.outbound_queue.set(outbound_sender).unwrap();
        let replacement_session = [10; 16];
        let (sender, _receiver) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        service.subscriptions.store(Arc::new(Subscriptions {
            session_id: Some(replacement_session),
            updates_sender: Some(("replacement".into(), sender)),
            ..Subscriptions::default()
        }));
        service.stream_ready.store(true, Ordering::Release);

        service
            .emit_completed_activation(
                7,
                &PendingActivation {
                    session_id: [9; 16],
                    request_id: 77,
                    membership_generation: 12,
                    accounts: Vec::new(),
                    queued_at: Instant::now(),
                    attempt_started_at: Some(Instant::now()),
                },
            )
            .unwrap();

        assert!(outbound_receiver.try_recv().is_err());
        assert!(!service.stream_poisoned.load(Ordering::Acquire));
    }

    #[test]
    fn outbound_stream_open_barrier_tracks_unsent_sequence_one() {
        let service = VaultMevService::new(&test_config());
        assert!(!service.outbound_waiting_for_stream_open());
        *service.outbound_state.lock().unwrap() = OutboundState {
            session_id: Some([1; 16]),
            next_sequence: 1,
            ..OutboundState::default()
        };
        assert!(service.outbound_waiting_for_stream_open());
        service.outbound_state.lock().unwrap().next_sequence = 2;
        assert!(!service.outbound_waiting_for_stream_open());
    }

    #[test]
    fn stream_opened_stays_first_across_stale_transaction_backlog_and_ready_aux() {
        let service = Arc::new(VaultMevService::new(&test_config()));
        service.spawn_outbound_worker().unwrap();
        let session_id = [3; 16];
        let (sender, receiver) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();

        let mut outbound_state = service.outbound_state.lock().unwrap();
        *outbound_state = OutboundState {
            session_id: Some(session_id),
            next_sequence: 1,
            ..OutboundState::default()
        };
        service.subscriptions.store(Arc::new(Subscriptions {
            session_id: Some(session_id),
            updates_sender: Some(("replacement".into(), sender)),
            ..Subscriptions::default()
        }));
        service.stream_ready.store(true, Ordering::Release);

        let transaction_queue = service.outbound_transaction_queue.get().unwrap();
        for request_id in 0..OUTBOUND_TRANSACTION_BURST {
            transaction_queue
                .try_send(OutboundEvent::Message {
                    session_id: [2; 16],
                    slot: 0,
                    is_leader: false,
                    content: MessageContent::ControlApplied(ControlAppliedUpdate {
                        request_id: request_id as u64,
                        kind: AppliedControlKind::Filters,
                        generation: 1,
                    }),
                })
                .unwrap();
        }
        transaction_queue
            .try_send(OutboundEvent::Message {
                session_id,
                slot: 0,
                is_leader: false,
                content: MessageContent::StreamOpened(StreamOpenedUpdate {
                    protocol_version: STREAM_PROTOCOL_VERSION,
                    membership_generation: 1,
                    filter_generation: 1,
                    pumpfun_hint_generation: 1,
                }),
            })
            .unwrap();
        service
            .outbound_queue
            .get()
            .unwrap()
            .try_send(OutboundEvent::Message {
                session_id,
                slot: 1,
                is_leader: false,
                content: MessageContent::ControlApplied(ControlAppliedUpdate {
                    request_id: 999,
                    kind: AppliedControlKind::PumpfunHints,
                    generation: 1,
                }),
            })
            .unwrap();
        drop(outbound_state);

        let first = receiver.try_recv_timeout(Duration::from_secs(1)).unwrap();
        let first: UpdateMessage = bincode::deserialize(&first).unwrap();
        assert_eq!(first.sequence, 1);
        assert!(matches!(first.content, MessageContent::StreamOpened(_)));

        service.shutdown();
        service.join().unwrap();
    }

    #[test]
    fn expired_activation_from_replaced_session_cannot_poison_current_session() {
        let service = Arc::new(VaultMevService::new(&test_config()));
        service.spawn_activation_worker().unwrap();
        let old_session = [4; 16];
        let replacement_session = [5; 16];
        let (old_sender, _old_receiver) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        service.subscriptions.store(Arc::new(Subscriptions {
            session_id: Some(old_session),
            updates_sender: Some(("old".into(), old_sender)),
            ..Subscriptions::default()
        }));
        service.stream_ready.store(true, Ordering::Release);

        let stream_state_guard = service.stream_state_lock.lock().unwrap();
        service
            .activation_queue
            .get()
            .unwrap()
            .try_send(ActivationEvent::Add(PendingActivation {
                session_id: old_session,
                request_id: 1,
                membership_generation: 1,
                accounts: Vec::new(),
                queued_at: Instant::now(),
                attempt_started_at: Some(Instant::now().checked_sub(ACTIVATION_TIMEOUT).unwrap()),
            }))
            .unwrap();
        thread::sleep(Duration::from_millis(150));
        let (replacement_sender, _replacement_receiver) =
            ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        service.subscriptions.store(Arc::new(Subscriptions {
            session_id: Some(replacement_session),
            updates_sender: Some(("replacement".into(), replacement_sender)),
            ..Subscriptions::default()
        }));
        drop(stream_state_guard);
        thread::sleep(Duration::from_millis(50));

        assert!(!service.stream_poisoned.load(Ordering::Acquire));
        assert_eq!(
            service.subscriptions.load().session_id,
            Some(replacement_session)
        );

        service.shutdown();
        service.join().unwrap();
    }

    #[test]
    fn stale_replay_request_cannot_poison_current_stream_when_queue_is_full() {
        let service = VaultMevService::new(&test_config());
        let replacement_session = [10; 16];
        let (sender, _receiver) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        service.subscriptions.store(Arc::new(Subscriptions {
            session_id: Some(replacement_session),
            updates_sender: Some(("replacement".into(), sender)),
            ..Subscriptions::default()
        }));
        service.stream_ready.store(true, Ordering::Release);
        let (queue, _queue_receiver) = bounded(1);
        queue
            .try_send(OutboundEvent::ReplayFrom {
                session_id: replacement_session,
                sequence: 1,
            })
            .unwrap();
        service.outbound_transaction_queue.set(queue).unwrap();

        service.handle_control_message(ControlMessage::ReplayFrom {
            session_id: [9; 16],
            sequence: 1,
        });

        assert!(!service.stream_poisoned.load(Ordering::Acquire));
        assert_eq!(
            service.subscriptions.load().session_id,
            Some(replacement_session)
        );
    }

    #[test]
    fn open_stream_activates_initial_accounts_only_after_bank_is_processed() {
        let service = Arc::new(VaultMevService::new(&test_config()));
        service.spawn_outbound_worker().unwrap();
        service.spawn_activation_worker().unwrap();
        assert!(service.tx_api.set(completed_data_api()).is_ok());
        let (batch_sender, _batch_receiver) = bounded(1);
        service.relevant_batch_queue.set(batch_sender).unwrap();
        let (updates_sender, receiver) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        let (simulation_sender, simulation_receiver) =
            ipc_channel::ipc::channel::<SimulationStreamMessage>().unwrap();
        let session_id = [11; 16];
        let subscribed = Pubkey::new_from_array([1; 32]);

        assert!(!service.transaction_notifications_ready());
        service.spawn_transaction_workers().unwrap();
        service.install_open_stream(
            session_id,
            "test".into(),
            updates_sender,
            simulation_sender,
            Vec::new(),
            vec![subscribed],
            Vec::new(),
        );
        assert!(matches!(
            simulation_receiver
                .try_recv_timeout(Duration::from_secs(1))
                .unwrap(),
            SimulationStreamMessage::Opened {
                protocol_version: STREAM_PROTOCOL_VERSION,
                session_id: opened_session,
                ..
            } if opened_session == session_id
        ));
        let first_frame = receiver.try_recv_timeout(Duration::from_secs(1)).unwrap();
        let first: UpdateMessage = bincode::deserialize(&first_frame).unwrap();
        assert_eq!(first.session_id, session_id);
        assert_eq!(first.sequence, 1);
        assert!(matches!(first.content, MessageContent::StreamOpened(_)));
        assert!(service.transaction_notifications_ready());
        assert!(
            receiver
                .try_recv_timeout(Duration::from_millis(30))
                .is_err()
        );

        let adapter = VaultMevGeyserAdapter::new(Arc::clone(&service));
        adapter
            .update_slot_status(7, None, &GeyserSlotStatus::Completed)
            .unwrap();
        assert!(
            receiver
                .try_recv_timeout(Duration::from_millis(30))
                .is_err()
        );
        adapter
            .update_slot_status(7, None, &GeyserSlotStatus::Processed)
            .unwrap();
        let activation_frame = receiver.try_recv_timeout(Duration::from_secs(1)).unwrap();
        let activation: UpdateMessage = bincode::deserialize(&activation_frame).unwrap();
        assert_eq!(activation.sequence, 2);
        let MessageContent::AccountsActivated(activated) = activation.content else {
            panic!("expected initial activation frame");
        };
        assert_eq!(activated.request_id, 0);
        assert_eq!(activated.membership_generation, 1);
        assert_eq!(activated.slot, 7);
        assert_eq!(activated.accounts.len(), 1);
        assert_eq!(activated.accounts[0].pubkey, subscribed);
        assert!(activated.missing.is_empty());

        service.enqueue_update(
            1,
            false,
            MessageContent::ControlApplied(ControlAppliedUpdate {
                request_id: 7,
                kind: AppliedControlKind::PumpfunHints,
                generation: 2,
            }),
        );
        let next = receiver.try_recv_timeout(Duration::from_secs(1)).unwrap();
        let next: UpdateMessage = bincode::deserialize(&next).unwrap();
        assert_eq!(next.sequence, 3);

        service.shutdown();
        service.join().unwrap();
    }

    #[test]
    fn simulation_result_bypasses_ordered_outbound_stream() {
        let service = VaultMevService::new(&test_config());
        let session_id = [12; 16];
        let (sender, receiver) = ipc_channel::ipc::channel::<SimulationStreamMessage>().unwrap();
        service
            .simulation_results_sink
            .store(Some(Arc::new(SimulationResultsSink { session_id, sender })));

        service.send_simulate_tx_update(
            session_id,
            42,
            LeaderSimulateTransactionResult {
                status: SubmitTransactionStatus::Success,
                slot: 7,
                is_leader: false,
                units_consumed: 123,
                loaded_accounts_data_size: 456,
                fee: Some(5000),
                err: None,
                logs: vec!["ok".to_string()],
                failure_provenance: None,
                post_accounts: Vec::new(),
                timing_summary: None,
            },
        );

        let response = receiver.try_recv_timeout(Duration::from_secs(1)).unwrap();
        let SimulationStreamMessage::Response {
            session_id: response_session,
            update,
        } = response
        else {
            panic!("expected dedicated simulation response");
        };
        assert_eq!(response_session, session_id);
        assert_eq!(update.request_id, 42);
        assert_eq!(update.units_consumed, 123);
        assert!(!service.stream_poisoned.load(Ordering::Acquire));
        assert!(service.outbound_queue.get().is_none());
    }

    #[test]
    fn open_stream_poisoned_when_initial_activation_cannot_be_queued() {
        let service = Arc::new(VaultMevService::new(&test_config()));
        service.spawn_outbound_worker().unwrap();
        let (updates_sender, _receiver) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        let (simulation_sender, _simulation_receiver) =
            ipc_channel::ipc::channel::<SimulationStreamMessage>().unwrap();

        service.spawn_transaction_workers().unwrap();
        service.install_open_stream(
            [14; 16],
            "test".into(),
            updates_sender,
            simulation_sender,
            Vec::new(),
            vec![Pubkey::new_unique()],
            Vec::new(),
        );

        assert!(service.stream_poisoned.load(Ordering::Acquire));
        assert!(!service.transaction_notifications_ready());
        service.shutdown();
        service.join().unwrap();
    }

    #[test]
    fn pumpfun_hint_updates_do_not_replace_accounts_or_generic_filters() {
        let service = Arc::new(VaultMevService::new(&test_config()));
        service.spawn_transaction_workers().unwrap();
        service.spawn_outbound_worker().unwrap();
        service.spawn_activation_worker().unwrap();
        let session_id = [13; 16];
        let exact = Pubkey::new_unique();
        let filter_owner = Pubkey::new_unique();
        let (sender, receiver) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        let (simulation_sender, simulation_receiver) =
            ipc_channel::ipc::channel::<SimulationStreamMessage>().unwrap();
        service.install_open_stream(
            session_id,
            "test".into(),
            sender,
            simulation_sender,
            vec![AccountFilter {
                owner: filter_owner,
                memcmp: Vec::new(),
                data_size: None,
            }],
            vec![exact],
            Vec::new(),
        );
        let _simulation_opened = simulation_receiver
            .try_recv_timeout(Duration::from_secs(1))
            .unwrap();
        let _opened = receiver.try_recv_timeout(Duration::from_secs(1)).unwrap();
        let before = service.subscriptions.load_full();

        let hint = Pubkey::new_unique();
        service.handle_control_message(ControlMessage::SetPumpfunHints {
            session_id,
            request_id: 1,
            bonding_curves: vec![hint],
        });
        let _ack = receiver.try_recv_timeout(Duration::from_secs(1)).unwrap();
        let after = service.subscriptions.load_full();

        assert_eq!(after.membership_generation, before.membership_generation);
        assert_eq!(after.filter_version, before.filter_version);
        assert!(Arc::ptr_eq(&after.exact_accounts, &before.exact_accounts));
        assert!(Arc::ptr_eq(&after.filter_data, &before.filter_data));
        assert!(after.exact_accounts.contains(&exact));
        assert!(after.pumpfun_hints.contains(&hint));

        service.shutdown();
        service.join().unwrap();
    }

    #[test]
    fn processed_bank_activation_is_fenced_by_session_and_membership_generation() {
        let service = Arc::new(VaultMevService::new(&test_config()));
        service.spawn_outbound_worker().unwrap();
        service.spawn_activation_worker().unwrap();
        assert!(service.tx_api.set(completed_data_api()).is_ok());
        let session_id = [12; 16];
        let (sender, receiver) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        service.subscriptions.store(Arc::new(Subscriptions {
            membership_generation: 2,
            session_id: Some(session_id),
            updates_sender: Some(("test".into(), sender)),
            ..Subscriptions::default()
        }));
        *service.outbound_state.lock().unwrap() = OutboundState {
            session_id: Some(session_id),
            // This test installs the session manually; model an already-sent StreamOpened frame.
            next_sequence: 2,
            ..OutboundState::default()
        };
        service.stream_ready.store(true, Ordering::Release);
        let subscribed = Pubkey::new_from_array([1; 32]);
        service
            .activation_queue
            .get()
            .unwrap()
            .try_send(ActivationEvent::Add(PendingActivation {
                session_id,
                request_id: 44,
                membership_generation: 2,
                accounts: vec![subscribed],
                queued_at: Instant::now(),
                attempt_started_at: None,
            }))
            .unwrap();

        service
            .activation_queue
            .get()
            .unwrap()
            .try_send(ActivationEvent::BankProcessed {
                session_id: [11; 16],
                membership_generation: u64::MAX,
                slot: 7,
            })
            .unwrap();
        assert!(
            receiver
                .try_recv_timeout(Duration::from_millis(30))
                .is_err()
        );

        service
            .activation_queue
            .get()
            .unwrap()
            .try_send(ActivationEvent::BankProcessed {
                session_id,
                membership_generation: 1,
                slot: 7,
            })
            .unwrap();
        assert!(
            receiver
                .try_recv_timeout(Duration::from_millis(30))
                .is_err()
        );

        service
            .activation_queue
            .get()
            .unwrap()
            .try_send(ActivationEvent::BankProcessed {
                session_id,
                membership_generation: 2,
                slot: 7,
            })
            .unwrap();
        let frame = receiver.try_recv_timeout(Duration::from_secs(1)).unwrap();
        let message: UpdateMessage = bincode::deserialize(&frame).unwrap();
        assert_eq!(message.session_id, session_id);
        assert_eq!(message.sequence, 2);
        let MessageContent::AccountsActivated(activated) = message.content else {
            panic!("expected activation frame");
        };
        assert_eq!(activated.membership_generation, 2);
        assert_eq!(activated.slot, 7);
        assert_eq!(activated.accounts.len(), 1);
        assert_eq!(activated.accounts[0].pubkey, subscribed);

        service.shutdown();
        service.join().unwrap();
    }

    #[test]
    fn activation_waits_for_processed_retries_unavailable_and_chunks_present_missing() {
        let service = Arc::new(VaultMevService::new(&test_config()));
        service.spawn_outbound_worker().unwrap();
        service.spawn_activation_worker().unwrap();
        assert!(service.tx_api.set(completed_data_api()).is_ok());
        let session_id = [12; 16];
        let (sender, receiver) = ipc_channel::ipc::channel::<Arc<Vec<u8>>>().unwrap();
        service.subscriptions.store(Arc::new(Subscriptions {
            session_id: Some(session_id),
            updates_sender: Some(("test".into(), sender)),
            ..Subscriptions::default()
        }));
        *service.outbound_state.lock().unwrap() = OutboundState {
            session_id: Some(session_id),
            // This test installs the session manually; model an already-sent StreamOpened frame.
            next_sequence: 2,
            ..OutboundState::default()
        };
        service.stream_ready.store(true, Ordering::Release);

        let accounts = (0..257)
            .map(|index| {
                let mut bytes = [0u8; 32];
                bytes[0] = u8::from(index % 2 != 0);
                bytes[1..9].copy_from_slice(&(index as u64).to_le_bytes());
                Pubkey::new_from_array(bytes)
            })
            .collect::<Vec<_>>();
        service
            .activation_queue
            .get()
            .unwrap()
            .try_send(ActivationEvent::Add(PendingActivation {
                session_id,
                request_id: 44,
                membership_generation: 2,
                accounts,
                queued_at: Instant::now(),
                attempt_started_at: None,
            }))
            .unwrap();
        assert!(
            receiver
                .try_recv_timeout(Duration::from_millis(30))
                .is_err()
        );

        service
            .activation_queue
            .get()
            .unwrap()
            .try_send(ActivationEvent::BankProcessed {
                session_id,
                membership_generation: 2,
                slot: 99,
            })
            .unwrap();
        assert!(
            receiver
                .try_recv_timeout(Duration::from_millis(30))
                .is_err()
        );

        service
            .activation_queue
            .get()
            .unwrap()
            .try_send(ActivationEvent::BankProcessed {
                session_id,
                membership_generation: 2,
                slot: 7,
            })
            .unwrap();
        let mut present = 0;
        let mut missing = 0;
        for expected_chunk in 0..2 {
            let frame = receiver.try_recv_timeout(Duration::from_secs(1)).unwrap();
            let message: UpdateMessage = bincode::deserialize(&frame).unwrap();
            let MessageContent::AccountsActivated(activated) = message.content else {
                panic!("expected activation frame");
            };
            assert_eq!(activated.slot, 7);
            assert_eq!(activated.chunk_index, expected_chunk);
            assert_eq!(activated.chunk_count, 2);
            present += activated.accounts.len();
            missing += activated.missing.len();
        }
        assert_eq!(present, 128);
        assert_eq!(missing, 129);

        service.shutdown();
        service.join().unwrap();
    }

    #[test]
    fn subscription_filters_match_owner_with_data_size_no_memcmp() {
        let owner = Pubkey::new_unique();
        let filter = AccountFilter {
            owner,
            memcmp: Vec::new(),
            data_size: Some(4),
        };
        let filters = SubscriptionFilters::from_raw(vec![filter]);

        let matching = tx_account(Pubkey::new_unique(), owner, &[1, 2, 3, 4]);
        let wrong_size = tx_account(Pubkey::new_unique(), owner, &[1, 2, 3]);
        let wrong_owner = tx_account(Pubkey::new_unique(), Pubkey::new_unique(), &[1, 2, 3, 4]);

        assert!(filters.matches_account(&matching));
        assert!(!filters.matches_account(&wrong_size));
        assert!(!filters.matches_account(&wrong_owner));
    }

    #[test]
    fn subscription_filters_anchor_index_rechecks_full_filter_for_candidates() {
        let owner = Pubkey::new_unique();
        let shared_anchor = MemcmpFilter {
            offset: 0,
            bytes: vec![1, 2, 3],
        };

        let filter_one = AccountFilter {
            owner,
            memcmp: vec![
                shared_anchor.clone(),
                MemcmpFilter {
                    offset: 3,
                    bytes: vec![9],
                },
            ],
            data_size: None,
        };
        let filter_two = AccountFilter {
            owner,
            memcmp: vec![
                shared_anchor,
                MemcmpFilter {
                    offset: 4,
                    bytes: vec![8],
                },
            ],
            data_size: None,
        };
        let filters = SubscriptionFilters::from_raw(vec![filter_one, filter_two]);

        // Matches first candidate filter.
        let first = tx_account(Pubkey::new_unique(), owner, &[1, 2, 3, 9, 0]);
        assert!(filters.matches_account(&first));

        // Matches second candidate filter.
        let second = tx_account(Pubkey::new_unique(), owner, &[1, 2, 3, 0, 8]);
        assert!(filters.matches_account(&second));

        // Passes anchor but fails all full-filter checks.
        let none = tx_account(Pubkey::new_unique(), owner, &[1, 2, 3, 0, 0]);
        assert!(!filters.matches_account(&none));
    }

    #[test]
    fn subscription_filters_size_bucket_and_anchor_index_work_together() {
        let owner = Pubkey::new_unique();
        let filter = AccountFilter {
            owner,
            memcmp: vec![
                MemcmpFilter {
                    offset: 0,
                    bytes: vec![7, 7],
                },
                MemcmpFilter {
                    offset: 4,
                    bytes: vec![5],
                },
            ],
            data_size: Some(5),
        };
        let filters = SubscriptionFilters::from_raw(vec![filter]);

        let matching = tx_account(Pubkey::new_unique(), owner, &[7, 7, 0, 0, 5]);
        let wrong_size = tx_account(Pubkey::new_unique(), owner, &[7, 7, 0, 0, 5, 0]);
        let wrong_memcmp = tx_account(Pubkey::new_unique(), owner, &[7, 7, 0, 0, 4]);

        assert!(filters.matches_account(&matching));
        assert!(!filters.matches_account(&wrong_size));
        assert!(!filters.matches_account(&wrong_memcmp));
    }

    #[test]
    fn subscription_filters_match_owner_with_32_byte_memcmp() {
        let owner = Pubkey::new_unique();
        let expected_pubkey = Pubkey::new_unique();
        let filter = AccountFilter {
            owner,
            memcmp: vec![MemcmpFilter {
                offset: 8,
                bytes: expected_pubkey.to_bytes().to_vec(),
            }],
            data_size: None,
        };
        let filters = SubscriptionFilters::from_raw(vec![filter]);

        let mut matching_data = vec![0u8; 64];
        matching_data[8..40].copy_from_slice(&expected_pubkey.to_bytes());
        let matching = tx_account(Pubkey::new_unique(), owner, &matching_data);
        assert!(filters.matches_account(&matching));

        let mut wrong_data = matching_data.clone();
        wrong_data[12] ^= 0xFF;
        let wrong_memcmp = tx_account(Pubkey::new_unique(), owner, &wrong_data);
        assert!(!filters.matches_account(&wrong_memcmp));
    }

    fn owned_batch(
        slot: Slot,
        full_range_start: Option<usize>,
        full_range_end: Option<usize>,
        relevant_range_start: Option<usize>,
        relevant_range_end: Option<usize>,
        tx_indexes: &[Option<usize>],
        arrival_seq: u64,
        producer_source: TxWithAccountsProducerSource,
    ) -> OwnedTransactionBatch {
        let transactions = tx_indexes
            .iter()
            .enumerate()
            .map(|(idx, index)| OwnedTransactionInfo {
                signature: format!("sig-{slot}-{arrival_seq}-{idx}"),
                index: *index,
                writable_accounts: Vec::new(),
                chain_unix_timestamp: 0,
            })
            .collect::<Vec<_>>();

        OwnedTransactionBatch {
            bank: None,
            slot,
            bundle_id: None,
            leader_status: TransactionLeaderStatus::NotLeader,
            full_range_start,
            full_range_end,
            relevant_range_start,
            relevant_range_end,
            source_batch_seq: arrival_seq,
            producer_source,
            producer_recorded_at_ms: 0,
            producer_sent_at_ms: 0,
            replay_commit_to_cost_gate_us: None,
            replay_cost_gate_to_notifier_us: None,
            replay_entry_index: None,
            unified_scheduler_task_id: None,
            unified_scheduler_thread_id: None,
            arrival_seq,
            enqueued_at: Instant::now(),
            transactions,
        }
    }

    pub(super) fn replay_batch(
        slot: Slot,
        full_range_start: Option<usize>,
        full_range_end: Option<usize>,
        relevant_range_start: Option<usize>,
        relevant_range_end: Option<usize>,
        tx_indexes: &[Option<usize>],
        arrival_seq: u64,
    ) -> OwnedTransactionBatch {
        owned_batch(
            slot,
            full_range_start,
            full_range_end,
            relevant_range_start,
            relevant_range_end,
            tx_indexes,
            arrival_seq,
            TxWithAccountsProducerSource::ReplayBlockstore,
        )
    }

    fn coverage_event(
        slot: Slot,
        full_range_start: usize,
        full_range_end: usize,
        arrival_seq: u64,
        producer_source: TxWithAccountsProducerSource,
    ) -> CoverageEvent {
        CoverageEvent {
            bank_id: None,
            slot,
            full_range_start,
            full_range_end,
            source_batch_seq: arrival_seq,
            producer_source,
            producer_recorded_at_ms: 0,
            producer_sent_at_ms: 0,
            replay_entry_index: None,
            unified_scheduler_task_id: None,
            unified_scheduler_thread_id: None,
            arrival_seq,
            enqueued_at: Instant::now(),
        }
    }

    fn emitted_indexes(emits: &[ReorderEmit]) -> Vec<usize> {
        emits
            .iter()
            .flat_map(|emit| emit.batch.transactions.iter().filter_map(|tx| tx.index))
            .collect::<Vec<_>>()
    }

    #[test]
    fn priority_drain_collects_batch_and_coverage() {
        let (coverage_sender, coverage_receiver) = bounded::<CoverageEvent>(8);
        let (batch_sender, batch_receiver) = bounded::<QueuedBatchEvent>(8);

        coverage_sender
            .try_send(coverage_event(
                21,
                10,
                10,
                1,
                TxWithAccountsProducerSource::ReplayBlockstore,
            ))
            .expect("coverage send should succeed");
        batch_sender
            .try_send(QueuedBatchEvent::Batch(replay_batch(
                21,
                Some(10),
                Some(10),
                Some(10),
                Some(10),
                &[Some(10)],
                2,
            )))
            .expect("batch send should succeed");

        let drained = drain_priority_events(&coverage_receiver, &batch_receiver, true, true);
        assert!(!drained.coverage_disconnected);
        assert!(!drained.batch_disconnected);
        assert_eq!(drained.coverage_events.len(), 1);
        assert_eq!(drained.batch_events.len(), 1);
        assert!(matches!(
            drained.batch_events[0],
            QueuedBatchEvent::Batch(_)
        ));
        assert_eq!(drained.coverage_events[0].full_range_start, 10);
    }

    #[test]
    fn priority_drain_batch_burst_allows_coverage_progress() {
        let slot = 22;
        let (coverage_sender, coverage_receiver) = bounded::<CoverageEvent>(8);
        let (batch_sender, batch_receiver) = bounded::<QueuedBatchEvent>(BATCH_DRAIN_BURST + 8);

        coverage_sender
            .try_send(coverage_event(
                slot,
                10,
                10,
                1,
                TxWithAccountsProducerSource::ReplayBlockstore,
            ))
            .expect("coverage send should succeed");
        coverage_sender
            .try_send(coverage_event(
                slot,
                11,
                11,
                2,
                TxWithAccountsProducerSource::ReplayBlockstore,
            ))
            .expect("coverage send should succeed");
        for i in 0..(BATCH_DRAIN_BURST + 3) {
            let idx = 1_000 + i;
            batch_sender
                .try_send(QueuedBatchEvent::Batch(replay_batch(
                    slot,
                    Some(idx),
                    Some(idx),
                    Some(idx),
                    Some(idx),
                    &[Some(idx)],
                    idx as u64,
                )))
                .expect("batch send should succeed");
        }

        let first = drain_priority_events(&coverage_receiver, &batch_receiver, true, true);
        assert_eq!(first.batch_events.len(), BATCH_DRAIN_BURST);
        assert_eq!(first.coverage_events.len(), 2);

        let second = drain_priority_events(&coverage_receiver, &batch_receiver, true, true);
        assert_eq!(second.batch_events.len(), 3);
        assert!(second.coverage_events.is_empty());
    }

    #[test]
    fn queue_pressure_isolation_coverage_full_does_not_block_batch() {
        let (coverage_sender, _coverage_receiver) = bounded::<CoverageEvent>(1);
        let (batch_sender, _batch_receiver) = bounded::<QueuedBatchEvent>(1);

        coverage_sender
            .try_send(coverage_event(
                23,
                1,
                1,
                1,
                TxWithAccountsProducerSource::ReplayBlockstore,
            ))
            .expect("first coverage send should succeed");
        assert!(matches!(
            coverage_sender.try_send(coverage_event(
                23,
                2,
                2,
                2,
                TxWithAccountsProducerSource::ReplayBlockstore,
            )),
            Err(TrySendError::Full(_))
        ));

        assert!(
            batch_sender
                .try_send(QueuedBatchEvent::Batch(replay_batch(
                    23,
                    Some(2),
                    Some(2),
                    Some(2),
                    Some(2),
                    &[Some(2)],
                    3,
                )))
                .is_ok()
        );
    }

    #[test]
    fn coverage_policy_relevant_payload_skips_coverage() {
        assert_eq!(
            decide_coverage_enqueue_policy(Some(10), Some(12), true),
            CoverageEnqueuePolicy::SkipForRelevantPayload
        );
    }

    #[test]
    fn coverage_policy_coverage_only_enqueues_coverage() {
        assert_eq!(
            decide_coverage_enqueue_policy(Some(10), Some(12), false),
            CoverageEnqueuePolicy::EnqueueCoverageOnly
        );
    }

    #[test]
    fn coverage_policy_skip_for_relevant_metric_increments() {
        let before = REORDER_COVERAGE_SKIPPED_FOR_RELEVANT.load(Ordering::Relaxed);
        let policy = decide_coverage_enqueue_policy(Some(7), Some(9), true);
        record_coverage_policy_decision(policy);
        let after = REORDER_COVERAGE_SKIPPED_FOR_RELEVANT.load(Ordering::Relaxed);
        assert_eq!(after, before + 1);
    }

    #[test]
    fn reorder_coverage_only_unblocks_head_before_timeout() {
        let slot = 9;
        let mut reorder = ReorderStateManager::default();
        let now = Instant::now();

        let coverage = coverage_event(
            slot,
            10,
            11,
            1,
            TxWithAccountsProducerSource::ReplayBlockstore,
        );
        assert!(reorder.push_coverage(coverage, now).is_empty());

        let emits = reorder.push_batch(
            owned_batch(
                slot,
                Some(12),
                Some(12),
                Some(12),
                Some(12),
                &[Some(12)],
                2,
                TxWithAccountsProducerSource::TxSubmitApi,
            ),
            now,
        );
        assert_eq!(emitted_indexes(&emits), vec![12]);
        assert!(
            emits
                .iter()
                .all(|emit| emit.reason == ReorderEmitReason::Ordered)
        );
    }

    #[test]
    fn reorder_replay_coverage_waits_for_micro_grace_before_release() {
        let slot = 25;
        let mut reorder = ReorderStateManager::default();
        let now = Instant::now();

        let started_before = REORDER_REPLAY_START_GRACE_STARTED.load(Ordering::Relaxed);
        let expired_before = REORDER_REPLAY_START_GRACE_EXPIRED.load(Ordering::Relaxed);
        let emitted_before = REORDER_REPLAY_START_GRACE_EMITTED_UPDATES.load(Ordering::Relaxed);

        assert!(
            reorder
                .push_coverage(
                    coverage_event(
                        slot,
                        10,
                        11,
                        1,
                        TxWithAccountsProducerSource::ReplayBlockstore,
                    ),
                    now,
                )
                .is_empty()
        );
        assert!(
            reorder
                .push_batch(
                    replay_batch(slot, Some(12), Some(12), Some(12), Some(12), &[Some(12)], 2),
                    now,
                )
                .is_empty()
        );
        assert!(
            reorder
                .slots
                .get(&BankKey::new(slot, None))
                .and_then(|state| state.pending_replay_start_grace)
                .is_some()
        );

        let before_deadline = now + reorder_replay_slot_start_grace() - Duration::from_micros(1);
        assert!(
            reorder
                .flush_coverage_grace_expired(before_deadline)
                .is_empty()
        );

        let after_deadline = now + reorder_replay_slot_start_grace();
        let emits = reorder.flush_coverage_grace_expired(after_deadline);
        assert_eq!(emitted_indexes(&emits), vec![12]);
        assert_eq!(emits[0].reason, ReorderEmitReason::Ordered);

        let started_after = REORDER_REPLAY_START_GRACE_STARTED.load(Ordering::Relaxed);
        let expired_after = REORDER_REPLAY_START_GRACE_EXPIRED.load(Ordering::Relaxed);
        let emitted_after = REORDER_REPLAY_START_GRACE_EMITTED_UPDATES.load(Ordering::Relaxed);
        assert!(started_after >= started_before + 1);
        assert!(expired_after >= expired_before + 1);
        assert!(emitted_after >= emitted_before + 1);
    }

    #[test]
    fn reorder_replay_coverage_grace_cancels_when_lower_relevant_arrives() {
        let slot = 26;
        let mut reorder = ReorderStateManager::default();
        let now = Instant::now();

        let canceled_before = REORDER_REPLAY_START_GRACE_CANCELED.load(Ordering::Relaxed);

        assert!(
            reorder
                .push_coverage(
                    coverage_event(
                        slot,
                        10,
                        11,
                        1,
                        TxWithAccountsProducerSource::ReplayBlockstore,
                    ),
                    now,
                )
                .is_empty()
        );
        assert!(
            reorder
                .push_batch(
                    replay_batch(slot, Some(12), Some(12), Some(12), Some(12), &[Some(12)], 2),
                    now,
                )
                .is_empty()
        );
        assert!(
            reorder
                .slots
                .get(&BankKey::new(slot, None))
                .and_then(|state| state.pending_replay_start_grace)
                .is_some()
        );

        assert!(
            reorder
                .push_batch(
                    replay_batch(slot, Some(10), Some(10), Some(10), Some(10), &[Some(10)], 3),
                    now + Duration::from_micros(100),
                )
                .is_empty()
        );

        let emits = reorder.flush_coverage_grace_expired(
            now + Duration::from_micros(100) + reorder_replay_slot_start_grace(),
        );
        assert_eq!(emitted_indexes(&emits), vec![10]);

        let canceled_after = REORDER_REPLAY_START_GRACE_CANCELED.load(Ordering::Relaxed);
        assert!(canceled_after >= canceled_before + 1);
        let next_coverage_grace = reorder
            .slots
            .get(&BankKey::new(slot, None))
            .and_then(|state| state.pending_coverage_grace)
            .expect("coverage grace should start for remaining replay head");
        assert_eq!(next_coverage_grace.head_start, 12);
        assert!(
            reorder
                .slots
                .get(&BankKey::new(slot, None))
                .and_then(|state| state.pending_replay_start_grace)
                .is_none()
        );
    }

    #[test]
    fn reorder_non_replay_coverage_bypasses_grace() {
        let slot = 27;
        let mut reorder = ReorderStateManager::default();
        let now = Instant::now();
        let bypass_before = REORDER_COVERAGE_GRACE_BYPASSED_NON_REPLAY.load(Ordering::Relaxed);

        assert!(
            reorder
                .push_coverage(
                    coverage_event(
                        slot,
                        10,
                        11,
                        1,
                        TxWithAccountsProducerSource::ReplayBlockstore,
                    ),
                    now,
                )
                .is_empty()
        );

        let emits = reorder.push_batch(
            owned_batch(
                slot,
                Some(12),
                Some(12),
                Some(12),
                Some(12),
                &[Some(12)],
                2,
                TxWithAccountsProducerSource::TxSubmitApi,
            ),
            now,
        );
        assert_eq!(emitted_indexes(&emits), vec![12]);
        assert_eq!(emits[0].reason, ReorderEmitReason::Ordered);
        assert!(
            reorder
                .slots
                .get(&BankKey::new(slot, None))
                .and_then(|state| state.pending_coverage_grace)
                .is_none()
        );

        let bypass_after = REORDER_COVERAGE_GRACE_BYPASSED_NON_REPLAY.load(Ordering::Relaxed);
        assert!(bypass_after >= bypass_before + 1);
    }

    #[test]
    fn reorder_gap_timeout_emits_best_effort_and_does_not_deadlock() {
        let slot = 10;
        let mut reorder = ReorderStateManager::default();
        let now = Instant::now();

        assert!(
            reorder
                .push_batch(
                    replay_batch(slot, Some(20), Some(20), Some(20), Some(20), &[Some(20)], 1),
                    now,
                )
                .is_empty()
        );
        let after_start_grace = now + reorder_replay_slot_start_grace() + Duration::from_micros(1);
        let first_emits = reorder.flush_coverage_grace_expired(after_start_grace);
        assert_eq!(emitted_indexes(&first_emits), vec![20]);

        assert!(
            reorder
                .push_batch(
                    replay_batch(slot, Some(22), Some(22), Some(22), Some(22), &[Some(22)], 2),
                    after_start_grace
                )
                .is_empty()
        );

        assert!(
            reorder
                .flush_gap_timeouts(
                    after_start_grace + reorder_gap_timeout() - Duration::from_millis(1)
                )
                .is_empty()
        );
        let emits = reorder.flush_gap_timeouts(
            after_start_grace + reorder_gap_timeout() + Duration::from_millis(1),
        );
        assert_eq!(emitted_indexes(&emits), vec![22]);
        assert!(
            emits
                .iter()
                .all(|emit| emit.reason == ReorderEmitReason::GapTimeout)
        );
    }

    #[test]
    fn reorder_next_poll_timeout_accounts_for_coverage_grace_deadline() {
        let mut reorder = ReorderStateManager::default();
        let now = Instant::now();

        let gap_slot = 28;
        let replay_grace_slot = 29;

        assert!(
            reorder
                .push_batch(
                    replay_batch(
                        gap_slot,
                        Some(20),
                        Some(20),
                        Some(20),
                        Some(20),
                        &[Some(20)],
                        1,
                    ),
                    now,
                )
                .is_empty()
        );
        let after_start_grace = now + reorder_replay_slot_start_grace() + Duration::from_micros(1);
        let first = reorder.flush_coverage_grace_expired(after_start_grace);
        assert_eq!(emitted_indexes(&first), vec![20]);
        assert!(
            reorder
                .push_batch(
                    replay_batch(
                        gap_slot,
                        Some(22),
                        Some(22),
                        Some(22),
                        Some(22),
                        &[Some(22)],
                        2
                    ),
                    after_start_grace,
                )
                .is_empty()
        );

        assert!(
            reorder
                .push_coverage(
                    coverage_event(
                        replay_grace_slot,
                        10,
                        11,
                        3,
                        TxWithAccountsProducerSource::ReplayBlockstore,
                    ),
                    after_start_grace,
                )
                .is_empty()
        );
        assert!(
            reorder
                .push_batch(
                    replay_batch(
                        replay_grace_slot,
                        Some(12),
                        Some(12),
                        Some(12),
                        Some(12),
                        &[Some(12)],
                        4,
                    ),
                    after_start_grace,
                )
                .is_empty()
        );

        let timeout = reorder
            .next_poll_timeout(after_start_grace)
            .expect("expected timeout for coverage grace or gap wait");
        assert!(timeout <= reorder_replay_slot_start_grace());
    }

    #[test]
    fn reorder_mixed_out_of_order_arrival_emits_in_tx_index_order() {
        let slot = 11;
        let mut reorder = ReorderStateManager::default();
        let now = Instant::now();

        assert!(
            reorder
                .push_coverage(
                    coverage_event(
                        slot,
                        5,
                        5,
                        1,
                        TxWithAccountsProducerSource::ReplayBlockstore,
                    ),
                    now
                )
                .is_empty()
        );
        assert!(
            reorder
                .push_batch(
                    owned_batch(
                        slot,
                        Some(7),
                        Some(7),
                        Some(7),
                        Some(7),
                        &[Some(7)],
                        2,
                        TxWithAccountsProducerSource::TxSubmitApi,
                    ),
                    now,
                )
                .is_empty()
        );
        let emits = reorder.push_batch(
            owned_batch(
                slot,
                Some(6),
                Some(6),
                Some(6),
                Some(6),
                &[Some(6)],
                3,
                TxWithAccountsProducerSource::TxSubmitApi,
            ),
            now,
        );
        assert_eq!(emitted_indexes(&emits), vec![6, 7]);
        assert!(
            emits
                .iter()
                .all(|emit| emit.reason == ReorderEmitReason::Ordered)
        );
    }

    #[test]
    fn reorder_late_after_timeout_remains_delivered() {
        let slot = 12;
        let mut reorder = ReorderStateManager::default();
        let now = Instant::now();

        assert!(
            reorder
                .push_batch(
                    replay_batch(slot, Some(0), Some(0), Some(0), Some(0), &[Some(0)], 1),
                    now,
                )
                .is_empty()
        );
        let after_start_grace = now + reorder_replay_slot_start_grace() + Duration::from_micros(1);
        let first = reorder.flush_coverage_grace_expired(after_start_grace);
        assert_eq!(emitted_indexes(&first), vec![0]);
        assert!(
            reorder
                .push_batch(
                    replay_batch(slot, Some(2), Some(2), Some(2), Some(2), &[Some(2)], 2),
                    after_start_grace
                )
                .is_empty()
        );
        let timeout_emits = reorder.flush_gap_timeouts(
            after_start_grace + reorder_gap_timeout() + Duration::from_millis(1),
        );
        assert_eq!(emitted_indexes(&timeout_emits), vec![2]);
        assert_eq!(timeout_emits[0].reason, ReorderEmitReason::GapTimeout);

        let late = reorder.push_batch(
            replay_batch(slot, Some(1), Some(1), Some(1), Some(1), &[Some(1)], 3),
            after_start_grace,
        );
        assert_eq!(emitted_indexes(&late), vec![1]);
        assert!(
            late.iter()
                .all(|emit| emit.reason == ReorderEmitReason::LateAfterTimeout)
        );
    }

    #[test]
    fn reorder_missing_range_uses_unordered_fallback_and_metric() {
        let slot = 13;
        let mut reorder = ReorderStateManager::default();
        let now = Instant::now();

        let fallback = reorder.push_batch(
            replay_batch(slot, None, None, None, None, &[Some(42)], 1),
            now,
        );
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].reason, ReorderEmitReason::UnorderedFallback);

        let instance = VaultMevService::new(&test_config());
        let before = REORDER_UNORDERED_FALLBACK_COUNT.load(Ordering::Relaxed);
        let mut last_emitted_index_by_slot = HashMap::new();
        let mut dedupe_cache_by_slot = HashMap::new();
        instance.send_ordered_batch_update(
            replay_batch(slot, None, None, None, None, &[Some(42)], 2),
            ReorderEmitReason::UnorderedFallback,
            None,
            None,
            &mut last_emitted_index_by_slot,
            &mut dedupe_cache_by_slot,
        );
        let after = REORDER_UNORDERED_FALLBACK_COUNT.load(Ordering::Relaxed);
        assert_eq!(after, before + 1);
    }

    #[test]
    fn ordered_emit_tracks_order_violations() {
        let slot = 15;
        let instance = VaultMevService::new(&test_config());
        let mut last_emitted_index_by_slot = HashMap::new();
        let mut dedupe_cache_by_slot = HashMap::new();

        let ordered_before = REORDER_ORDERED_UPDATES_EMITTED.load(Ordering::Relaxed);
        let violations_before = REORDER_ORDER_VIOLATION_COUNT.load(Ordering::Relaxed);

        instance.send_ordered_batch_update(
            replay_batch(slot, Some(10), Some(10), Some(10), Some(10), &[Some(10)], 1),
            ReorderEmitReason::Ordered,
            None,
            None,
            &mut last_emitted_index_by_slot,
            &mut dedupe_cache_by_slot,
        );
        instance.send_ordered_batch_update(
            replay_batch(slot, Some(9), Some(9), Some(9), Some(9), &[Some(9)], 2),
            ReorderEmitReason::Ordered,
            None,
            None,
            &mut last_emitted_index_by_slot,
            &mut dedupe_cache_by_slot,
        );

        let ordered_after = REORDER_ORDERED_UPDATES_EMITTED.load(Ordering::Relaxed);
        let violations_after = REORDER_ORDER_VIOLATION_COUNT.load(Ordering::Relaxed);
        assert!(ordered_after >= ordered_before + 2);
        assert!(violations_after >= violations_before + 1);
    }

    #[test]
    fn reorder_stale_range_is_emitted_as_late_after_timeout() {
        let slot = 16;
        let mut reorder = ReorderStateManager::default();
        let now = Instant::now();

        assert!(
            reorder
                .push_batch(
                    replay_batch(slot, Some(0), Some(0), Some(0), Some(0), &[Some(0)], 1),
                    now,
                )
                .is_empty()
        );
        let after_start_grace = now + reorder_replay_slot_start_grace() + Duration::from_micros(1);
        let emits = reorder.flush_coverage_grace_expired(after_start_grace);
        assert_eq!(emitted_indexes(&emits), vec![0]);

        assert!(
            reorder
                .push_batch(
                    replay_batch(slot, Some(2), Some(2), Some(2), Some(2), &[Some(2)], 2),
                    after_start_grace,
                )
                .is_empty()
        );
        let timeout_emits = reorder.flush_gap_timeouts(
            after_start_grace + reorder_gap_timeout() + Duration::from_millis(1),
        );
        assert_eq!(emitted_indexes(&timeout_emits), vec![2]);

        let late = reorder.push_batch(
            replay_batch(slot, Some(1), Some(1), Some(1), Some(1), &[Some(1)], 3),
            after_start_grace,
        );
        assert_eq!(late.len(), 1);
        assert_eq!(late[0].reason, ReorderEmitReason::LateAfterTimeout);
        assert_eq!(
            late[0].batch.producer_source,
            TxWithAccountsProducerSource::ReplayBlockstore
        );
    }

    #[test]
    fn send_ordered_batch_update_dedupes_by_index_and_signature() {
        let slot = 17;
        let instance = VaultMevService::new(&test_config());
        let mut last_emitted_index_by_slot = HashMap::new();
        let mut dedupe_cache_by_slot = HashMap::new();

        let duplicate = replay_batch(slot, Some(20), Some(20), Some(20), Some(20), &[Some(20)], 1);
        instance.send_ordered_batch_update(
            duplicate,
            ReorderEmitReason::Ordered,
            None,
            None,
            &mut last_emitted_index_by_slot,
            &mut dedupe_cache_by_slot,
        );
        let duplicate = replay_batch(slot, Some(20), Some(20), Some(20), Some(20), &[Some(20)], 1);
        instance.send_ordered_batch_update(
            duplicate,
            ReorderEmitReason::Ordered,
            None,
            None,
            &mut last_emitted_index_by_slot,
            &mut dedupe_cache_by_slot,
        );

        let dedupe_slot_cache = dedupe_cache_by_slot.get(&BankKey::new(slot, None)).unwrap();
        assert_eq!(dedupe_slot_cache.seen.len(), 1);
        assert_eq!(dedupe_slot_cache.order.len(), 1);
        assert_eq!(
            last_emitted_index_by_slot.get(&BankKey::new(slot, None)),
            Some(&20)
        );
    }

    #[test]
    fn reorder_terminal_slot_flushes_and_clears_slot_state() {
        let slot = 14;
        let mut reorder = ReorderStateManager::default();
        let now = Instant::now();

        assert!(
            reorder
                .push_coverage(
                    coverage_event(
                        slot,
                        5,
                        5,
                        1,
                        TxWithAccountsProducerSource::ReplayBlockstore,
                    ),
                    now,
                )
                .is_empty()
        );
        assert!(
            reorder
                .push_batch(
                    replay_batch(slot, Some(7), Some(7), Some(7), Some(7), &[Some(7)], 2),
                    now
                )
                .is_empty()
        );
        let flushed = reorder.on_terminal_slot(slot, now);
        assert_eq!(emitted_indexes(&flushed), vec![7]);
        assert!(
            flushed
                .iter()
                .all(|emit| emit.reason == ReorderEmitReason::TerminalSlot)
        );
        assert!(reorder.on_terminal_slot(slot, now).is_empty());
    }

    #[test]
    fn reorder_source_provenance_is_preserved_on_timeout_emit() {
        let slot = 18;
        let mut reorder = ReorderStateManager::default();
        let now = Instant::now();

        assert!(
            reorder
                .push_coverage(
                    coverage_event(
                        slot,
                        30,
                        30,
                        1,
                        TxWithAccountsProducerSource::LeaderBankingEarly,
                    ),
                    now
                )
                .is_empty()
        );
        assert!(
            reorder
                .push_batch(
                    owned_batch(
                        slot,
                        Some(32),
                        Some(32),
                        Some(32),
                        Some(32),
                        &[Some(32)],
                        2,
                        TxWithAccountsProducerSource::TxSubmitApi,
                    ),
                    now
                )
                .is_empty()
        );

        let timeout_emits =
            reorder.flush_gap_timeouts(now + reorder_gap_timeout() + Duration::from_millis(1));
        assert_eq!(timeout_emits.len(), 1);
        assert_eq!(timeout_emits[0].reason, ReorderEmitReason::GapTimeout);
        assert_eq!(
            timeout_emits[0].batch.producer_source,
            TxWithAccountsProducerSource::TxSubmitApi
        );
    }

    #[test]
    fn reorder_missing_coverage_hints_still_falls_back_to_timeout() {
        let slot = 19;
        let mut reorder = ReorderStateManager::default();
        let now = Instant::now();

        assert!(
            reorder
                .push_coverage(
                    coverage_event(
                        slot,
                        40,
                        40,
                        1,
                        TxWithAccountsProducerSource::ReplayBlockstore,
                    ),
                    now,
                )
                .is_empty()
        );
        assert!(
            reorder
                .push_batch(
                    replay_batch(slot, Some(42), Some(42), Some(42), Some(42), &[Some(42)], 2),
                    now,
                )
                .is_empty()
        );
        assert!(
            reorder
                .flush_gap_timeouts(now + reorder_gap_timeout() - Duration::from_millis(1))
                .is_empty()
        );

        let timeout_emits =
            reorder.flush_gap_timeouts(now + reorder_gap_timeout() + Duration::from_millis(1));
        assert_eq!(emitted_indexes(&timeout_emits), vec![42]);
        assert!(
            timeout_emits
                .iter()
                .all(|emit| emit.reason == ReorderEmitReason::GapTimeout)
        );
    }

    #[test]
    fn reorder_duplicate_coverage_is_deduped_without_behavior_change() {
        let slot = 24;
        let mut reorder = ReorderStateManager::default();
        let now = Instant::now();

        let first = coverage_event(
            slot,
            5,
            5,
            1,
            TxWithAccountsProducerSource::ReplayBlockstore,
        );
        assert!(reorder.push_coverage(first, now).is_empty());
        let seen_after_first = reorder
            .slots
            .get(&BankKey::new(slot, None))
            .map(|state| state.coverage_seen.len())
            .unwrap_or_default();
        assert_eq!(seen_after_first, 1);

        let duplicate = coverage_event(
            slot,
            5,
            5,
            2,
            TxWithAccountsProducerSource::ReplayBlockstore,
        );
        assert!(reorder.push_coverage(duplicate, now).is_empty());
        let seen_after_duplicate = reorder
            .slots
            .get(&BankKey::new(slot, None))
            .map(|state| state.coverage_seen.len())
            .unwrap_or_default();
        assert_eq!(seen_after_duplicate, 1);

        // Coverage dedupe should not affect normal ordered emission.
        let emits = reorder.push_batch(
            owned_batch(
                slot,
                Some(6),
                Some(6),
                Some(6),
                Some(6),
                &[Some(6)],
                3,
                TxWithAccountsProducerSource::TxSubmitApi,
            ),
            now,
        );
        assert_eq!(emitted_indexes(&emits), vec![6]);
        assert_eq!(emits[0].reason, ReorderEmitReason::Ordered);
    }
}

#[cfg(test)]
mod bank_scope_tests {
    use super::*;
    #[test]
    fn reorder_is_independent_for_same_slot_bank_candidates() {
        let mut reorder = ReorderStateManager::default();
        let now = Instant::now();
        let mut all_emitted = Vec::new();
        for bank_id in [99, 3] {
            let mut batch = super::tests::replay_batch(
                100,
                Some(0),
                Some(0),
                Some(0),
                Some(0),
                &[Some(0)],
                bank_id,
            );
            batch.bank = Some(BankContext {
                bank_id,
                clock: ExecutionClock {
                    slot: 100,
                    ..ExecutionClock::default()
                },
                ..BankContext::default()
            });
            let emitted = reorder.push_batch(batch, now + reorder_replay_slot_start_grace());
            assert!(
                emitted
                    .iter()
                    .all(|e| e.batch.bank.unwrap().bank_id == bank_id)
            );
            all_emitted.extend(emitted);
        }
        assert!(reorder.slots.contains_key(&BankKey::new(100, Some(99))));
        assert!(reorder.slots.contains_key(&BankKey::new(100, Some(3))));
        for bank_id in [99, 3] {
            all_emitted.extend(reorder.flush_slot(
                BankKey::new(100, Some(bank_id)),
                ReorderEmitReason::TerminalSlot,
                now,
            ));
        }
        let mut ids = all_emitted
            .iter()
            .map(|e| e.batch.bank.unwrap().bank_id)
            .collect::<Vec<_>>();
        ids.sort_unstable();
        assert_eq!(
            ids,
            vec![3, 99],
            "each candidate's index zero must be delivered exactly once"
        );
    }
    #[test]
    fn native_submit_result_preserves_bank_identity_and_payment() {
        let result = submit_result_message(
            7,
            LeaderSubmitTransactionResult {
                bank_id: Some(3),
                status: SubmitTransactionStatus::Success,
                slot: 100,
                units_consumed: 1,
                profit_lamports: Some(9),
                net_profit_lamports: None,
                priority_fee_payment: Some(solana_core::tx_submit_api::PriorityFeePayment {
                    signature: Default::default(),
                    priority_fee_lamports: 77,
                }),
                cost_refund_watch: None,
                err: None,
                failure_provenance: None,
                signature: None,
                untouched_lock_conflict: false,
                bundle_lock_blockers: Vec::new(),
                bank_lock_blockers: None,
            },
        );
        assert_eq!(result.bank_id, Some(3));
        let payment = result.priority_fee_payment.unwrap();
        assert_eq!(payment.priority_fee_lamports, 77);
        assert_eq!(payment.signature, "1".repeat(64));
    }
}
