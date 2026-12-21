// Preserve the original Vault implementation while carrying it across Jito releases.
#![allow(
    clippy::collapsible_if,
    clippy::get_first,
    clippy::manual_is_multiple_of,
    clippy::map_identity,
    clippy::result_large_err,
    clippy::type_complexity,
    clippy::unnecessary_map_or,
    clippy::unnecessary_sort_by
)]

mod cost_refund;
mod observability;
mod priority_fee;
pub use cost_refund::{CostRefundStatus, CostRefundWatch};
use {
    crate::{
        bam_dependencies::BamConnectionState,
        banking_stage::{
            committer::{CommitTransactionDetails, Committer},
            consumer::SERIALIZED_ENTRIES_OVERHEAD,
            qos_service::QosService,
            transaction_scheduler::receive_and_buffer::has_short_precompile_data,
        },
        bundle_stage::bundle_account_locker::{BundleAccountLocker, BundleAccountLocks},
    },
    agave_votor::slot_clock::SharedAlpenglowSlotClock,
    atomic_time::{AtomicOptionInstant, Ordering as AtomicOrdering},
    crossbeam_channel::{Receiver, Sender, unbounded},
    observability::{VaultProfitSnapshot, submit_failure_provenance},
    solana_account::ReadableAccount,
    solana_accounts_db::accounts::AccountLockConflict,
    solana_clock::{DEFAULT_MS_PER_SLOT, Epoch, Slot, UnixTimestamp},
    solana_gossip::cluster_info::ClusterInfo,
    solana_keypair::Keypair,
    solana_ledger::{
        blockstore_processor::{
            TransactionAccountInfo, TransactionLeaderStatus, TransactionStatusBatch,
            TransactionStatusSender, TransactionWithAccountsBatch, TxWithAccountsProducerSource,
            collect_writable_account_infos, next_tx_with_accounts_source_batch_seq,
            send_transaction_with_accounts_batch, transaction_with_accounts_filter_version,
            transaction_with_accounts_notifications_enabled,
        },
        leader_schedule_cache::LeaderScheduleCache,
    },
    solana_packet::PACKET_DATA_SIZE,
    solana_poh::{
        poh_recorder::{PohRecorder, PohRecorderError, SharedLeaderState},
        transaction_recorder::{RecordTransactionsSummary, TransactionRecorder},
    },
    solana_pubkey::Pubkey,
    solana_runtime::{
        bank::{
            Bank, LeanSimulationTimings,
            SimulationFailureProvenance as BankSimulationFailureProvenance,
            TransactionSimulationResult, entry_bytes_budget::EntryBytesReserveError,
        },
        bank_forks::BankForks,
    },
    solana_runtime_transaction::{
        runtime_transaction::RuntimeTransaction, transaction_meta::TransactionMeta,
        transaction_with_meta::TransactionWithMeta,
    },
    solana_signer::Signer,
    solana_svm::{
        program_loader::SimulationProgramCache,
        transaction_balances::BalanceCollector,
        transaction_commit_result::TransactionCommitResult,
        transaction_error_metrics::TransactionErrorMetrics,
        transaction_processing_result::TransactionProcessingResultExtensions,
        transaction_processor::{ExecutionRecordingConfig, TransactionProcessingConfig},
    },
    solana_svm_timings::{ExecuteTimingType, ExecuteTimings},
    solana_svm_transaction::svm_message::SVMStaticMessage,
    solana_time_utils::timestamp,
    solana_transaction::{
        TransactionVerificationMode,
        sanitized::{SanitizedTransaction, TransactionAccountLocks},
        versioned::{TransactionVersion, VersionedTransaction},
    },
    solana_transaction_error::TransactionError,
    std::{
        ffi::c_void,
        ptr, slice,
        sync::{
            Arc, Mutex, OnceLock, RwLock,
            atomic::{AtomicU8, AtomicU64, Ordering},
        },
        thread,
        time::{Duration, Instant},
    },
};

/// The Arber swapper program used for Vault settlement and standing orders.
pub const VAULT_MEV_ARBER_PROGRAM_ID: Pubkey =
    solana_pubkey::pubkey!("B6k1xRwxA9GitJxEPz7NjHFv4Q9tTPChncj7cFhxLgsE");

pub type WorkingBankAccountsCallback =
    extern "C" fn(usize, WorkingBankAccountView, *mut c_void) -> u8;

pub const WORKING_BANK_ACCOUNT_SKIP_DATA: u8 = 0;
pub const WORKING_BANK_ACCOUNT_LOAD_DATA: u8 = 1;
pub const WORKING_BANK_ACCOUNT_ABORT: u8 = 2;

pub use {
    crate::bundle_stage::bundle_account_locker::BundleLockReleaseWatch,
    solana_accounts_db::account_locks::{
        ACCOUNT_LOCK_RELEASES, AccountLockReleaseWaiter, AccountLockReleases,
    },
};

/// An account a queued bundle's lock kept a submission from locking, with the access the
/// submission needs (see [`BundleAccountLocks::blocks`]). Reported on an `AccountInUse` that
/// ended on the bundle locks ([`LeaderSubmitTransactionResult::bundle_lock_blockers`]), and, for
/// one that ended on the leader bank's own account locks, the accounts those held
/// ([`LeaderSubmitTransactionResult::bank_lock_blockers`]; same access rule).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BundleLockBlocker {
    pub pubkey: Pubkey,
    /// The submission write-locks the account (blocked by a bundle's read or write lock);
    /// otherwise it reads it (blocked by a bundle's write lock only).
    pub writable: bool,
}

/// In-process validator submission API used by the statically linked vault service.
#[derive(Clone, Copy)]
pub struct ValidatorTxApi {
    pub submit_transaction_when_leader:
        unsafe extern "C" fn(*const u8, usize, bool, bool, u16) -> SubmitTransactionResult,
    /// Rust-native synchronous submission that reports the terminal outcome (status, slot,
    /// units, profit, error, provenance) instead of only an enqueue acknowledgement. The
    /// lock-wait argument caps how long a submission keeps retrying for its account locks: `None` uses
    /// the configured window (`TX_SUBMIT_ACCOUNT_IN_USE_RETRY_MAX_US`), and a value can only
    /// shorten it. It does not shorten the PoH record-channel retry. Standing submissions pass
    /// a short cap so a contended pool cannot hold the single standing executor, or keep a
    /// submission unregistered, for the whole window.
    /// The cancel token may be set by the submitter while the submission is
    /// held for the leader bank (`VAULT_MEV_SUBMIT_HOLD_SLOTS`): the hold then returns
    /// `Cancelled` without executing. It is not consulted once execution has begun.
    /// The priority orders the payer turn (see [`SubmitOptions::priority`]); `until_slot`
    /// bounds standing executions against the actual leader bank, including after a wait.
    pub submit_transaction_when_leader_detailed: fn(
        Vec<u8>,
        bool,
        Option<Arc<std::sync::atomic::AtomicBool>>,
        SubmitOptions,
    ) -> LeaderSubmitTransactionResult,
    /// Deserialize and verify a transaction once, on the root bank, for repeated submission
    /// through `submit_prepared_when_leader`.
    pub prepare_transaction: fn(&[u8]) -> Result<std::sync::Arc<PreparedTransaction>, String>,
    /// Submit a prepared transaction (no deserialize, no signature verification) with
    /// [`SubmitOptions`], reporting where its time went. Synchronous, like the detailed path.
    pub submit_prepared_when_leader:
        fn(&PreparedTransaction, SubmitOptions) -> (LeaderSubmitTransactionResult, SubmitTiming),
    pub get_bank_context:
        fn(Slot, u64) -> Option<solana_ledger::blockstore_processor::TransactionWithAccountsBank>,
    /// What became of a bank `get_bank_context` no longer finds (see [`MissingBankVerdict`]).
    pub missing_bank_verdict: fn(Slot, u64) -> MissingBankVerdict,
    pub get_leader_blockhash: unsafe extern "C" fn(*mut u8) -> SubmitTransactionResult,
    pub get_leader_slots: unsafe extern "C" fn(*mut u64, usize) -> LeaderSlotsResult,
    /// Get the current validator identity. Writes 32 bytes to the output buffer.
    /// This reflects the current identity which may change at runtime via set-identity.
    pub get_validator_identity: unsafe extern "C" fn(*mut u8) -> SubmitTransactionResult,
    /// Rust-native because the vault is statically linked in-process. Ownership
    /// crosses this boundary directly without an FFI callback or serialization.
    pub simulate_transaction_when_leader: fn(
        &mut ValidatorSimulationSession,
        Vec<u8>,
        bool,
        bool,
        bool,
        Vec<Pubkey>,
    ) -> LeaderSimulateTransactionResult,
    /// Get the profit (in lamports) from the last vault MEV arb transaction.
    pub get_last_mev_profit: extern "C" fn() -> i64,
    /// Monotonic sequence incremented whenever a new vault MEV profit is recorded.
    pub get_last_mev_profit_sequence: extern "C" fn() -> u64,
    /// Reads accounts from the current BankForks working_bank().
    pub get_working_bank_accounts: unsafe extern "C" fn(
        *const u8,
        usize,
        Option<WorkingBankAccountsCallback>,
        *mut c_void,
    ) -> WorkingBankAccountsResult,
    /// Reads accounts from one completed bank retained by BankForks.
    pub get_completed_bank_accounts: unsafe extern "C" fn(
        Slot,
        *const u8,
        usize,
        Option<WorkingBankAccountsCallback>,
        *mut c_void,
    ) -> WorkingBankAccountsResult,
    /// The bundle account locker's release generation (see [`BundleLockReleaseWatch`]), to
    /// poll without its mutex. `None` before initialization.
    pub bundle_lock_release_watch: fn() -> Option<BundleLockReleaseWatch>,
    /// New refund and bank-lock release wakes are local scheduling policy; BAM ownership leaves
    /// legacy Vault retries and direct submissions in control. Read again immediately before
    /// taking a standing job.
    pub cost_refund_wakes_enabled: fn() -> bool,
    /// Whether the bundle locks currently block each of these accounts, in order, under one
    /// acquisition of the locker's mutex. All `false` before initialization.
    pub bundle_lock_blockers_held: fn(&[BundleLockBlocker]) -> Vec<bool>,
    /// The banks' account-lock release generation ([`AccountLockReleases`]), to poll without
    /// any lock. A poller registers as a waiter while something waits, or the unlock path does
    /// not move it. `None` before initialization.
    pub bank_lock_release_watch: fn() -> Option<&'static AccountLockReleases>,
    /// Whether the current leader bank's account locks block each of these accounts, in order,
    /// for a refusal by the bank with id `bank_id`. A different leader bank holds none of them
    /// (its locks are its own, taken since it opened, and the refusing bank's are gone). `None`
    /// before initialization, without a leader bank, while BAM owns scheduling, or while the
    /// bank's lock mutex is busy. Uses `try_lock` so the poller does not block behind banking
    /// threads; callers must deduplicate and bound `blockers` so banking threads calling `lock()`
    /// wait only briefly if they arrive during a probe.
    pub bank_lock_blockers_held: fn(u64, &[BundleLockBlocker]) -> Option<Vec<bool>>,
}

/// Status codes returned from `submit_transaction_when_leader`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitTransactionStatus {
    Success = 0,
    NotInitialized = 1,
    NotLeader = 2,
    DeserializationFailed = 4,
    ExecutionFailed = 5,
    RecordFailed = 6,
    CommitFailed = 7,
    InvalidArgument = 8,
    UnsupportedMode = 9,
    RateLimited = 10,
    TooCloseToEndOfSlot = 11,
    AccountInUse = 12,
    Enqueued = 13,
    EnqueueFailed = 14,
    /// The submitter withdrew the submission while it was held for the leader bank; it never
    /// executed.
    Cancelled = 15,
    /// The leader bank lacks entry-byte capacity to record this transaction.
    EntryBytesLimitExceeded = 16,
}

/// Result type for the validator submission API.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubmitTransactionResult {
    pub status: SubmitTransactionStatus,
}

impl SubmitTransactionResult {
    const fn new(status: SubmitTransactionStatus) -> Self {
        Self { status }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct LeaderSimulateTransactionResult {
    pub status: SubmitTransactionStatus,
    pub slot: Slot,
    pub is_leader: bool,
    pub units_consumed: u64,
    pub loaded_accounts_data_size: u32,
    pub fee: Option<u64>,
    pub err: Option<String>,
    pub logs: Vec<String>,
    pub failure_provenance: Option<LeaderSimulationFailureProvenance>,
    /// Post-execution images of the accounts the request asked for, in request order (v7).
    pub post_accounts: Vec<(Pubkey, solana_account::AccountSharedData)>,
    /// Optional timing summary for the simulation handler.
    pub timing_summary: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct LeaderSimulationFailureProvenance {
    pub instruction_index: Option<u32>,
    pub custom_error: Option<u32>,
    pub failed_program_id: Option<Pubkey>,
    pub profit_guard_program_id: Option<Pubkey>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct LeaderSubmitFailureProvenance {
    pub instruction_index: Option<u32>,
    pub instruction_program_id: Option<Pubkey>,
    pub instruction_discriminator: Option<[u8; 8]>,
    pub custom_error: Option<u32>,
    /// Innermost program observed in the final propagated failure chain. Does not establish
    /// ownership of a custom error code: an outer program can catch/re-emit the same code.
    pub failed_program_id: Option<Pubkey>,
    pub profit_guard_program_id: Option<Pubkey>,
}

/// Terminal outcome of one leader submission, for the in-process vault service to report
/// back to the submitting client. `status == Success` with `simulate == false` means the
/// transaction was recorded and committed into this validator's block at `slot`.
#[derive(Debug, PartialEq, Eq)]
pub struct LeaderSubmitTransactionResult {
    pub bank_id: Option<u64>,
    pub status: SubmitTransactionStatus,
    /// Leader bank slot the request was processed against; 0 when no leader bank existed.
    pub slot: Slot,
    /// Compute units consumed when the transaction executed (success or execution failure).
    pub units_consumed: u64,
    /// Change in the fee payer's writable WSOL accounts, excluding native SOL fees.
    pub profit_lamports: Option<i64>,
    /// Native SOL plus writable WSOL delta for the arb payer. For a committed
    /// pair this includes the credit to the payment wallet before TX2 fees.
    pub net_profit_lamports: Option<i64>,
    /// Bank-local receipt, only after both transactions commit.
    pub priority_fee_payment: Option<PriorityFeePayment>,
    /// Exact-bank cost-capacity watch, present only for a pre-execution QoS refusal.
    pub cost_refund_watch: Option<CostRefundWatch>,
    /// Runtime error text for execution failures, or the rejection reason otherwise.
    pub err: Option<String>,
    /// Instruction attribution plus the observed failing program and guard emitter from the
    /// bounded stable-log recording. Missing log evidence remains unknown.
    pub failure_provenance: Option<LeaderSubmitFailureProvenance>,
    /// Base58 first signature, once the transaction deserialized.
    pub signature: Option<String>,
    /// An `AccountInUse` that ended on a lock whose holder may release it without writing
    /// anything this transaction writes: a lock on an account it only reads, or any queued
    /// bundle's lock. A standing copy watching its own writable accounts is then never touched by
    /// the release (see vault-mev `standing`).
    pub untouched_lock_conflict: bool,
    /// When an `AccountInUse` ended on a queued bundle's locks: every account of the submission
    /// those locks held, read under the same acquisition of the locker as the refusal. A
    /// standing copy is run again once the locker no longer holds them. Empty otherwise.
    pub bundle_lock_blockers: Vec<BundleLockBlocker>,
    /// When an `AccountInUse` ended on the leader bank's own account locks (another batch held
    /// them): every account of the submission those locks held, read right after the refusal
    /// (empty when the holder had already released them). A standing copy is run again once the
    /// bank's locks no longer hold them (vault-mev `standing`): the holders are mostly other
    /// searchers' failing transactions, whose commit writes no account a copy watches. `None`
    /// for any other outcome.
    pub bank_lock_blockers: Option<Vec<BundleLockBlocker>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PriorityFeePayment {
    pub signature: solana_signature::Signature,
    pub priority_fee_lamports: u64,
}

/// Deserialize and verify once on the root bank. Standing attempts reuse the signed bytes.
#[derive(Debug)]
pub struct PreparedTransaction {
    transaction: VersionedTransaction,
    fee_payer: Pubkey,
    instructions: Vec<PreparedInstruction>,
    token_accounts: Vec<PreparedTokenAccount>,
}

/// One instruction of a [`PreparedTransaction`]: its program and its account keys in
/// account-meta order, address lookup tables resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedInstruction {
    pub program_id: Pubkey,
    pub accounts: Vec<Pubkey>,
}

/// A writable SPL Token / Token-2022 account of a [`PreparedTransaction`], as the working bank
/// held it when the transaction was prepared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreparedTokenAccount {
    pub pubkey: Pubkey,
    pub mint: Pubkey,
    /// The token account's owner (its authority), not the program that owns the account.
    pub owner: Pubkey,
    pub amount: u64,
}

impl PreparedTransaction {
    /// Base58 first signature.
    pub fn signature(&self) -> Option<String> {
        self.transaction
            .signatures
            .first()
            .map(|signature| signature.to_string())
    }

    /// The fee payer owns the settlement accounts.
    pub fn fee_payer(&self) -> Pubkey {
        self.fee_payer
    }

    /// Instructions in transaction order.
    pub fn instructions(&self) -> &[PreparedInstruction] {
        &self.instructions
    }

    /// The transaction's writable token accounts with their mint and balance at preparation.
    pub fn token_accounts(&self) -> &[PreparedTokenAccount] {
        &self.token_accounts
    }

    /// A prepared transaction with no submission behind it, for tests of its consumers.
    pub fn for_tests(
        fee_payer: Pubkey,
        instructions: Vec<PreparedInstruction>,
        token_accounts: Vec<PreparedTokenAccount>,
    ) -> Self {
        Self {
            transaction: VersionedTransaction::default(),
            fee_payer,
            instructions,
            token_accounts,
        }
    }
}

/// SPL Token and Token-2022 share the 165-byte token account layout: mint at 0, owner at 32,
/// amount at 64.
fn token_account_mint_owner_and_amount(
    account: &impl ReadableAccount,
) -> Option<(Pubkey, Pubkey, u64)> {
    const TOKEN_ACCOUNT_LEN: usize = 165;
    const SPL_TOKEN: Pubkey = solana_pubkey::pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
    const SPL_TOKEN_2022: Pubkey =
        solana_pubkey::pubkey!("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
    if *account.owner() != SPL_TOKEN && *account.owner() != SPL_TOKEN_2022 {
        return None;
    }
    let data = account.data();
    if data.len() < TOKEN_ACCOUNT_LEN {
        return None;
    }
    let mint = Pubkey::new_from_array(<[u8; 32]>::try_from(&data[0..32]).ok()?);
    let owner = Pubkey::new_from_array(<[u8; 32]>::try_from(&data[32..64]).ok()?);
    let amount = u64::from_le_bytes(<[u8; 8]>::try_from(&data[64..72]).ok()?);
    Some((mint, owner, amount))
}

/// Options shared by raw, held and prepared submissions.
#[derive(Debug, Clone, Copy, Default)]
pub struct SubmitOptions {
    /// Require a native profit payment in the same record as this arb.
    pub pay_profit_as_priority_fee: bool,
    /// As for [`submit_transaction_when_leader_detailed`].
    pub threshold_bps: u16,
    /// As for [`submit_transaction_when_leader_detailed`].
    pub lock_wait: Option<Duration>,
    /// Retry account-lock conflicts without sleeping for this long from the first attempt, then
    /// fall back to the configured interval. A submission that arrives while the transaction
    /// that touched it still holds its locks otherwise sleeps through the gap in which the next
    /// queued transaction takes them.
    pub lock_spin: Duration,
    /// Per-phase timing lines at trace instead of info; the caller logs one summary from
    /// [`SubmitTiming`]. About 15 info lines were written on the way to the first lock attempt.
    pub quiet: bool,
    /// Return immediately if a queued bundle holds a conflicting lock so the caller can wait for release.
    pub bundle_conflict_fails_fast: bool,
    /// Order among submissions sharing a fee payer (protocol v10, `SubmitTxRequest::priority`):
    /// the payer turn goes to the highest waiting priority, ties in arrival order.
    pub priority: u64,
    /// Latest bank slot this standing request may execute in. Checked again after the payer
    /// turn and before execution/recording; one-shot requests leave it unset.
    pub until_slot: Option<Slot>,
    /// Execute only in a leader bank of at least this slot: the submission spins on the PoH
    /// recorder's lock-free leader state for up to [`BANK_OPEN_MAX_WAIT`] until such a bank is
    /// the working bank, then runs at its top. Set by the vault-mev standing executor for an
    /// entry a bank opening queued (`QueuedBy::BankOpen`), which it takes while the previous
    /// leader bank is freezing, so the copy reaches its locks within tens of microseconds of the
    /// new bank instead of after the first commit that touches it. Unset: as before.
    pub not_before_slot: Option<Slot>,
}

/// Upper bound on a submission waiting for its target bank, including skipped slots.
pub const BANK_OPEN_MAX_WAIT: Duration = Duration::from_millis(3);

/// Where a submission's time went, in microseconds from the moment the API received it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SubmitTiming {
    /// Received to the first account-lock attempt.
    pub first_lock_attempt_us: Option<u64>,
    /// Received to the first successful account-lock acquisition.
    pub first_locked_us: Option<u64>,
    /// Received to holding the account locks (bundle precheck and bank locks both passed), for
    /// the attempt that last held them.
    pub locked_us: Option<u64>,
    /// Account-lock attempts made; 1 when the first one succeeded.
    pub lock_attempts: u64,
    /// Load-and-execute time of the attempt that held the locks.
    pub execute_us: Option<u64>,
    /// Received to the result.
    pub total_us: u64,
}

fn micros_since(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)
}

/// What [`process_tx_internal`] needs beyond the transaction itself.
struct InternalOptions<'a> {
    pay_profit_as_priority_fee: bool,
    /// See [`SubmitOptions::priority`].
    priority: u64,
    until_slot: Option<Slot>,
    /// See [`SubmitOptions::not_before_slot`].
    not_before_slot: Option<Slot>,
    quiet: bool,
    lock_spin: Duration,
    bundle_conflict_fails_fast: bool,
    received: Instant,
    timing: Option<&'a mut SubmitTiming>,
}

impl InternalOptions<'_> {
    fn standard() -> Self {
        Self {
            pay_profit_as_priority_fee: false,
            priority: 0,
            until_slot: None,
            not_before_slot: None,
            quiet: false,
            lock_spin: Duration::ZERO,
            bundle_conflict_fails_fast: false,
            received: Instant::now(),
            timing: None,
        }
    }
}

/// Iterations of `spin_loop` between two lock attempts inside the spin window: about a
/// microsecond, so the window retries densely without hammering the bundle-lock mutex.
const LOCK_SPIN_BURST: u32 = 32;

impl LeaderSimulateTransactionResult {
    fn new(status: SubmitTransactionStatus, slot: Slot, err: Option<String>) -> Self {
        Self {
            status,
            slot,
            is_leader: false,
            units_consumed: 0,
            loaded_accounts_data_size: 0,
            fee: None,
            err,
            logs: Vec::new(),
            failure_provenance: None,
            post_accounts: Vec::new(),
            timing_summary: None,
        }
    }
}

/// Result for leader slots query. The buffer passed to `get_leader_slots` is
/// filled with `current_len` slots for the current epoch followed by
/// `next_len` slots for the next epoch, up to `written` entries.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaderSlotsResult {
    pub status: SubmitTransactionStatus,
    /// The current validator identity (32-byte public key).
    /// This may change at runtime if set-identity is used.
    pub identity: [u8; 32],
    pub current_epoch: u64,
    pub current_len: u64,
    pub next_epoch: u64,
    pub next_len: u64,
    pub written: u64,
}

/// Status codes returned from `get_working_bank_accounts`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkingBankAccountsStatus {
    Success = 0,
    NotInitialized = 1,
    InvalidArgument = 2,
    BankUnavailable = 3,
    BankNotComplete = 4,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkingBankAccountsResult {
    pub bank_id: u64,
    pub status: WorkingBankAccountsStatus,
    pub working_bank_slot: Slot,
}

impl WorkingBankAccountsResult {
    fn with_bank_id(mut self, bank_id: u64) -> Self {
        self.bank_id = bank_id;
        self
    }
    const fn new(status: WorkingBankAccountsStatus, working_bank_slot: Slot) -> Self {
        Self {
            bank_id: 0,
            status,
            working_bank_slot,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkingBankAccountStatus {
    Missing = 0,
    FoundMetadata = 1,
    FoundData = 2,
    DataUnavailable = 3,
}

/// Account view passed to the synchronous working-bank callback.
///
/// `FoundMetadata` callbacks include owner, lamports, executable, rent epoch,
/// last-write slot, and data length but do not expose an account data pointer. Return
/// `WORKING_BANK_ACCOUNT_LOAD_DATA` to request a synchronous `FoundData`
/// callback for the same index. `data_ptr` is only valid for the duration of a
/// `FoundData` callback invocation.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkingBankAccountView {
    pub status: WorkingBankAccountStatus,
    pub working_bank_slot: Slot,
    pub lamports: u64,
    pub owner: [u8; 32],
    pub executable: u8,
    pub rent_epoch: Epoch,
    pub data_ptr: *const u8,
    pub data_len: usize,
    /// Appended to preserve the original FFI struct prefix for older plugins.
    pub last_write_slot: Slot,
}

#[derive(Default)]
struct AlpenglowHandoff {
    genesis_slot: Option<Slot>,
    notifier: Option<Arc<dyn Fn(Slot) + Send + Sync>>,
}

impl AlpenglowHandoff {
    fn set_notifier(&mut self, notifier: Arc<dyn Fn(Slot) + Send + Sync>) {
        // Startup can attach the API after replay has already handed off.
        if let Some(slot) = self.genesis_slot {
            notifier(slot);
        }
        self.notifier = Some(notifier);
    }

    fn notify(&mut self, genesis_slot: Slot) {
        if self.genesis_slot == Some(genesis_slot) {
            return;
        }
        self.genesis_slot = Some(genesis_slot);
        if let Some(notifier) = self.notifier.as_ref() {
            notifier(genesis_slot);
        }
    }
}

struct TxApiContext {
    priority_fee_keypair: Option<Arc<Keypair>>,
    bam_enabled: Arc<AtomicU8>,
    alpenglow_slot_clock: SharedAlpenglowSlotClock,
    poh_recorder: Arc<RwLock<PohRecorder>>,
    /// The PoH recorder's lock-free leader state, for polls that must not take its lock
    /// ([`bank_lock_blockers_held`]).
    shared_leader_state: SharedLeaderState,
    bank_forks: Arc<RwLock<BankForks>>,
    transaction_recorder: TransactionRecorder,
    bundle_account_locker: BundleAccountLocker,
    cluster_info: Arc<ClusterInfo>,
    /// The banking stage's transaction-status channel (RPC transaction history). A committed
    /// submission is sent here like a banking-stage commit, so the blockstore holds its status
    /// and `getBlock` can return the block. `None` when the node keeps no transaction history.
    transaction_status_sender: Option<TransactionStatusSender>,
    last_submit: AtomicOptionInstant,
    record_stats: Mutex<RecordChannelStats>,
    alpenglow_handoff: Mutex<AlpenglowHandoff>,
}

impl TxApiContext {
    fn cost_refund_wakes_enabled(&self) -> bool {
        BamConnectionState::from_u8(self.bam_enabled.load(Ordering::Acquire))
            != BamConnectionState::Connected
    }
}

struct SimulationBank {
    bank: Arc<Bank>,
    is_leader: bool,
}

#[derive(Default)]
struct RecordChannelStats {
    current_slot: u64,
    channel_full: u64,
    initialized: bool,
}

// Note: BundleLockGuard removed - v3.0.11's BundleAccountLocker API is different
// and doesn't support locking individual transactions. We'll check if bundles
// are in progress using account_locks() instead.

/// Global submission context. Cleared by [`shutdown_tx_submit_api`] so the PoH recorder,
/// bank forks and cluster info it pins are released when the validator shuts down (the
/// broadcast stage only exits once every `PohRecorder` handle is gone).
static CONTEXT: RwLock<Option<Arc<TxApiContext>>> = RwLock::new(None);
static ENQUEUE_TX: OnceLock<Sender<EnqueueRequest>> = OnceLock::new();
static RETRY_CONFIG: OnceLock<RetryConfig> = OnceLock::new();
static LOG_MESSAGES_BYTES_LIMIT: OnceLock<Option<usize>> = OnceLock::new();
static TRANSACTION_STATUS_ENABLED: OnceLock<bool> = OnceLock::new();
static SIMULATE_DEADLINE: OnceLock<Duration> = OnceLock::new();
static TX_SUBMIT_MISSING_STARTING_INDEX_COUNT: AtomicU64 = AtomicU64::new(0);
static SIMULATE_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

/// Last vault MEV arb profit in lamports, readable across the FFI boundary.
pub static LAST_MEV_PROFIT_LAMPORTS: std::sync::atomic::AtomicI64 =
    std::sync::atomic::AtomicI64::new(0);
/// Sequence number for new vault MEV profit observations, readable across FFI.
pub static LAST_MEV_PROFIT_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Pause between AccountInUse retry attempts. The loop sleeps this long on EVERY attempt
/// (0 yields the core instead of sleeping), so it also sets the CPU cost of a retry window:
/// a 10 ms window is ~200 attempts at 50 us instead of the ~1400 a hard spin produced. The
/// expected cost is half an interval of extra detection delay (~25 us, 0.006% of a slot),
/// paid so the thread actually holding the lock we are waiting on gets the core back.
/// Override with `TX_SUBMIT_ACCOUNT_IN_USE_RETRY_INTERVAL_US`.
const ACCOUNT_IN_USE_RETRY_INTERVAL_DEFAULT: Duration = Duration::from_micros(50);
const ACCOUNT_IN_USE_RETRY_MAX_DEFAULT: Duration = Duration::from_millis(10);
/// How many slots ahead of our next leader slot a submission is parked instead of rejected
/// as `NotLeader`. A client that sees an opportunity in the slot before our window sends it
/// then; holding it lets it execute at the very top of our first block instead of being
/// dropped and re-found. `VAULT_MEV_SUBMIT_HOLD_SLOTS=0` disables holding.
const SUBMIT_HOLD_SLOTS_DEFAULT: u64 = 1;
/// Serialize contending submissions for one fee payer. The highest waiting priority wins,
/// with ties in arrival order. Gather held submissions before granting the first turn.
fn payer_turn(payer: &Pubkey) -> Arc<PayerTurn> {
    static TURNS: OnceLock<Mutex<std::collections::HashMap<Pubkey, Arc<PayerTurn>>>> =
        OnceLock::new();
    TURNS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .entry(*payer)
        .or_default()
        .clone()
}

/// One fee payer's turn (see [`payer_turn`]).
#[derive(Default)]
struct PayerTurn {
    state: Mutex<PayerTurnState>,
    released: std::sync::Condvar,
    /// The gather's limit for this turn; `None` is [`held_gather_max`]. Tests set it.
    gather_max: Option<Duration>,
}

#[derive(Default)]
struct PayerTurnState {
    taken: bool,
    next_ticket: u64,
    /// Waiting submissions, highest priority first, then lowest ticket (arrival order).
    waiting: std::collections::BinaryHeap<(u64, std::cmp::Reverse<u64>)>,
}

/// Holds the payer turn until dropped.
struct PayerTurnGuard<'a> {
    turn: &'a PayerTurn,
}

impl Drop for PayerTurnGuard<'_> {
    fn drop(&mut self) {
        self.turn
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .taken = false;
        self.turn.released.notify_all();
    }
}

impl PayerTurn {
    /// Wait for the turn: granted when it is free, this submission is the best waiting one,
    /// and no held submission released at the top of the bank is still on its way here
    /// ([`held_gather_remaining`]). `held` is this submission's own hold marker, released once
    /// it is queued.
    fn acquire(&self, priority: u64, held: Option<HeldSubmission>) -> PayerTurnGuard<'_> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let ticket = state.next_ticket;
        state.next_ticket = state.next_ticket.wrapping_add(1);
        let key = (priority, std::cmp::Reverse(ticket));
        state.waiting.push(key);
        drop(held);
        loop {
            if !state.taken && state.waiting.peek() == Some(&key) {
                match held_gather_remaining(
                    self.gather_max.unwrap_or_else(held_gather_max),
                    priority,
                ) {
                    None => {
                        state.waiting.pop();
                        state.taken = true;
                        return PayerTurnGuard { turn: self };
                    }
                    Some(remaining) => {
                        state = self
                            .released
                            .wait_timeout(state, remaining.min(HELD_GATHER_POLL))
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .0;
                        continue;
                    }
                }
            }
            state = self
                .released
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

/// Priorities of submissions waiting for the leader bank. Only a higher priority delays a turn.
static HELD_SUBMISSIONS: Mutex<std::collections::BTreeMap<u64, usize>> =
    Mutex::new(std::collections::BTreeMap::new());
/// When a hold last ended with the leader bank open, in nanoseconds since [`hold_epoch`]; 0 never.
static LAST_HOLD_RELEASE_NS: AtomicU64 = AtomicU64::new(0);
/// How often a submission gated by the gather re-checks it.
const HELD_GATHER_POLL: Duration = Duration::from_micros(20);
/// Bound the delay while higher-priority held submissions enter the queue.
const HELD_GATHER_MAX_DEFAULT: Duration = Duration::from_micros(500);

fn held_gather_max() -> Duration {
    static MAX: OnceLock<Duration> = OnceLock::new();
    *MAX.get_or_init(|| {
        std::env::var("VAULT_MEV_SUBMIT_GATHER_US")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .map_or(HELD_GATHER_MAX_DEFAULT, Duration::from_micros)
    })
}

fn hold_epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

/// A submission of this priority counted in [`HELD_SUBMISSIONS`] until dropped.
struct HeldSubmission {
    priority: u64,
}

impl HeldSubmission {
    fn enter(priority: u64) -> Self {
        *HELD_SUBMISSIONS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(priority)
            .or_default() += 1;
        Self { priority }
    }
}

impl Drop for HeldSubmission {
    fn drop(&mut self) {
        let mut held = HELD_SUBMISSIONS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let std::collections::btree_map::Entry::Occupied(mut entry) = held.entry(self.priority) {
            *entry.get_mut() -= 1;
            if *entry.get() == 0 {
                entry.remove();
            }
        }
    }
}

fn note_hold_release() {
    let ns = u64::try_from(hold_epoch().elapsed().as_nanos())
        .unwrap_or(u64::MAX)
        .max(1);
    LAST_HOLD_RELEASE_NS.fetch_max(ns, Ordering::AcqRel);
}

/// How much longer a gather of at most `gather_max` keeps the payer turn from a waiter of
/// `priority`; `None` when no held submission outranks it or the gather has run out.
fn held_gather_remaining(gather_max: Duration, priority: u64) -> Option<Duration> {
    let outranked = HELD_SUBMISSIONS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .last_key_value()
        .is_some_and(|(&held, _)| held > priority);
    if !outranked {
        return None;
    }
    let released = LAST_HOLD_RELEASE_NS.load(Ordering::Acquire);
    if released == 0 {
        return None;
    }
    let since = hold_epoch()
        .elapsed()
        .saturating_sub(Duration::from_nanos(released));
    gather_max.checked_sub(since).filter(|left| !left.is_zero())
}
/// A wait for the payer turn at least this long is logged (`tx-submit payer turn wait`).
const PAYER_TURN_WAIT_LOG_MIN: Duration = Duration::from_micros(50);

/// The part of a retry window that counts against a submission's lock budget: time spent waiting
/// for the payer turn (`payer_turn`) does not.
fn lock_budget_elapsed(retry_elapsed: Duration, payer_wait: Duration) -> Duration {
    retry_elapsed.saturating_sub(payer_wait)
}
/// Poll interval while a held submission waits for the leader bank to open.
const SUBMIT_HOLD_POLL_INTERVAL: Duration = Duration::from_micros(100);
/// Slack added to `hold_slots` worth of slot time for the hold deadline: PoH can run a little
/// behind wall-clock, and the bank is created a few ms into the slot.
const SUBMIT_HOLD_DEADLINE_SLACK: Duration = Duration::from_millis(200);
/// How often the slot-tail threshold is re-polled inside the AccountInUse retry loop.
/// The loop backs off on every attempt now, so this only bounds tick-height polling; the
/// time guard inside `maybe_check_threshold` still does the real rate limiting.
const TX_SUBMIT_THRESHOLD_CHECK_EVERY: u64 = 8;
const TX_SUBMIT_ENQUEUE_WORKERS_DEFAULT: usize = 3;
const TX_SUBMIT_MISSING_STARTING_INDEX_LOG_EVERY: u64 = 1000;
const TX_SUBMIT_SIMULATE_DEADLINE_MS_DEFAULT: u64 = 1_500;
const TX_SUBMIT_SIMULATION_PROGRAM_CACHE_MAX_ENTRIES_DEFAULT: usize = 256;
const TX_SUBMIT_SIMULATION_PROGRAM_CACHE_MAX_ACCOUNT_BYTES_DEFAULT: usize = 512 * 1024 * 1024;

fn leader_schedule_bank_and_cache(
    poh_recorder: &RwLock<PohRecorder>,
    bank_forks: &RwLock<BankForks>,
) -> Result<(Arc<Bank>, Arc<LeaderScheduleCache>), SubmitTransactionStatus> {
    let (leader_bank, cache) = {
        let poh = poh_recorder
            .read()
            .map_err(|_| SubmitTransactionStatus::RecordFailed)?;
        (poh.leader_working_bank(), poh.leader_schedule_cache())
    };
    // Release PoH before reading BankForks. Between leader windows, use the
    // current root rather than retaining a historical bank in PoH.
    let bank = match leader_bank {
        Some(bank) => bank,
        None => bank_forks
            .read()
            .map_err(|_| SubmitTransactionStatus::RecordFailed)?
            .root_bank(),
    };
    Ok((bank, cache))
}

fn collect_leader_slots_for_epoch(
    cache: &LeaderScheduleCache,
    bank: &Bank,
    identity: &Pubkey,
    epoch: Epoch,
) -> Option<Vec<u64>> {
    let epoch_schedule = bank.epoch_schedule();
    let first_slot = epoch_schedule.get_first_slot_in_epoch(epoch);
    let slots_in_epoch = epoch_schedule.get_slots_in_epoch(epoch);

    log::info!(
        "tx-submit collect_leader_slots_for_epoch: bank_slot={} epoch={} first_slot={} \
         slots_in_epoch={}",
        bank.slot(),
        epoch,
        first_slot,
        slots_in_epoch
    );

    // Ensure the schedule for this epoch is computed/cached.
    let _ = cache.slot_leader_at(first_slot, Some(bank))?;
    let schedule = cache.get_epoch_leader_schedule(epoch)?;

    let indices: Vec<_> = schedule
        .get_leader_upcoming_slots(identity, 0)
        .take_while(|slot_index| (*slot_index as u64) < slots_in_epoch)
        .collect();
    if indices.is_empty() {
        return None;
    }

    log::info!(
        "tx-submit collect_leader_slots_for_epoch: found {} leader slots for epoch {}",
        indices.len(),
        epoch
    );

    let mut slots: Vec<u64> = indices
        .into_iter()
        .filter_map(|idx| {
            if (idx as u64) < slots_in_epoch {
                Some(first_slot + idx as u64)
            } else {
                None
            }
        })
        .collect();
    slots.sort_unstable();
    Some(slots)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RetryConfig {
    interval: Duration,
    max: Duration,
}

impl RetryConfig {
    /// Apply a per-call lock-wait cap. The cap only ever shortens the configured window, so a
    /// caller cannot hold a submit worker longer than the operator allowed.
    fn capped(self, lock_wait: Option<Duration>) -> Self {
        match lock_wait {
            Some(cap) => Self {
                interval: self.interval,
                max: self.max.min(cap),
            },
            None => self,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SubmitHoldConfig {
    /// Park a submission when we will be leader within this many slots. 0 disables.
    slots: u64,
    /// Longest a submission may wait for the leader bank to open.
    max_wait: Duration,
}

impl SubmitHoldConfig {
    fn from_slots(slots: u64) -> Self {
        Self {
            slots,
            max_wait: Duration::from_millis(slots.saturating_mul(DEFAULT_MS_PER_SLOT))
                .saturating_add(SUBMIT_HOLD_DEADLINE_SLACK),
        }
    }

    fn enabled(self) -> bool {
        self.slots > 0
    }
}

static SUBMIT_HOLD_CONFIG: OnceLock<SubmitHoldConfig> = OnceLock::new();

fn submit_hold_config() -> SubmitHoldConfig {
    *SUBMIT_HOLD_CONFIG.get_or_init(|| {
        let slots = std::env::var("VAULT_MEV_SUBMIT_HOLD_SLOTS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(SUBMIT_HOLD_SLOTS_DEFAULT);
        let config = SubmitHoldConfig::from_slots(slots);
        log::info!(
            "tx-submit hold-for-leader config slots={} max_wait={:?}",
            config.slots,
            config.max_wait
        );
        config
    })
}

/// Why a submission that found no leader bank was not held until one opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SubmitHoldRefusal {
    /// Holding is disabled by configuration.
    Disabled,
    /// PoH says we are not leader within the hold window.
    NotUpcomingLeader,
    /// We were upcoming leader when the hold began, but the window was skipped or the
    /// schedule changed before a leader bank appeared.
    LeaderWindowLost,
    /// The leader bank did not open within the configured maximum wait.
    DeadlineExceeded,
    /// The submitter withdrew the submission during the hold.
    Cancelled,
}

impl SubmitHoldRefusal {
    fn reason(self) -> &'static str {
        match self {
            Self::Disabled => "no leader bank (hold disabled)",
            Self::NotUpcomingLeader => "no leader bank and not leader within the hold window",
            Self::LeaderWindowLost => "held for leader bank but the leader window was lost",
            Self::DeadlineExceeded => "held for leader bank but the hold deadline passed",
            Self::Cancelled => "held for leader bank but the submission was cancelled",
        }
    }
}

fn alpenglow_tail_reached(
    now: Instant,
    deadline: Option<Instant>,
    slot_duration: Duration,
    threshold_bps: u16,
) -> bool {
    let Some(deadline) = deadline else {
        return true;
    };
    let margin = slot_duration.saturating_mul(u32::from(threshold_bps.min(10_000))) / 10_000;
    deadline.saturating_duration_since(now) <= margin
}

/// Determine whether a leader window starts within the requested hold interval.
/// Use observed clock progress when available.
fn alpenglow_upcoming_leader(
    clock: Option<agave_votor::slot_clock::AlpenglowSlotInfo>,
    highest_frozen_slot: Option<Slot>,
    range: Option<(Slot, Slot)>,
    now: Instant,
    hold_slots: u64,
) -> bool {
    let Some((first, last)) = range else {
        return false;
    };
    let from_clock = clock.and_then(|clock| {
        if clock.slot_duration.is_zero() {
            return None;
        }
        let elapsed = now.saturating_duration_since(clock.started_at);
        if elapsed
            > clock
                .slot_duration
                .saturating_mul(4)
                .saturating_add(SUBMIT_HOLD_DEADLINE_SLACK)
        {
            return None;
        }
        let offset = (elapsed.as_nanos() / clock.slot_duration.as_nanos()).min(3) as u64;
        Some(clock.slot.saturating_add(offset))
    });
    let from_frozen = highest_frozen_slot.map(|slot| slot.saturating_add(1));
    let Some(current) = from_clock.max(from_frozen) else {
        return false;
    };
    current <= last && first.saturating_sub(current) <= hold_slots
}

fn submit_tail_reached(context: &TxApiContext, bank: &Bank, threshold_bps: u16) -> bool {
    bank.is_complete()
        || submit_tail_reached_with_frozen(context, bank, threshold_bps, bank.is_frozen())
}

fn submit_tail_reached_with_frozen(
    context: &TxApiContext,
    bank: &Bank,
    threshold_bps: u16,
    frozen: bool,
) -> bool {
    if bank.is_complete() || frozen {
        return true;
    }
    if bank.is_alpenglow() {
        return alpenglow_tail_reached(
            Instant::now(),
            context
                .alpenglow_slot_clock
                .recording_deadline(u64::from(bank.bank_id())),
            Duration::from_nanos_u128(bank.ns_per_slot_at_slot(bank.slot())),
            threshold_bps,
        );
    }
    threshold_bps > 0
        && bank.max_tick_height().saturating_sub(bank.tick_height())
            <= (bank
                .ticks_per_slot()
                .saturating_mul(u64::from(threshold_bps))
                / 10_000)
                .max(1)
}

fn submit_deadline_reason(
    context: &TxApiContext,
    bank: &Bank,
    threshold_bps: u16,
    until_slot: Option<Slot>,
) -> Option<String> {
    submit_deadline_reason_with_frozen(context, bank, threshold_bps, until_slot, bank.is_frozen())
}

fn submit_deadline_reason_with_frozen(
    context: &TxApiContext,
    bank: &Bank,
    threshold_bps: u16,
    until_slot: Option<Slot>,
    frozen: bool,
) -> Option<String> {
    if until_slot.is_some_and(|until| bank.slot() > until) {
        Some(format!(
            "standing submission expired: bank slot {} exceeds until_slot {}",
            bank.slot(),
            until_slot.unwrap()
        ))
    } else if submit_tail_reached_with_frozen(context, bank, threshold_bps, frozen) {
        Some(submit_tail_reason_with_frozen(
            context,
            bank,
            threshold_bps,
            frozen,
        ))
    } else {
        None
    }
}

fn submit_tail_reason(context: &TxApiContext, bank: &Bank, threshold_bps: u16) -> String {
    let frozen = bank.is_alpenglow() && !bank.is_complete() && bank.is_frozen();
    submit_tail_reason_with_frozen(context, bank, threshold_bps, frozen)
}

fn submit_tail_reason_with_frozen(
    context: &TxApiContext,
    bank: &Bank,
    threshold_bps: u16,
    frozen: bool,
) -> String {
    if bank.is_alpenglow() {
        let remaining = context
            .alpenglow_slot_clock
            .recording_deadline(u64::from(bank.bank_id()))
            .map(|deadline| {
                deadline
                    .saturating_duration_since(Instant::now())
                    .as_micros()
            });
        let margin = Duration::from_nanos_u128(bank.ns_per_slot_at_slot(bank.slot()))
            .saturating_mul(u32::from(threshold_bps.min(10_000)))
            / 10_000;
        format!(
            "recording_deadline_remaining_us={remaining:?} threshold_margin_us={} bank_id={} \
             bank_closed={}",
            margin.as_micros(),
            u64::from(bank.bank_id()),
            bank.is_complete() || frozen
        )
    } else {
        let remaining = bank.max_tick_height().saturating_sub(bank.tick_height());
        let threshold = (bank
            .ticks_per_slot()
            .saturating_mul(u64::from(threshold_bps))
            / 10_000)
            .max(1);
        format!("remaining_ticks={remaining} threshold_ticks={threshold}")
    }
}

/// Hold until the observed leader window opens. Alpenglow uses its shared window clock;
/// Tower uses PoH. The caller re-reads the concrete bank before admission.
fn hold_for_leader_bank(
    context: &TxApiContext,
    config: SubmitHoldConfig,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    priority: u64,
) -> Result<(Duration, HeldSubmission), SubmitHoldRefusal> {
    if !config.enabled() {
        return Err(SubmitHoldRefusal::Disabled);
    }
    // Read once: the hold polls every 100 us and must not take the BankForks lock each time.
    // The frozen floor only rises while we hold, so the first reading never keeps a hold a
    // later one would end early; the leader-bank check below ends it.
    let (alpenglow, highest_frozen_slot) = {
        let bank_forks = context.bank_forks.read().unwrap();
        let alpenglow =
            context.alpenglow_slot_clock.load().is_some() || bank_forks.root_bank().is_alpenglow();
        let highest_frozen_slot = alpenglow
            .then(|| bank_forks.highest_frozen_bank().map(|bank| bank.slot()))
            .flatten();
        (alpenglow, highest_frozen_slot)
    };
    let upcoming_leader = |poh: &PohRecorder| {
        if alpenglow {
            alpenglow_upcoming_leader(
                context.alpenglow_slot_clock.load(),
                highest_frozen_slot,
                poh.shared_leader_state().load().next_leader_slot_range(),
                Instant::now(),
                config.slots,
            )
        } else {
            poh.would_be_leader(config.slots.saturating_mul(poh.ticks_per_slot()))
        }
    };
    {
        let Ok(poh) = context.poh_recorder.read() else {
            return Err(SubmitHoldRefusal::NotUpcomingLeader);
        };
        if !upcoming_leader(&poh) {
            return Err(SubmitHoldRefusal::NotUpcomingLeader);
        }
    }
    let max_wait = context
        .alpenglow_slot_clock
        .load()
        .map_or(config.max_wait, |clock| {
            clock
                .slot_duration
                .saturating_mul(config.slots.min(u64::from(u32::MAX)) as u32)
                .saturating_add(SUBMIT_HOLD_DEADLINE_SLACK)
        });
    let started = Instant::now();
    // Counted until this submission is queued for its payer turn (see `HeldSubmission`).
    let held = HeldSubmission::enter(priority);
    loop {
        thread::sleep(SUBMIT_HOLD_POLL_INTERVAL);
        // A withdrawn submission must not execute: the submitter has already sent a copy it
        // prefers on the same accounts.
        if cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire)) {
            return Err(SubmitHoldRefusal::Cancelled);
        }
        let Ok(poh) = context.poh_recorder.read() else {
            return Err(SubmitHoldRefusal::LeaderWindowLost);
        };
        if leader_bank(&poh).is_some() {
            note_hold_release();
            return Ok((started.elapsed(), held));
        }
        if !upcoming_leader(&poh) {
            return Err(SubmitHoldRefusal::LeaderWindowLost);
        }
        if started.elapsed() >= max_wait {
            return Err(SubmitHoldRefusal::DeadlineExceeded);
        }
    }
}

const BANK_OPEN_CANCELLED: &str = "cancelled while waiting for the bank-open target";

/// Spin until the PoH recorder's working bank is a bank of at least `target_slot`
/// ([`SubmitOptions::not_before_slot`]). Reads the lock-free leader state only, so the spin
/// never contends with `set_bank`'s write lock; the caller then takes the bank as usual.
fn wait_for_leader_bank_slot(
    context: &TxApiContext,
    target_slot: Slot,
    max_wait: Duration,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<Duration, &'static str> {
    let started = Instant::now();
    let shared = context
        .poh_recorder
        .read()
        .map_err(|_| "poh recorder lock poisoned")?
        .shared_leader_state();
    wait_for_bank_slot(
        || shared.load().working_bank().map(|bank| bank.slot()),
        target_slot,
        max_wait,
        cancel,
        started,
    )
}

/// The wait of [`wait_for_leader_bank_slot`] over any reading of the working bank's slot.
fn wait_for_bank_slot(
    mut working_slot: impl FnMut() -> Option<Slot>,
    target_slot: Slot,
    max_wait: Duration,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    started: Instant,
) -> Result<Duration, &'static str> {
    loop {
        if working_slot().is_some_and(|slot| slot >= target_slot) {
            return Ok(started.elapsed());
        }
        if cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire)) {
            return Err(BANK_OPEN_CANCELLED);
        }
        if started.elapsed() >= max_wait {
            return Err("bank-open target bank did not open in time");
        }
        for _ in 0..LOCK_SPIN_BURST {
            std::hint::spin_loop();
        }
    }
}

/// Render the execute-phase buckets of `ExecuteTimings` on one line.
///
/// `load_and_execute_transactions` fills these and we used to drop them, leaving only a wall-clock
/// `load_execute_us` that could not say whether the time went to the program cache, account
/// loading, VM creation, JIT compilation or the programs themselves. Landings ran 5-6 ms here
/// against 2-4 ms a day earlier with the same CU, and this is the breakdown that decides which.
/// `metrics` are the coarse `ExecuteTimingType` buckets; `details` are the per-transaction VM and
/// executor costs; `accessories` are the message/instruction-processing wrappers; per-program
/// timings are sorted by cost so the expensive program leads.
fn format_execute_phase_timings(t: &ExecuteTimings) -> String {
    let m = |kind: ExecuteTimingType| t.metrics[kind].0;
    let d = &t.details;
    let a = &t.execute_accessories;
    let pi = &a.process_instructions;
    let mut programs: Vec<_> = d.per_program_timings.iter().collect();
    programs.sort_by(|x, y| y.1.accumulated_us.0.cmp(&x.1.accumulated_us.0));
    let programs = programs
        .iter()
        .map(|(program, timing)| {
            format!(
                "{}:us={}/units={}/count={}",
                program, timing.accumulated_us.0, timing.accumulated_units.0, timing.count.0
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "check_us={} validate_fees_us={} filter_executable_us={} program_cache_us={} load_us={} \
         execute_us={} collect_balances_us={} collect_logs_us={} check_block_limits_us={} | vm: \
         serialize_us={} create_vm_us={} vm_execute_us={} deserialize_us={} \
         get_or_create_executor_us={} executor_register_syscalls_us={} executor_load_elf_us={} \
         executor_verify_code_us={} executor_jit_compile_us={} accounts_changed={} \
         accounts_total={} | accessories: feature_set_clone_us={} get_executors_us={} \
         process_message_us={} process_instructions_total_us={} verify_caller_us={} \
         process_executable_chain_us={} verify_callee_us={} | programs=[{}]",
        m(ExecuteTimingType::CheckUs),
        m(ExecuteTimingType::ValidateFeesUs),
        m(ExecuteTimingType::FilterExecutableUs),
        m(ExecuteTimingType::ProgramCacheUs),
        m(ExecuteTimingType::LoadUs),
        m(ExecuteTimingType::ExecuteUs),
        m(ExecuteTimingType::CollectBalancesUs),
        m(ExecuteTimingType::CollectLogsUs),
        m(ExecuteTimingType::CheckBlockLimitsUs),
        d.serialize_us.0,
        d.create_vm_us.0,
        d.execute_us.0,
        d.deserialize_us.0,
        d.get_or_create_executor_us.0,
        d.create_executor_register_syscalls_us.0,
        d.create_executor_load_elf_us.0,
        d.create_executor_verify_code_us.0,
        d.create_executor_jit_compile_us.0,
        d.changed_account_count.0,
        d.total_account_count.0,
        a.feature_set_clone_us.0,
        a.get_executors_us.0,
        a.process_message_us.0,
        pi.total_us.0,
        pi.verify_caller_us.0,
        pi.process_executable_chain_us.0,
        pi.verify_callee_us.0,
        programs,
    )
}

/// Render the store-phase buckets, which `commit_transactions` fills after execution.
fn format_store_phase_timings(t: &ExecuteTimings) -> String {
    let m = |kind: ExecuteTimingType| t.metrics[kind].0;
    format!(
        "store_us={} update_stakes_cache_us={} update_executors_us={} \
         update_transaction_statuses_us={}",
        m(ExecuteTimingType::StoreUs),
        m(ExecuteTimingType::UpdateStakesCacheUs),
        m(ExecuteTimingType::UpdateExecutorsUs),
        m(ExecuteTimingType::UpdateTransactionStatuses),
    )
}

fn retry_config() -> RetryConfig {
    *RETRY_CONFIG.get_or_init(|| {
        let interval = std::env::var("TX_SUBMIT_ACCOUNT_IN_USE_RETRY_INTERVAL_US")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(Duration::from_micros)
            .unwrap_or(ACCOUNT_IN_USE_RETRY_INTERVAL_DEFAULT);
        let max = std::env::var("TX_SUBMIT_ACCOUNT_IN_USE_RETRY_MAX_US")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(Duration::from_micros)
            .unwrap_or(ACCOUNT_IN_USE_RETRY_MAX_DEFAULT);
        log::info!("tx-submit AccountInUse retry config interval={interval:?} max={max:?}");

        RetryConfig { interval, max }
    })
}

fn log_messages_bytes_limit() -> Option<usize> {
    *LOG_MESSAGES_BYTES_LIMIT.get_or_init(|| {
        let limit = std::env::var("TX_SUBMIT_LOG_MESSAGES_BYTES_LIMIT")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|v| *v > 0);
        log::info!("tx-submit log_messages_bytes_limit={limit:?}");
        limit
    })
}

/// Whether committed submissions are written to the transaction-status channel
/// (`TX_SUBMIT_TRANSACTION_STATUS`, default on; `0`, `false` or `off` turn it off). Without
/// it the blockstore holds no status for our own transactions, and RPC `getBlock` answers
/// `null` for every leader block that contains one.
fn transaction_status_enabled() -> bool {
    *TRANSACTION_STATUS_ENABLED.get_or_init(|| {
        let enabled = !matches!(
            std::env::var("TX_SUBMIT_TRANSACTION_STATUS")
                .ok()
                .as_deref()
                .map(str::trim),
            Some("0" | "false" | "off")
        );
        log::info!("tx-submit transaction_status_enabled={enabled}");
        enabled
    })
}

fn record_missing_starting_index() {
    let count = TX_SUBMIT_MISSING_STARTING_INDEX_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count % TX_SUBMIT_MISSING_STARTING_INDEX_LOG_EVERY == 0 {
        log::warn!("tx-submit missing starting_transaction_index observed {count} times");
    }
}

fn build_tx_submit_transaction_index(
    starting_transaction_index: Option<usize>,
    commit_results_len: usize,
) -> Vec<Option<usize>> {
    if let Some(starting_index) = starting_transaction_index {
        return (0..commit_results_len)
            .map(|offset| Some(starting_index.saturating_add(offset)))
            .collect();
    }

    record_missing_starting_index();
    vec![None; commit_results_len]
}

/// The transaction-status batch of a committed submission, or `None` when nothing committed.
/// The submission ran with failure-provenance recording, whose log holds only the stable
/// invoke/success lines; those are not the transaction's log, so the status carries none
/// (like a node that records no logs) rather than a partial one.
fn tx_submit_status_batch(
    commit_results: &[TransactionCommitResult],
    bank: &Bank,
    transactions: &[impl TransactionWithMeta],
    balance_collector: Option<BalanceCollector>,
    starting_transaction_index: Option<usize>,
) -> Option<TransactionStatusBatch> {
    if !commit_results.iter().any(|result| result.is_ok()) {
        return None;
    }
    let commit_results = commit_results
        .iter()
        .cloned()
        .map(|result| {
            result.map(|mut committed| {
                committed.log_messages = None;
                committed
            })
        })
        .collect::<Vec<_>>();
    let transaction_count = commit_results.len();
    Some(Committer::collect_balances_and_build_status_batch(
        commit_results,
        bank,
        transactions,
        balance_collector,
        starting_transaction_index,
        transactions
            .iter()
            .map(|tx| tx.as_sanitized_transaction().into_owned())
            .collect(),
        vec![Vec::new(); transaction_count],
        None,
        false,
    ))
}

fn build_tx_submit_with_accounts_batch(
    slot: Slot,
    unix_timestamp: UnixTimestamp,
    transactions: Vec<SanitizedTransaction>,
    commit_results: Vec<TransactionCommitResult>,
    writable_accounts: Vec<Vec<TransactionAccountInfo>>,
    account_filter_version: u64,
    transaction_index: Vec<Option<usize>>,
    producer_recorded_at_ms: u64,
) -> TransactionWithAccountsBatch {
    TransactionWithAccountsBatch {
        bank: None,
        slot,
        unix_timestamp,
        transactions,
        commit_results,
        writable_accounts,
        account_filter_version,
        transaction_index,
        is_leader: TransactionLeaderStatus::LeaderBanking,
        bundle_id: None,
        is_last_in_bundle: false,
        source_batch_seq: next_tx_with_accounts_source_batch_seq(),
        producer_source: TxWithAccountsProducerSource::TxSubmitApi,
        producer_recorded_at_ms,
        producer_sent_at_ms: timestamp(),
        replay_commit_to_cost_gate_us: None,
        replay_cost_gate_to_notifier_us: None,
        replay_entry_index: None,
        unified_scheduler_task_id: None,
        unified_scheduler_thread_id: None,
    }
}

fn enqueue_worker_count() -> usize {
    std::env::var("TX_SUBMIT_ENQUEUE_WORKERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(TX_SUBMIT_ENQUEUE_WORKERS_DEFAULT)
        .max(1)
}

fn simulate_deadline() -> Duration {
    *SIMULATE_DEADLINE.get_or_init(|| {
        let deadline = std::env::var("TX_SUBMIT_SIMULATE_DEADLINE_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|v| *v > 0)
            .map(Duration::from_millis)
            .unwrap_or_else(|| Duration::from_millis(TX_SUBMIT_SIMULATE_DEADLINE_MS_DEFAULT));
        log::info!("tx-submit simulate server deadline={deadline:?}");
        deadline
    })
}

fn simulation_program_cache_limits() -> (usize, usize) {
    let max_entries = std::env::var("TX_SUBMIT_SIMULATION_PROGRAM_CACHE_MAX_ENTRIES")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(TX_SUBMIT_SIMULATION_PROGRAM_CACHE_MAX_ENTRIES_DEFAULT);
    let max_account_bytes = std::env::var("TX_SUBMIT_SIMULATION_PROGRAM_CACHE_MAX_ACCOUNT_BYTES")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(TX_SUBMIT_SIMULATION_PROGRAM_CACHE_MAX_ACCOUNT_BYTES_DEFAULT);
    (max_entries, max_account_bytes)
}

struct EnqueueRequest {
    tx_bytes: Vec<u8>,
    simulate: bool,
    threshold_bps: u16,
}

struct ProcessTxOutcome {
    bank_id: Option<u64>,
    result: SubmitTransactionResult,
    slot: Slot,
    units_consumed: u64,
    profit_lamports: Option<i64>,
    net_profit_lamports: Option<i64>,
    priority_fee_payment: Option<PriorityFeePayment>,
    cost_refund_watch: Option<CostRefundWatch>,
    err: Option<String>,
    failure_provenance: Option<LeaderSubmitFailureProvenance>,
    signature: Option<String>,
    untouched_lock_conflict: bool,
    bundle_lock_blockers: Vec<BundleLockBlocker>,
    bank_lock_blockers: Option<Vec<BundleLockBlocker>>,
}

impl ProcessTxOutcome {
    fn new(status: SubmitTransactionStatus) -> Self {
        Self {
            result: SubmitTransactionResult::new(status),
            bank_id: None,
            slot: 0,
            units_consumed: 0,
            profit_lamports: None,
            net_profit_lamports: None,
            priority_fee_payment: None,
            cost_refund_watch: None,
            err: None,
            failure_provenance: None,
            signature: None,
            untouched_lock_conflict: false,
            bundle_lock_blockers: Vec::new(),
            bank_lock_blockers: None,
        }
    }

    fn with_bank_id(mut self, bank_id: u64) -> Self {
        self.bank_id = Some(bank_id);
        self
    }

    fn with_slot(mut self, slot: Slot) -> Self {
        self.slot = slot;
        self
    }

    fn with_signature(mut self, signature: Option<String>) -> Self {
        self.signature = signature;
        self
    }

    fn with_err(mut self, err: impl Into<String>) -> Self {
        self.err = Some(err.into());
        self
    }

    fn with_untouched_lock_conflict(mut self, untouched_lock_conflict: bool) -> Self {
        self.untouched_lock_conflict = untouched_lock_conflict;
        self
    }

    fn with_bundle_lock_blockers(mut self, bundle_lock_blockers: Vec<BundleLockBlocker>) -> Self {
        self.bundle_lock_blockers = bundle_lock_blockers;
        self
    }

    /// An `AccountInUse` that ended on the bank's locks (see [`bank_lock_refusal`]).
    fn with_bank_lock_refusal(mut self, refusal: BankLockRefusal) -> Self {
        self.untouched_lock_conflict = refusal.untouched;
        self.bank_lock_blockers = refusal.blockers;
        self
    }

    fn with_units(mut self, units_consumed: u64) -> Self {
        self.units_consumed = units_consumed;
        self
    }

    fn with_profit(
        mut self,
        profit_lamports: Option<i64>,
        net_profit_lamports: Option<i64>,
    ) -> Self {
        self.profit_lamports = profit_lamports;
        self.net_profit_lamports = net_profit_lamports;
        self
    }

    fn with_failure_provenance(
        mut self,
        provenance: Option<LeaderSubmitFailureProvenance>,
    ) -> Self {
        self.failure_provenance = provenance;
        self
    }

    fn into_result(self) -> LeaderSubmitTransactionResult {
        LeaderSubmitTransactionResult {
            bank_id: self.bank_id,
            status: self.result.status,
            slot: self.slot,
            units_consumed: self.units_consumed,
            profit_lamports: self.profit_lamports,
            net_profit_lamports: self.net_profit_lamports,
            priority_fee_payment: self.priority_fee_payment,
            cost_refund_watch: self.cost_refund_watch,
            err: self.err,
            failure_provenance: self.failure_provenance,
            signature: self.signature,
            untouched_lock_conflict: self.untouched_lock_conflict,
            bundle_lock_blockers: self.bundle_lock_blockers,
            bank_lock_blockers: self.bank_lock_blockers,
        }
    }
}

fn spawn_enqueue_worker() -> &'static Sender<EnqueueRequest> {
    ENQUEUE_TX.get_or_init(|| {
        let (tx, rx) = unbounded();
        let worker_count = enqueue_worker_count();
        log::info!("tx-submit starting {worker_count} enqueue worker(s)");
        for idx in 0..worker_count {
            let worker_rx = rx.clone();
            thread::Builder::new()
                .name(format!("tx-submit-enqueue-{idx}"))
                .spawn(move || enqueue_worker(worker_rx))
                .expect("enqueue worker thread");
        }
        tx
    })
}

fn enqueue_worker(rx: Receiver<EnqueueRequest>) {
    for req in rx {
        let _ = process_tx_bytes(&req.tx_bytes, req.simulate, req.threshold_bps);
    }
}

fn next_simulate_request_id() -> u64 {
    let id = SIMULATE_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    id.max(1)
}

/// Per-worker state for direct in-process transaction simulation.
///
/// The owner controls execution isolation while this session keeps the
/// simulation-only program cache hot across requests.
#[derive(Debug)]
pub struct ValidatorSimulationSession {
    program_cache: SimulationProgramCache,
}

impl ValidatorSimulationSession {
    pub fn new() -> Self {
        Self::with_cache_budget_share(1)
    }

    /// Divide the configured aggregate cache budget among a fixed worker pool.
    pub fn with_cache_budget_share(workers: usize) -> Self {
        assert!(workers > 0);
        let (max_entries, max_account_bytes) = simulation_program_cache_limits();
        let max_entries = max_entries / workers;
        let max_account_bytes = max_account_bytes / workers;
        log::info!(
            "tx-submit direct simulation program cache max_entries={max_entries} \
             max_account_bytes={max_account_bytes}",
        );
        Self {
            program_cache: SimulationProgramCache::new(max_entries, max_account_bytes),
        }
    }
}

impl Default for ValidatorSimulationSession {
    fn default() -> Self {
        Self::new()
    }
}

fn leader_bank(poh: &PohRecorder) -> Option<Arc<Bank>> {
    poh.leader_working_bank().or_else(|| poh.bank())
}

fn simulation_bank(context: &TxApiContext) -> Option<SimulationBank> {
    if let Ok(poh) = context.poh_recorder.read() {
        if let Some(bank) = poh.leader_working_bank() {
            if bank.is_complete()
                || bank.is_frozen()
                || bank.tick_height() >= bank.max_tick_height()
            {
                log::info!(
                    "tx-submit simulate leader bank closed; falling back to bank_forks working \
                     bank (slot {} complete={} frozen={} tick_height={} max_tick_height={})",
                    bank.slot(),
                    bank.is_complete(),
                    bank.is_frozen(),
                    bank.tick_height(),
                    bank.max_tick_height(),
                );
            } else {
                return Some(SimulationBank {
                    bank,
                    is_leader: true,
                });
            }
        }
    }

    context
        .bank_forks
        .read()
        .ok()
        .map(|bank_forks| SimulationBank {
            bank: bank_forks.working_bank(),
            is_leader: false,
        })
}

fn log_leader_state(context: &TxApiContext, poh: &PohRecorder, reason: &str) {
    let has_bank = poh.has_bank();
    let tick_height = poh.tick_height();
    let identity = context.cluster_info.id();
    let leader_status = poh.reached_leader_slot(&identity);
    if let Some(bank) = poh.bank() {
        log::info!(
            "tx-submit {reason}: has_bank={has_bank} bank_slot={} bank_collector={} \
             bank_complete={} bank_frozen={} tick_height={tick_height} \
             leader_status={leader_status:?} identity={}",
            bank.slot(),
            bank.leader_id(),
            bank.is_complete(),
            bank.is_frozen(),
            identity
        );
    } else {
        log::info!(
            "tx-submit {reason}: has_bank={has_bank} bank=None tick_height={tick_height} \
             leader_status={leader_status:?} identity={identity}"
        );
    }
}

fn update_record_channel_stats(context: &TxApiContext, slot: u64, channel_full: bool) {
    let mut stats = context.record_stats.lock().unwrap();
    if !stats.initialized {
        stats.current_slot = slot;
        stats.initialized = true;
    }
    if slot != stats.current_slot {
        log::info!(
            "tx-submit record channel full count slot {}: {}",
            stats.current_slot,
            stats.channel_full
        );
        stats.current_slot = slot;
        stats.channel_full = 0;
    }
    if channel_full {
        stats.channel_full = stats.channel_full.saturating_add(1);
    }
}

fn get_bank_context(
    slot: Slot,
    bank_id: u64,
) -> Option<solana_ledger::blockstore_processor::TransactionWithAccountsBank> {
    let context = tx_api_context()?;
    let bank = context.bank_forks.read().ok()?.get(slot)?;
    (u64::from(bank.bank_id()) == bank_id)
        .then(|| solana_ledger::blockstore_processor::TransactionWithAccountsBank::from_bank(&bank))
}

/// What became of a bank that is no longer in BankForks under its slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingBankVerdict {
    /// Still there: the caller raced a re-insertion and should look again.
    Present,
    /// Replaced at its slot, or pruned off the rooted chain: its writes are not the chain's.
    Abandoned,
    /// On the root's chain, pruned below the new root: its writes stand.
    Rooted,
    /// Older than the previous root; this view cannot tell which.
    Unknown,
}

/// Classifies a missing bank at `slot` against the current root. `root_chain_contains` says
/// whether `slot` is one of the root bank's ancestors, which reach back to the previous root
/// (`previous_root`, the lowest of them): exactly the banks the last `set_root` pruned.
fn classify_missing_bank(
    slot: Slot,
    root_slot: Slot,
    root_chain_contains: bool,
    previous_root: Option<Slot>,
) -> MissingBankVerdict {
    if slot > root_slot {
        // Above the root every live bank is still in BankForks.
        MissingBankVerdict::Abandoned
    } else if root_chain_contains {
        MissingBankVerdict::Rooted
    } else if previous_root.is_some_and(|previous| slot > previous) {
        // A bank on another fork can disappear while its notifications are still queued.
        MissingBankVerdict::Abandoned
    } else {
        MissingBankVerdict::Unknown
    }
}

fn missing_bank_verdict(slot: Slot, bank_id: u64) -> MissingBankVerdict {
    let Some(context) = tx_api_context() else {
        return MissingBankVerdict::Unknown;
    };
    let Ok(bank_forks) = context.bank_forks.read() else {
        return MissingBankVerdict::Unknown;
    };
    if let Some(bank) = bank_forks.get(slot) {
        return if u64::from(bank.bank_id()) == bank_id {
            MissingBankVerdict::Present
        } else {
            MissingBankVerdict::Abandoned
        };
    }
    let root = bank_forks.root_bank();
    classify_missing_bank(
        slot,
        root.slot(),
        root.ancestors.contains_key(&slot),
        root.ancestors.min_slot(),
    )
}

/// Initialize once during validator startup, before servicing external calls.
pub fn init_tx_submit_api(
    bam_enabled: Arc<AtomicU8>,
    alpenglow_slot_clock: SharedAlpenglowSlotClock,
    poh_recorder: Arc<RwLock<PohRecorder>>,
    bank_forks: Arc<RwLock<BankForks>>,
    transaction_recorder: TransactionRecorder,
    bundle_account_locker: BundleAccountLocker,
    cluster_info: Arc<ClusterInfo>,
    transaction_status_sender: Option<TransactionStatusSender>,
    priority_fee_keypair: Option<Arc<Keypair>>,
) {
    log::info!(
        "tx-submit API initialized for identity {} transaction_status_sender={}",
        cluster_info.id(),
        transaction_status_sender.is_some()
    );

    let mut context = CONTEXT
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if context.is_none() {
        let shared_leader_state = poh_recorder
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .shared_leader_state();
        *context = Some(Arc::new(TxApiContext {
            priority_fee_keypair,
            bam_enabled,
            alpenglow_slot_clock,
            poh_recorder,
            shared_leader_state,
            bank_forks,
            transaction_recorder,
            bundle_account_locker,
            cluster_info,
            transaction_status_sender,
            last_submit: AtomicOptionInstant::none(),
            record_stats: Mutex::new(RecordChannelStats::default()),
            alpenglow_handoff: Mutex::new(AlpenglowHandoff::default()),
        }));
    }
}

/// Release the global submission context at validator shutdown. Calls already in flight
/// keep their own `Arc` and finish normally; later calls report `NotInitialized`.
pub fn shutdown_tx_submit_api() {
    CONTEXT
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
}

fn tx_api_context() -> Option<Arc<TxApiContext>> {
    CONTEXT
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

/// Install the builtin service's rollback hook on this submission context. No wire API changes.
pub fn set_alpenglow_handoff_notifier(notifier: Arc<dyn Fn(Slot) + Send + Sync>) {
    if let Some(context) = tx_api_context() {
        context
            .alpenglow_handoff
            .lock()
            .unwrap()
            .set_notifier(notifier);
    }
}

/// Replay calls this after old leader banks have stopped and been purged, before Votor starts.
/// Match the actual bank forks so another in-process test validator cannot reset this service.
pub(crate) fn notify_alpenglow_handoff(bank_forks: &RwLock<BankForks>, genesis_slot: Slot) {
    if let Some(context) = tx_api_context()
        && std::ptr::eq(context.bank_forks.as_ref(), bank_forks)
    {
        context
            .alpenglow_handoff
            .lock()
            .unwrap()
            .notify(genesis_slot);
    }
}

/// Build the in-process transaction API used by the statically linked vault
/// service. Returns `None` if the context has not been initialized yet.
pub fn validator_tx_api() -> Option<ValidatorTxApi> {
    tx_api_context().map(|_| ValidatorTxApi {
        get_bank_context,
        missing_bank_verdict,
        submit_transaction_when_leader,
        submit_transaction_when_leader_detailed,
        prepare_transaction,
        submit_prepared_when_leader,
        get_leader_blockhash,
        get_leader_slots,
        get_validator_identity,
        simulate_transaction_when_leader,
        get_last_mev_profit,
        get_last_mev_profit_sequence,
        get_working_bank_accounts,
        get_completed_bank_accounts,
        bundle_lock_release_watch,
        cost_refund_wakes_enabled,
        bundle_lock_blockers_held,
        bank_lock_release_watch,
        bank_lock_blockers_held,
    })
}

fn bank_lock_release_watch() -> Option<&'static AccountLockReleases> {
    tx_api_context().map(|_| &ACCOUNT_LOCK_RELEASES)
}

fn bank_lock_blockers_held(bank_id: u64, blockers: &[BundleLockBlocker]) -> Option<Vec<bool>> {
    let context = tx_api_context()?;
    if !context.cost_refund_wakes_enabled() {
        return None;
    }
    let state = context.shared_leader_state.load();
    let bank = state.working_bank()?;
    working_bank_lock_blockers_held(bank, bank_id, blockers)
}

/// [`bank_lock_blockers_held`] against a given working bank.
fn working_bank_lock_blockers_held(
    bank: &Bank,
    refused_bank_id: u64,
    blockers: &[BundleLockBlocker],
) -> Option<Vec<bool>> {
    if blockers.is_empty() {
        return Some(Vec::new());
    }
    if u64::from(bank.bank_id()) != refused_bank_id {
        return Some(vec![false; blockers.len()]);
    }
    bank.rc.accounts.try_account_locks_held(
        blockers
            .iter()
            .map(|blocker| (&blocker.pubkey, blocker.writable)),
    )
}

fn cost_refund_wakes_enabled() -> bool {
    tx_api_context().is_some_and(|context| context.cost_refund_wakes_enabled())
}

fn bundle_lock_release_watch() -> Option<BundleLockReleaseWatch> {
    tx_api_context().map(|context| context.bundle_account_locker.release_watch())
}

fn bundle_lock_blockers_held(blockers: &[BundleLockBlocker]) -> Vec<bool> {
    let Some(context) = tx_api_context() else {
        return vec![false; blockers.len()];
    };
    let locks = context.bundle_account_locker.account_locks();
    blockers
        .iter()
        .map(|blocker| locks.conflicts(&blocker.pubkey, blocker.writable))
        .collect()
}

pub extern "C" fn get_last_mev_profit() -> i64 {
    LAST_MEV_PROFIT_LAMPORTS.load(Ordering::Relaxed)
}

pub extern "C" fn get_last_mev_profit_sequence() -> u64 {
    LAST_MEV_PROFIT_SEQUENCE.load(Ordering::Acquire)
}

fn leader_simulate_error_response(
    status: SubmitTransactionStatus,
    slot: Slot,
    err: impl Into<String>,
) -> LeaderSimulateTransactionResult {
    LeaderSimulateTransactionResult::new(status, slot, Some(err.into()))
}

/// Decode canonical Solana wire bytes carried in the vault API's opaque `tx` field.
/// Use the bank's transaction-view verifier while retaining the SDK transaction
/// representation used by the submission and standing-order APIs.
fn verify_versioned_transaction(
    bank: &Bank,
    transaction: &VersionedTransaction,
) -> Result<SanitizedTransaction, TransactionError> {
    let bytes = wincode::serialize(transaction).map_err(|_| TransactionError::SanitizeFailure)?;
    let view =
        agave_transaction_view::transaction_view::UnsanitizedTransactionView::try_new_unsanitized(
            bytes::Bytes::from(bytes),
        )
        .map_err(|_| TransactionError::SanitizeFailure)?;
    bank.verify_transaction(view, TransactionVerificationMode::FullVerification)
        .map(|verified| verified.as_sanitized_transaction().into_owned())
}

fn sanitize_transaction(
    bank: &Bank,
    transaction: VersionedTransaction,
) -> Result<RuntimeTransaction<SanitizedTransaction>, TransactionError> {
    let mut transaction = RuntimeTransaction::<SanitizedTransaction>::try_create(
        transaction,
        solana_transaction::sanitized::MessageHash::Compute,
        None,
        bank,
        bank.get_reserved_account_keys(),
    )?;
    // Match Bank::verify_transaction and the stock ingress paths on this release.
    if !bank.feature_set.snapshot().loaderv3_programdata_size_floor {
        transaction.load_implicit_read_locks();
    }
    Ok(transaction)
}

fn submission_account_locks<'a>(
    bank: &Bank,
    transaction: &'a RuntimeTransaction<SanitizedTransaction>,
) -> Result<TransactionAccountLocks<'a>, TransactionError> {
    // The account limit applies only to explicit keys. Implicit locks still participate
    // in bundle prechecks, conflict diagnostics and standing-copy release wakeups.
    let mut locks = transaction.get_account_locks(
        bank.get_transaction_account_lock_limits()
            .for_version(transaction.version())?,
    )?;
    locks.readonly.extend(transaction.implicit_read_locks());
    Ok(locks)
}

/// Legacy and v0 retain their packet-size limit, while v1 uses its larger SIMD-0385 limit.
fn deserialize_wire_transaction(tx_bytes: &[u8]) -> Result<VersionedTransaction, String> {
    if tx_bytes.len() > solana_message::v1::MAX_TRANSACTION_SIZE {
        return Err(format!(
            "transaction is too large: {} bytes (max: {})",
            tx_bytes.len(),
            solana_message::v1::MAX_TRANSACTION_SIZE,
        ));
    }

    let transaction: VersionedTransaction = wincode::deserialize(tx_bytes)
        .map_err(|err| format!("failed to deserialize transaction: {err}"))?;
    let max_transaction_size = match transaction.version() {
        TransactionVersion::Number(1) => solana_message::v1::MAX_TRANSACTION_SIZE,
        TransactionVersion::Legacy(_) | TransactionVersion::Number(0) => PACKET_DATA_SIZE,
        TransactionVersion::Number(version) => {
            return Err(format!("unsupported transaction version: {version}"));
        }
    };
    if tx_bytes.len() > max_transaction_size {
        return Err(format!(
            "transaction is too large: {} bytes (max: {max_transaction_size})",
            tx_bytes.len(),
        ));
    }

    Ok(transaction)
}

fn simulate_transaction_when_leader_inner(
    tx_bytes: &[u8],
    sig_verify: bool,
    replace_recent_blockhash: bool,
    record_full_logs: bool,
    post_accounts: &[Pubkey],
    simulation_program_cache: &mut SimulationProgramCache,
) -> LeaderSimulateTransactionResult {
    let total_start = Instant::now();
    let Some(context) = tx_api_context() else {
        return leader_simulate_error_response(
            SubmitTransactionStatus::NotInitialized,
            0,
            "tx-submit API not initialized",
        );
    };
    let context = context.as_ref();

    let bank_select_start = Instant::now();
    let Some(SimulationBank { bank, is_leader }) = simulation_bank(context) else {
        if let Ok(poh) = context.poh_recorder.read() {
            log_leader_state(
                context,
                &poh,
                "simulate_transaction_when_leader no simulation bank",
            );
        }
        return leader_simulate_error_response(
            SubmitTransactionStatus::NotLeader,
            0,
            "no simulation bank",
        );
    };
    let slot = bank.slot();
    let bank_select_us = bank_select_start.elapsed().as_micros();

    let deserialize_start = Instant::now();
    let mut versioned_tx = match deserialize_wire_transaction(tx_bytes) {
        Ok(tx) => tx,
        Err(err) => {
            return leader_simulate_error_response(
                SubmitTransactionStatus::DeserializationFailed,
                slot,
                err,
            );
        }
    };
    let deserialize_us = deserialize_start.elapsed().as_micros();

    if replace_recent_blockhash {
        let recent_blockhash = bank.last_blockhash();
        versioned_tx.message.set_recent_blockhash(recent_blockhash);
    }

    let blockhash_start = Instant::now();
    let blockhash_valid = bank.is_blockhash_valid(versioned_tx.message.recent_blockhash());
    let blockhash_us = blockhash_start.elapsed().as_micros();
    if !blockhash_valid {
        return leader_simulate_error_response(
            SubmitTransactionStatus::DeserializationFailed,
            slot,
            format!(
                "blockhash is not valid: {}",
                versioned_tx.message.recent_blockhash()
            ),
        );
    }

    let mut sigverify_us = 0;
    if sig_verify {
        let sigverify_start = Instant::now();
        if let Err(err) = verify_versioned_transaction(bank.as_ref(), &versioned_tx) {
            return leader_simulate_error_response(
                SubmitTransactionStatus::ExecutionFailed,
                slot,
                format!("signature verification failed: {err:?}"),
            );
        }
        sigverify_us = sigverify_start.elapsed().as_micros();
    }

    let sanitize_start = Instant::now();
    let sanitized_tx = match sanitize_transaction(bank.as_ref(), versioned_tx) {
        Ok(tx) => tx,
        Err(err) => {
            return leader_simulate_error_response(
                SubmitTransactionStatus::DeserializationFailed,
                slot,
                format!("failed to sanitize transaction: {err:?}"),
            );
        }
    };
    let sanitize_us = sanitize_start.elapsed().as_micros();

    if bank.vote_only_bank() && !sanitized_tx.is_simple_vote_transaction() {
        return leader_simulate_error_response(
            SubmitTransactionStatus::NotLeader,
            slot,
            "leader bank is vote-only",
        );
    }

    let simulate_start = Instant::now();
    let cache_hits_before = simulation_program_cache.hit_count();
    let cache_misses_before = simulation_program_cache.miss_count();
    // Requested post-account images ride the full (pre/post-account) simulation path; the lean
    // path has no account capture. Logs are still governed by the result mode.
    let mut post_account_images = Vec::new();
    let (result, units_consumed, loaded_accounts_data_size, fee, logs, failure_provenance, timings) =
        if record_full_logs || !post_accounts.is_empty() {
            let no_requested_accounts = vec![Vec::new()];
            let requested_post_accounts = vec![post_accounts.to_vec()];
            let simulation = bank
                .simulate_transactions_unchecked_with_pre_accounts_and_simulation_program_cache(
                    slice::from_ref(&sanitized_tx),
                    &no_requested_accounts,
                    &requested_post_accounts,
                    log_messages_bytes_limit(),
                    simulation_program_cache,
                )
                .pop()
                .map(|(_pre_accounts, simulation, simulated_post_accounts)| {
                    post_account_images = simulated_post_accounts;
                    simulation
                })
                .unwrap_or_else(|| {
                    log::warn!("tx-submit simulate returned no result for one transaction");
                    TransactionSimulationResult::new_error(
                        TransactionError::InvalidProgramForExecution,
                    )
                });
            (
                simulation.result,
                simulation.units_consumed,
                simulation.loaded_accounts_data_size,
                simulation.fee,
                if record_full_logs {
                    simulation.logs
                } else {
                    Vec::new()
                },
                None,
                None,
            )
        } else {
            let simulation = bank
                .simulate_transaction_unchecked_lean_with_simulation_program_cache(
                    &sanitized_tx,
                    simulation_program_cache,
                );
            let provenance = simulation.failure_provenance.map(
                |BankSimulationFailureProvenance {
                     instruction_index,
                     custom_error,
                     failed_program_id,
                     profit_guard_program_id,
                 }| LeaderSimulationFailureProvenance {
                    instruction_index,
                    custom_error,
                    failed_program_id,
                    profit_guard_program_id,
                },
            );
            (
                simulation.result,
                simulation.units_consumed,
                simulation.loaded_accounts_data_size,
                simulation.fee,
                Vec::new(),
                provenance,
                Some(simulation.timings),
            )
        };
    let simulate_unchecked_us = simulate_start.elapsed().as_micros();
    let LeanSimulationTimings {
        account_snapshot_us,
        prepare_batch_us,
        check_us,
        validate_fees_us,
        load_us,
        execute_us,
        filter_executable_us,
        program_cache_us,
        collect_balances_us,
        collect_logs_us,
        process_message_us,
        result_us,
    } = timings.unwrap_or_default();
    let timing_summary = format!(
        "tx-submit simulate timing mode={} total_us={} bank_select_us={} deserialize_us={} \
         blockhash_us={} sigverify_us={} sanitize_us={} simulate_unchecked_us={} \
         account_snapshot_us={} prepare_batch_us={} check_us={} validate_fees_us={} load_us={} \
         execute_us={} filter_executable_us={} program_cache_us={} collect_balances_us={} \
         collect_logs_us={} process_message_us={} result_us={} preloaded_accounts=true \
         program_cache_hits={} program_cache_misses={} program_cache_entries={} \
         program_cache_evictions={} slot={} is_leader={}",
        if record_full_logs {
            "full_logs"
        } else {
            "classification"
        },
        total_start.elapsed().as_micros(),
        bank_select_us,
        deserialize_us,
        blockhash_us,
        sigverify_us,
        sanitize_us,
        simulate_unchecked_us,
        account_snapshot_us,
        prepare_batch_us,
        check_us,
        validate_fees_us,
        load_us,
        execute_us,
        filter_executable_us,
        program_cache_us,
        collect_balances_us,
        collect_logs_us,
        process_message_us,
        result_us,
        simulation_program_cache
            .hit_count()
            .saturating_sub(cache_hits_before),
        simulation_program_cache
            .miss_count()
            .saturating_sub(cache_misses_before),
        simulation_program_cache.len(),
        simulation_program_cache.eviction_count(),
        slot,
        is_leader,
    );

    LeaderSimulateTransactionResult {
        status: SubmitTransactionStatus::Success,
        slot,
        is_leader,
        units_consumed,
        loaded_accounts_data_size,
        fee,
        err: result.as_ref().err().map(|err| format!("{err:?}")),
        logs,
        failure_provenance,
        post_accounts: post_account_images,
        timing_summary: Some(timing_summary),
    }
}

/// Simulates a transaction directly on the caller-owned simulation worker.
pub fn simulate_transaction_when_leader(
    session: &mut ValidatorSimulationSession,
    tx_bytes: Vec<u8>,
    sig_verify: bool,
    replace_recent_blockhash: bool,
    record_full_logs: bool,
    post_accounts: Vec<Pubkey>,
) -> LeaderSimulateTransactionResult {
    if tx_api_context().is_none() {
        return leader_simulate_error_response(
            SubmitTransactionStatus::NotInitialized,
            0,
            "tx-submit API not initialized",
        );
    }
    if sig_verify && replace_recent_blockhash {
        return leader_simulate_error_response(
            SubmitTransactionStatus::InvalidArgument,
            0,
            "sig_verify may not be used with replace_recent_blockhash",
        );
    }

    let request_id = next_simulate_request_id();

    let deadline = simulate_deadline();
    let started = Instant::now();
    let response = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        simulate_transaction_when_leader_inner(
            &tx_bytes,
            sig_verify,
            replace_recent_blockhash,
            record_full_logs,
            &post_accounts,
            &mut session.program_cache,
        )
    }))
    .unwrap_or_else(|_| {
        log::error!("tx-submit simulate panicked for request {request_id}");
        leader_simulate_error_response(
            SubmitTransactionStatus::ExecutionFailed,
            0,
            "simulation panicked",
        )
    });
    let elapsed = started.elapsed();

    // A synchronous direct call cannot preempt SVM execution without
    // reintroducing another worker hop. Preserve server deadline
    // classification once execution returns; the IPC caller independently
    // bounds how long it waits.
    if elapsed > deadline {
        log::warn!(
            "tx-submit simulate request {request_id} exceeded server deadline {deadline:?}; \
             elapsed={elapsed:?}"
        );
        leader_simulate_error_response(
            SubmitTransactionStatus::AccountInUse,
            0,
            "simulation exceeded server deadline",
        )
    } else {
        response
    }
}

/// # Safety
///
/// `tx_ptr` must point to a buffer of `tx_len` bytes containing a serialized
/// Solana transaction. The buffer is not retained after the call returns.
/// # Safety
///
/// `tx_ptr` must be null or point to `tx_len` readable bytes for the duration of the call.
pub unsafe extern "C" fn submit_transaction_when_leader(
    tx_ptr: *const u8,
    tx_len: usize,
    enqueue: bool,
    simulate: bool,
    threshold_bps: u16,
) -> SubmitTransactionResult {
    log::info!(
        "tx-submit received len={} mode={} simulate={} threshold_bps={}",
        tx_len,
        if enqueue { "enqueue" } else { "immediate" },
        simulate,
        threshold_bps
    );

    // Validate pointer before creating slice to avoid undefined behavior
    if tx_ptr.is_null() {
        return SubmitTransactionResult::new(SubmitTransactionStatus::InvalidArgument);
    }

    // Safety: caller promises this buffer is valid for `tx_len` bytes.
    // We've verified tx_ptr is non-null above.
    let tx_bytes = unsafe { std::slice::from_raw_parts(tx_ptr, tx_len) };
    if enqueue {
        let sender = spawn_enqueue_worker();
        // clone tx bytes to move into worker
        let send_result = sender.send(EnqueueRequest {
            tx_bytes: tx_bytes.to_vec(),
            simulate,
            threshold_bps,
        });

        match send_result {
            Ok(_) => SubmitTransactionResult {
                status: SubmitTransactionStatus::Enqueued,
            },
            Err(e) => {
                log::error!("tx-submit enqueue failed: {e}");
                SubmitTransactionResult {
                    status: SubmitTransactionStatus::EnqueueFailed,
                }
            }
        }
    } else {
        log::info!("tx-submit entering process_tx_internal");
        let res = process_tx_bytes(tx_bytes, simulate, threshold_bps);
        log::info!("tx-submit immediate result: {:?}", res.status);
        res
    }
}

fn process_tx_bytes(
    tx_bytes: &[u8],
    simulate: bool,
    threshold_bps: u16,
) -> SubmitTransactionResult {
    let outcome = process_tx_internal(
        Some(tx_bytes),
        None,
        false,
        simulate,
        threshold_bps,
        None,
        None,
        InternalOptions::standard(),
    );
    outcome.result
}

/// Deserialize a transaction and verify it on the root bank (signatures and the rest of
/// `TransactionVerificationMode::FullVerification`), for repeated submission through
/// [`submit_prepared_when_leader`]. Runs off the hot path, when a standing entry registers.
pub fn prepare_transaction(tx_bytes: &[u8]) -> Result<Arc<PreparedTransaction>, String> {
    let context = tx_api_context().ok_or_else(|| "tx-submit api not initialized".to_string())?;
    let transaction = deserialize_wire_transaction(tx_bytes)?;
    let (root_bank, working_bank) = {
        let bank_forks = context
            .bank_forks
            .read()
            .map_err(|_| "bank forks lock poisoned".to_string())?;
        (bank_forks.root_bank(), bank_forks.working_bank())
    };
    let sanitized = verify_versioned_transaction(root_bank.as_ref(), &transaction)
        .map_err(|err| format!("verification failed: {err:?}"))?;
    if has_short_precompile_data(&sanitized) {
        return Err("truncated precompile instruction".to_string());
    }
    let message = sanitized.message();
    let account_keys = message.account_keys();
    let instructions = message
        .instructions()
        .iter()
        .map(|instruction| PreparedInstruction {
            program_id: account_keys
                .get(usize::from(instruction.program_id_index))
                .copied()
                .unwrap_or_default(),
            accounts: instruction
                .accounts
                .iter()
                .filter_map(|index| account_keys.get(usize::from(*index)).copied())
                .collect(),
        })
        .collect();
    let token_accounts = account_keys
        .iter()
        .enumerate()
        .filter(|(index, _)| message.is_writable(*index))
        .filter_map(|(_, pubkey)| {
            let account = working_bank.get_account(pubkey)?;
            let (mint, owner, amount) = token_account_mint_owner_and_amount(&account)?;
            Some(PreparedTokenAccount {
                pubkey: *pubkey,
                mint,
                owner,
                amount,
            })
        })
        .collect();
    let fee_payer = account_keys.get(0).copied().unwrap_or_default();
    Ok(Arc::new(PreparedTransaction {
        transaction,
        fee_payer,
        instructions,
        token_accounts,
    }))
}

/// Submit a [`PreparedTransaction`]: the detailed path without deserialization or signature
/// verification, with [`SubmitOptions`], reporting where its time went.
pub fn submit_prepared_when_leader(
    prepared: &PreparedTransaction,
    options: SubmitOptions,
) -> (LeaderSubmitTransactionResult, SubmitTiming) {
    let received = Instant::now();
    let mut timing = SubmitTiming::default();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        process_tx_internal(
            None,
            Some(&prepared.transaction),
            true,
            false,
            options.threshold_bps,
            options.lock_wait,
            None,
            InternalOptions {
                pay_profit_as_priority_fee: options.pay_profit_as_priority_fee,
                priority: options.priority,
                until_slot: options.until_slot,
                not_before_slot: options.not_before_slot,
                quiet: options.quiet,
                lock_spin: options.lock_spin,
                bundle_conflict_fails_fast: options.bundle_conflict_fails_fast,
                received,
                timing: Some(&mut timing),
            },
        )
    }))
    .unwrap_or_else(|_| {
        log::error!("tx-submit prepared submission panicked");
        ProcessTxOutcome::new(SubmitTransactionStatus::ExecutionFailed)
            .with_err("submission panicked")
    });
    timing.total_us = micros_since(received);
    let result = outcome.into_result();
    (result, timing)
}

/// Process one submission synchronously on the caller's thread and report its terminal
/// outcome. This is the in-process vault service's entry point: it owns the worker pool that
/// keeps the IPC receiver responsive, and it streams every outcome back to the client, so the
/// enqueue mode of [`submit_transaction_when_leader`] (which drops the result) is not used.
pub fn submit_transaction_when_leader_detailed(
    tx_bytes: Vec<u8>,
    simulate: bool,
    cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    options: SubmitOptions,
) -> LeaderSubmitTransactionResult {
    let SubmitOptions {
        threshold_bps,
        lock_wait,
        priority,
        until_slot,
        bundle_conflict_fails_fast,
        pay_profit_as_priority_fee,
        quiet,
        lock_spin,
        not_before_slot,
    } = options;
    if tx_bytes.is_empty() {
        return ProcessTxOutcome::new(SubmitTransactionStatus::DeserializationFailed)
            .with_err("empty transaction")
            .into_result();
    }
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        process_tx_internal(
            Some(&tx_bytes),
            None,
            false,
            simulate,
            threshold_bps,
            lock_wait,
            cancel.as_deref(),
            InternalOptions {
                priority,
                pay_profit_as_priority_fee,
                until_slot,
                bundle_conflict_fails_fast,
                quiet,
                lock_spin,
                not_before_slot,
                ..InternalOptions::standard()
            },
        )
    }))
    .unwrap_or_else(|_| {
        log::error!("tx-submit detailed submission panicked");
        ProcessTxOutcome::new(SubmitTransactionStatus::ExecutionFailed)
            .with_err("submission panicked")
    });
    let result = outcome.into_result();
    result
}

fn build_account_in_use_conflicts(
    bank: &Bank,
    tx_account_locks: &TransactionAccountLocks,
) -> Option<String> {
    let conflicts = bank.get_account_lock_conflicts(tx_account_locks);
    if conflicts.is_empty() {
        return None;
    }

    let mut details = String::new();
    for (idx, conflict) in conflicts.iter().take(16).enumerate() {
        if idx > 0 {
            details.push_str(", ");
        }
        details.push_str(&format!(
            "{}(writable={} read_locked={} write_locked={})",
            conflict.pubkey, conflict.writable, conflict.locked_read, conflict.locked_write
        ));
    }
    if conflicts.len() > 16 {
        details.push_str(", ...");
    }
    Some(details)
}

/// Check whether the blocking account can be released without a watched write.
fn lock_conflict_may_release_untouched(
    context: &TxApiContext,
    bank: &Bank,
    tx_account_locks: &TransactionAccountLocks,
) -> bool {
    let conflicts = bank.get_account_lock_conflicts(tx_account_locks);
    untouched_given_bank_conflicts(context, &conflicts, tx_account_locks)
}

/// An `AccountInUse` that ended on the leader bank's account locks: the untouched-conflict rule
/// ([`lock_conflict_may_release_untouched`]) and the accounts the bank's locks held, from one
/// read of them.
struct BankLockRefusal {
    untouched: bool,
    blockers: Option<Vec<BundleLockBlocker>>,
}

/// Read the bank's lock conflicts once after a refusal on them (the batch must have been
/// dropped first, like the conflict log). The blockers may be empty when the holder released
/// between the attempt and this read; a standing copy then goes again at once. Under live BAM
/// ownership `blockers` is omitted so no bank-lock release wake is armed, while the legacy
/// `untouched` conflict check stays intact.
fn bank_lock_refusal(
    context: &TxApiContext,
    bank: &Bank,
    tx_account_locks: &TransactionAccountLocks,
) -> BankLockRefusal {
    let conflicts = bank.get_account_lock_conflicts(tx_account_locks);
    let blockers = context.cost_refund_wakes_enabled().then(|| {
        conflicts
            .iter()
            .map(|conflict| BundleLockBlocker {
                pubkey: conflict.pubkey,
                writable: conflict.writable,
            })
            .collect()
    });
    BankLockRefusal {
        untouched: untouched_given_bank_conflicts(context, &conflicts, tx_account_locks),
        blockers,
    }
}

fn untouched_given_bank_conflicts(
    context: &TxApiContext,
    conflicts: &[AccountLockConflict],
    tx_account_locks: &TransactionAccountLocks,
) -> bool {
    if conflicts.iter().any(|conflict| !conflict.writable) {
        return true;
    }
    let bundle_locks = context.bundle_account_locker.account_locks();
    tx_account_locks.writable.iter().any(|pubkey| {
        bundle_locks.write_locks().contains_key(*pubkey)
            || bundle_locks.read_locks().contains_key(*pubkey)
    }) || tx_account_locks
        .readonly
        .iter()
        .any(|pubkey| bundle_locks.write_locks().contains_key(*pubkey))
}

fn build_bundle_lock_conflicts(
    tx_account_locks: &TransactionAccountLocks,
    bundle_locks: &BundleAccountLocks,
) -> Option<String> {
    let mut details = String::new();
    let mut count = 0usize;

    for pubkey in tx_account_locks.writable.iter() {
        let read_locked = bundle_locks.read_locks().contains_key(*pubkey);
        let write_locked = bundle_locks.write_locks().contains_key(*pubkey);
        if read_locked || write_locked {
            if count > 0 {
                details.push_str(", ");
            }
            details.push_str(&format!(
                "{pubkey}(writable=true read_locked={read_locked} write_locked={write_locked})"
            ));
            count += 1;
            if count >= 16 {
                break;
            }
        }
    }

    if count < 16 {
        for pubkey in tx_account_locks.readonly.iter() {
            let write_locked = bundle_locks.write_locks().contains_key(*pubkey);
            if write_locked {
                if count > 0 {
                    details.push_str(", ");
                }
                details.push_str(&format!(
                    "{pubkey}(writable=false read_locked=false write_locked=true)"
                ));
                count += 1;
                if count >= 16 {
                    break;
                }
            }
        }
    }

    if count == 0 {
        return None;
    }

    if count >= 16 && (tx_account_locks.writable.len() + tx_account_locks.readonly.len()) > count {
        details.push_str(", ...");
    }

    Some(details)
}

fn account_in_use_retry_done(retry_elapsed: Duration, cfg: RetryConfig) -> bool {
    cfg.max.is_zero() || retry_elapsed >= cfg.max
}

/// Every account of a transaction the bundle locks keep it from locking, writable ones first
/// (the full set behind [`find_bundle_lock_conflict`]'s first one).
fn bundle_lock_blockers(
    tx_account_locks: &TransactionAccountLocks,
    bundle_locks: &BundleAccountLocks,
) -> Vec<BundleLockBlocker> {
    let accesses = tx_account_locks
        .writable
        .iter()
        .map(|pubkey| (*pubkey, true))
        .chain(
            tx_account_locks
                .readonly
                .iter()
                .map(|pubkey| (*pubkey, false)),
        );
    accesses
        .filter(|(pubkey, writable)| bundle_locks.conflicts(pubkey, *writable))
        .map(|(pubkey, writable)| BundleLockBlocker {
            pubkey: *pubkey,
            writable,
        })
        .collect()
}

fn find_bundle_lock_conflict(
    tx_account_locks: &TransactionAccountLocks,
    bundle_locks: &BundleAccountLocks,
) -> Option<(&'static str, String)> {
    tx_account_locks
        .writable
        .iter()
        .find(|write_account| {
            bundle_locks.read_locks().contains_key(**write_account)
                || bundle_locks.write_locks().contains_key(**write_account)
        })
        .map(|account| ("write", account.to_string()))
        .or_else(|| {
            tx_account_locks
                .readonly
                .iter()
                .find(|read_account| bundle_locks.write_locks().contains_key(**read_account))
                .map(|account| ("read", account.to_string()))
        })
}

/// One fixed-size entry reservation across recorder retries on the original bank.
struct VaultRecordReservation<'a> {
    bank: &'a Bank,
    reserved: bool,
}

impl VaultRecordReservation<'_> {
    fn record(
        &mut self,
        recorder: &TransactionRecorder,
        transactions: &[impl TransactionWithMeta],
    ) -> Result<RecordTransactionsSummary, EntryBytesReserveError> {
        let transactions: Vec<_> = transactions
            .iter()
            .map(|tx| tx.to_versioned_transaction())
            .collect();
        if !self.reserved {
            let serialized_size: u64 = transactions
                .iter()
                .map(|tx| {
                    wincode::serialized_size(tx)
                        .expect("versioned transaction serialization should succeed")
                })
                .sum();
            self.bank
                .entry_bytes_budget()
                .reserve(SERIALIZED_ENTRIES_OVERHEAD + serialized_size)?;
            // Like BankingStage, entry bytes are charged before recording. Keep the same
            // reservation if this submission has to retry the recorder on this bank.
            self.reserved = true;
        }
        // Ordinary ingress would split a pair on sad handover.
        let reschedule = transactions.len() == 1;
        Ok(recorder.record_transactions(self.bank.bank_id(), transactions, reschedule))
    }
}

fn process_tx_internal(
    tx_bytes: Option<&[u8]>,
    parsed_tx: Option<&VersionedTransaction>,
    skip_sigverify: bool,
    simulate: bool,
    threshold_bps: u16,
    lock_wait: Option<Duration>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    internal: InternalOptions<'_>,
) -> ProcessTxOutcome {
    let Some(context) = tx_api_context() else {
        return ProcessTxOutcome::new(SubmitTransactionStatus::NotInitialized);
    };
    process_tx_with_context(
        &context,
        tx_bytes,
        parsed_tx,
        skip_sigverify,
        simulate,
        threshold_bps,
        lock_wait,
        cancel,
        internal,
    )
}

fn process_tx_with_context(
    context: &TxApiContext,
    tx_bytes: Option<&[u8]>,
    parsed_tx: Option<&VersionedTransaction>,
    skip_sigverify: bool,
    simulate: bool,
    threshold_bps: u16,
    lock_wait: Option<Duration>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    internal: InternalOptions<'_>,
) -> ProcessTxOutcome {
    let InternalOptions {
        pay_profit_as_priority_fee,
        priority,
        until_slot,
        not_before_slot,
        quiet,
        lock_spin,
        bundle_conflict_fails_fast,
        received,
        mut timing,
    } = internal;
    // The per-phase lines on the way to the lock attempt: info normally, trace for a quiet
    // (standing) submission, whose caller logs one summary instead.
    macro_rules! step_log {
        ($($arg:tt)*) => {
            if quiet {
                log::trace!($($arg)*);
            } else {
                log::info!($($arg)*);
            }
        };
    }
    if parsed_tx.is_none() && tx_bytes.map_or(true, |bytes| bytes.is_empty()) {
        return ProcessTxOutcome::new(SubmitTransactionStatus::DeserializationFailed);
    }

    // Set when this submission was parked for the leader bank, until it queues for its payer
    // turn.
    let mut held: Option<HeldSubmission> = None;
    if let Some(target_slot) = not_before_slot {
        if until_slot.is_some_and(|until| target_slot > until) {
            return ProcessTxOutcome::new(SubmitTransactionStatus::NotLeader)
                .with_err("bank-open target past the standing span");
        }
        match wait_for_leader_bank_slot(context, target_slot, BANK_OPEN_MAX_WAIT, cancel) {
            Ok(waited) => step_log!(
                "tx-submit bank_open target_slot={} waited_us={}",
                target_slot,
                waited.as_micros()
            ),
            Err(reason) => {
                step_log!(
                    "tx-submit bank_open refused target_slot={} reason={}",
                    target_slot,
                    reason
                );
                let status = if reason == BANK_OPEN_CANCELLED {
                    SubmitTransactionStatus::Cancelled
                } else {
                    SubmitTransactionStatus::NotLeader
                };
                return ProcessTxOutcome::new(status).with_err(reason);
            }
        }
    }
    // Quick leader check: if there's no working bank, we are not the leader.
    let leader_start = Instant::now();
    let leader_bank_info = context
        .poh_recorder
        .read()
        .ok()
        .and_then(|poh| leader_bank(&poh).map(|b| (b.slot(), b.last_blockhash())));

    if leader_bank_info.is_none() {
        // No leader bank yet. If PoH says our leader window is about to start, park the
        // submission until the bank opens so it executes at the top of our first block
        // instead of being dropped one slot early.
        match hold_for_leader_bank(context, submit_hold_config(), cancel, priority) {
            Ok((held_for, marker)) => {
                log::info!(
                    "tx-submit held_for_leader_us={} leader_check_us={} priority={}",
                    held_for.as_micros(),
                    leader_start.elapsed().as_micros(),
                    priority
                );
                held = Some(marker);
            }
            Err(SubmitHoldRefusal::Cancelled) => {
                log::info!(
                    "tx-submit cancelled while held for leader bank held_us={}",
                    leader_start.elapsed().as_micros()
                );
                return ProcessTxOutcome::new(SubmitTransactionStatus::Cancelled)
                    .with_err(SubmitHoldRefusal::Cancelled.reason());
            }
            Err(refusal) => {
                log::info!(
                    "tx-submit timing leader_check_us={}",
                    leader_start.elapsed().as_micros()
                );
                if let Ok(poh) = context.poh_recorder.read() {
                    log_leader_state(context, &poh, "process_tx_bytes no leader bank");
                }
                log::info!("tx-submit rejected: not leader ({})", refusal.reason());
                return ProcessTxOutcome::new(SubmitTransactionStatus::NotLeader)
                    .with_err(refusal.reason());
            }
        }
    }

    let bank = context
        .poh_recorder
        .read()
        .ok()
        .and_then(|poh| leader_bank(&poh));
    let Some(bank) = bank else {
        log::info!(
            "tx-submit timing leader_check_us={}",
            leader_start.elapsed().as_micros()
        );
        if let Ok(poh) = context.poh_recorder.read() {
            log_leader_state(context, &poh, "process_tx_bytes bank disappeared");
        }
        log::info!("tx-submit rejected: leader working bank disappeared after initial check");
        return ProcessTxOutcome::new(SubmitTransactionStatus::NotLeader);
    };

    if bank.is_complete() || bank.is_frozen() || bank.tick_height() >= bank.max_tick_height() {
        log::info!(
            "tx-submit timing leader_check_us={}",
            leader_start.elapsed().as_micros()
        );
        log::info!(
            "tx-submit rejected: bank closed (slot {} complete={} frozen={} tick_height={} \
             max_tick_height={})",
            bank.slot(),
            bank.is_complete(),
            bank.is_frozen(),
            bank.tick_height(),
            bank.max_tick_height()
        );
        return ProcessTxOutcome::new(SubmitTransactionStatus::NotLeader);
    }

    if until_slot.is_some_and(|until| bank.slot() > until) {
        return ProcessTxOutcome::new(SubmitTransactionStatus::TooCloseToEndOfSlot)
            .with_slot(bank.slot())
            .with_bank_id(u64::from(bank.bank_id()))
            .with_err(submit_deadline_reason(context, &bank, threshold_bps, until_slot).unwrap());
    }
    let threshold_bps = threshold_bps.min(10_000);
    if threshold_bps > 0 || bank.is_alpenglow() {
        if submit_tail_reached(context, &bank, threshold_bps) {
            log::info!(
                "tx-submit timing leader_check_us={}",
                leader_start.elapsed().as_micros()
            );
            let reason = submit_tail_reason(context, &bank, threshold_bps);
            log::info!(
                "tx-submit rejected: too close to end of slot slot={} threshold_bps={} {}",
                bank.slot(),
                threshold_bps,
                reason
            );
            return ProcessTxOutcome::new(SubmitTransactionStatus::TooCloseToEndOfSlot)
                .with_slot(bank.slot())
                .with_bank_id(u64::from(bank.bank_id()))
                .with_err(reason);
        }
    }

    update_record_channel_stats(context, bank.slot(), false);
    step_log!(
        "tx-submit timing leader_check_us={}",
        leader_start.elapsed().as_micros()
    );

    let versioned_tx = if let Some(parsed_tx) = parsed_tx {
        parsed_tx.clone()
    } else {
        let tx_bytes = tx_bytes.unwrap_or_default();
        let deserialize_start = Instant::now();
        let tx = deserialize_wire_transaction(tx_bytes);
        step_log!(
            "tx-submit timing deserialize_us={}",
            deserialize_start.elapsed().as_micros()
        );
        let tx: VersionedTransaction = match tx {
            Ok(tx) => tx,
            Err(_) => {
                return ProcessTxOutcome::new(SubmitTransactionStatus::DeserializationFailed);
            }
        };
        tx
    };

    let blockhash_start = Instant::now();
    let blockhash_valid = bank.is_blockhash_valid(versioned_tx.message.recent_blockhash());
    step_log!(
        "tx-submit timing blockhash_us={}",
        blockhash_start.elapsed().as_micros()
    );
    if !blockhash_valid {
        log::info!(
            "tx-submit rejected: blockhash is not valid (tx={})",
            versioned_tx.message.recent_blockhash(),
        );
        return ProcessTxOutcome::new(SubmitTransactionStatus::DeserializationFailed)
            .with_slot(bank.slot())
            .with_err("blockhash is not valid for the leader bank");
    }

    if !skip_sigverify {
        let sigverify_start = Instant::now();
        let verify_res = verify_versioned_transaction(bank.as_ref(), &versioned_tx);
        step_log!(
            "tx-submit timing sigverify_us={}",
            sigverify_start.elapsed().as_micros()
        );
        let Ok(verified) = verify_res else {
            log::info!("tx-submit rejected: signature verification failed");
            return ProcessTxOutcome::new(SubmitTransactionStatus::ExecutionFailed)
                .with_slot(bank.slot())
                .with_err("signature verification failed");
        };
        // Immediate submissions bypass the TPU precheck. Standing submissions ran it
        // during prepare_transaction on the same signed instruction data.
        if !simulate && has_short_precompile_data(&verified) {
            return ProcessTxOutcome::new(SubmitTransactionStatus::DeserializationFailed)
                .with_slot(bank.slot())
                .with_bank_id(u64::from(bank.bank_id()))
                .with_err("truncated precompile instruction");
        }
    }

    let sanitize_start = Instant::now();
    let sanitized_tx = sanitize_transaction(bank.as_ref(), versioned_tx);
    step_log!(
        "tx-submit timing sanitize_us={}",
        sanitize_start.elapsed().as_micros()
    );
    let mut sanitized_tx = match sanitized_tx {
        Ok(tx) => tx,
        Err(err) => {
            return ProcessTxOutcome::new(SubmitTransactionStatus::DeserializationFailed)
                .with_slot(bank.slot())
                .with_err(format!("failed to sanitize transaction: {err:?}"));
        }
    };
    // Every outcome from here on names the leader bank slot and the transaction it concerns.
    let leader_slot = bank.slot();
    let signature = sanitized_tx
        .signatures()
        .first()
        .map(|signature| signature.to_string());
    let outcome_for = |status: SubmitTransactionStatus| {
        ProcessTxOutcome::new(status)
            .with_slot(leader_slot)
            .with_bank_id(u64::from(bank.bank_id()))
            .with_signature(signature.clone())
    };
    if bank.vote_only_bank() && !sanitized_tx.is_simple_vote_transaction() {
        info!("tx-submit rejected: vote-only bank");
        return outcome_for(SubmitTransactionStatus::NotLeader)
            .with_err("leader bank is vote-only");
    }

    let payment_signer =
        if pay_profit_as_priority_fee && !simulate {
            let Some(signer) = context.priority_fee_keypair.as_deref() else {
                return outcome_for(SubmitTransactionStatus::InvalidArgument)
                    .with_err("Vault priority fee keypair is not configured");
            };
            let message = sanitized_tx.message();
            let payment = signer.pubkey();
            if message.fee_payer() == &payment
                || !message.account_keys().iter().enumerate().any(|(i, key)| {
                    key == &payment && message.is_writable(i) && !message.is_signer(i)
                })
            {
                return outcome_for(SubmitTransactionStatus::InvalidArgument).with_err(
                    "Vault payment wallet must be a separate writable non-signer in the arb",
                );
            }
            priority_fee::include_payment_locks(&bank, &mut sanitized_tx);
            Some(signer)
        } else {
            None
        };

    // Get the transaction's account locks to check for conflicts with bundle locks
    let account_locks_start = Instant::now();
    let tx_account_locks = submission_account_locks(bank.as_ref(), &sanitized_tx);
    step_log!(
        "tx-submit timing account_locks_us={}",
        account_locks_start.elapsed().as_micros()
    );
    let Ok(tx_account_locks) = tx_account_locks else {
        log::info!("tx-submit rejected: failed to get account locks");
        return outcome_for(SubmitTransactionStatus::ExecutionFailed)
            .with_err("failed to get account locks");
    };

    let mut check_error_counters = TransactionErrorMetrics::default();
    let check_transactions_start = Instant::now();
    let (check_results, _) = bank.check_transactions_external(
        std::slice::from_ref(&sanitized_tx),
        &[Ok(())],
        bank.max_processing_age(),
        false,
        &mut check_error_counters,
    );
    step_log!(
        "tx-submit timing check_transactions_us={}",
        check_transactions_start.elapsed().as_micros()
    );
    let check_results: Vec<_> = check_results
        .into_iter()
        .map(|res| res.map(|_| ()).map_err(|e| e))
        .collect();

    // Sample before admission so a refund racing with the refusal/watch installation is
    // not lost. The generation belongs to this bank, never a slot-number-only lookup.
    let refund_generation = bank.read_cost_tracker().unwrap().shared_refund_generation();
    let before_qos_refund = refund_generation.load(Ordering::Acquire);
    let qos_start = Instant::now();
    let (transaction_qos_cost_results, _) = QosService::select_and_accumulate_transaction_costs(
        bank.as_ref(),
        std::slice::from_ref(&sanitized_tx),
        check_results.clone().into_iter(),
    );
    step_log!(
        "tx-submit timing qos_us={}",
        qos_start.elapsed().as_micros()
    );

    let cost_refund_watch = (context.cost_refund_wakes_enabled()
        && matches!(
            transaction_qos_cost_results.first(),
            Some(Err(TransactionError::WouldExceedMaxBlockCostLimit
                | TransactionError::WouldExceedMaxAccountCostLimit))
        ))
    .then(|| CostRefundWatch::new(bank.as_ref(), &sanitized_tx, before_qos_refund));

    // Lines that sit inside the retry loop but are genuinely useful once: info! on the first
    // attempt, trace! on every retry, so a contended submission cannot flood the log.
    macro_rules! loop_log {
        ($first:expr, $($arg:tt)*) => {
            if $first && !quiet {
                log::info!($($arg)*);
            } else {
                log::trace!($($arg)*);
            }
        };
    }

    // The per-call lock wait bounds only the waits for account locks: bundle prelocks, bank
    // locks, and an execution that reports `AccountInUse`. A PoH record-channel error keeps
    // the configured window; it is not a lock conflict, and giving up early there would drop
    // an execution that was about to record.
    let cfg = retry_config();
    let lock_cfg = cfg.capped(lock_wait);
    let log_messages_bytes_limit = log_messages_bytes_limit();
    let retry_start = Instant::now();
    let mut attempts: u64 = 0;
    let mut last_threshold_check = retry_start;
    let maybe_check_threshold = |attempts: u64, last_check: &mut Instant| {
        if threshold_bps == 0 && !bank.is_alpenglow() {
            return Ok(());
        }
        if attempts % TX_SUBMIT_THRESHOLD_CHECK_EVERY != 0 {
            return Ok(());
        }
        let now = Instant::now();
        if now.duration_since(*last_check) < cfg.interval {
            return Ok(());
        }
        *last_check = now;
        if submit_tail_reached(context, &bank, threshold_bps) {
            QosService::remove_or_update_costs(
                std::iter::once(&sanitized_tx),
                transaction_qos_cost_results.iter(),
                None,
                bank.as_ref(),
            );
            return Err(
                outcome_for(SubmitTransactionStatus::TooCloseToEndOfSlot).with_err(format!(
                    "{} during retry",
                    submit_tail_reason(context, &bank, threshold_bps)
                )),
            );
        }
        Ok(())
    };
    // Bounded standing work can wait behind a higher-priority payer. Recheck eagerly even
    // on attempt one and threshold_bps=0; the periodic retry check is insufficient there.
    let standing_deadline_reason = || {
        until_slot.and_then(|_| submit_deadline_reason(context, &bank, threshold_bps, until_slot))
    };
    let reject_standing_deadline = |reason: String| {
        QosService::remove_or_update_costs(
            std::iter::once(&sanitized_tx),
            transaction_qos_cost_results.iter(),
            None,
            bank.as_ref(),
        );
        outcome_for(SubmitTransactionStatus::TooCloseToEndOfSlot).with_err(reason)
    };
    // Back off on every attempt rather than every Nth. Spinning on the bundle account locker
    // re-acquires its mutex thousands of times per retry window and contends with the very
    // bundle stage that has to release the lock before we can make progress; sleeping hands the
    // core back to it. Costs at most one interval of detection delay.
    // A caller-set spin window comes first (`SubmitOptions::lock_spin`): a standing
    // re-execution usually arrives while the transaction that touched it still holds the
    // locks, and the next queued transaction takes them within microseconds of their release.
    let backoff = || {
        if retry_start.elapsed() < lock_spin {
            for _ in 0..LOCK_SPIN_BURST {
                std::hint::spin_loop();
            }
        } else if cfg.interval.is_zero() {
            thread::yield_now();
        } else {
            thread::sleep(cfg.interval);
        }
    };
    // Exactly two info! lines per contended submission: the first conflict, and the outcome.
    // Every other line in the retry loop is trace!, because a 10 ms window used to emit
    // thousands of them and the encoding cost alone dominated the loop.
    let log_account_in_use_conflicts =
        |attempts: u64, retry_elapsed: Duration, retry_done: bool| {
            if (attempts != 1 || quiet) && !retry_done {
                return;
            }
            let phase = if retry_done { "giving up" } else { "first" };
            // Caller must have dropped the batch; we query bank conflicts first,
            // then take bundle locks to avoid holding bank account locks while
            // locking the bundle account locker.
            let bank_conflicts = build_account_in_use_conflicts(bank.as_ref(), &tx_account_locks);
            let bundle_locks = context.bundle_account_locker.account_locks();
            let bundle_conflicts = build_bundle_lock_conflicts(&tx_account_locks, &bundle_locks);
            let mut details = String::new();

            if let Some(conflicts) = bank_conflicts {
                details.push_str(&format!("bank_conflicts=[{conflicts}]"));
            }
            if let Some(conflicts) = bundle_conflicts {
                if !details.is_empty() {
                    details.push(' ');
                }
                details.push_str(&format!("bundle_conflicts=[{conflicts}]"));
            }

            if details.is_empty() {
                log::info!(
                    "tx-submit AccountInUse ({}) attempts={} elapsed_us={} (no conflicts found)",
                    phase,
                    attempts,
                    retry_elapsed.as_micros()
                );
            } else {
                log::info!(
                    "tx-submit AccountInUse ({}) attempts={} elapsed_us={} {}",
                    phase,
                    attempts,
                    retry_elapsed.as_micros(),
                    details
                );
            }
        };

    // Our other submissions with this fee payer take turns with this one (`payer_turn`), and the
    // time spent waiting for the turn is kept out of the lock budget.
    let payer_turn =
        payer_turn(solana_svm_transaction::svm_message::SVMStaticMessage::fee_payer(&sanitized_tx));
    let mut payer_wait = Duration::ZERO;
    let mut record_reservation = VaultRecordReservation {
        bank: &bank,
        reserved: false,
    };
    loop {
        attempts = attempts.saturating_add(1);
        let first_attempt = attempts == 1;
        if !first_attempt {
            log::trace!(
                "tx-submit retry attempt={} elapsed_us={}",
                attempts,
                retry_start.elapsed().as_micros()
            );
        }
        if let Err(outcome) = maybe_check_threshold(attempts, &mut last_threshold_check) {
            return outcome;
        }
        // Wait for our other submissions here rather than failing on our own payer.
        let mut payer_guard = {
            let waiting = Instant::now();
            let guard = payer_turn.acquire(priority, held.take());
            let waited = waiting.elapsed();
            if waited >= PAYER_TURN_WAIT_LOG_MIN {
                step_log!(
                    "tx-submit payer turn wait attempt={} priority={} wait_us={} total_wait_us={}",
                    attempts,
                    priority,
                    waited.as_micros(),
                    payer_wait.saturating_add(waited).as_micros()
                );
            }
            payer_wait = payer_wait.saturating_add(waited);
            Some(guard)
        };
        if let Some(reason) = standing_deadline_reason() {
            return reject_standing_deadline(reason);
        }
        if let Some(timing) = timing.as_deref_mut() {
            timing.lock_attempts = attempts;
            if timing.first_lock_attempt_us.is_none() {
                timing.first_lock_attempt_us = Some(micros_since(received));
            }
        }

        // Hold bundle locks while checking conflicts and preparing the bank batch.
        // This keeps bundle lock state stable across precheck and bank locking.
        let bundle_locks = context.bundle_account_locker.account_locks();
        let bundle_precheck_start = Instant::now();
        let bundle_conflict = find_bundle_lock_conflict(&tx_account_locks, &bundle_locks);
        trace!(
            "tx-submit timing bundle_precheck_us={}",
            bundle_precheck_start.elapsed().as_micros()
        );
        if let Some((access, account)) = bundle_conflict {
            trace!("tx-submit bundle lock conflict: {access} account {account}");
            let retry_elapsed = lock_budget_elapsed(retry_start.elapsed(), payer_wait);
            let retry_done =
                bundle_conflict_fails_fast || account_in_use_retry_done(retry_elapsed, lock_cfg);
            // Read under the guard that refused us, only when we give up: a standing copy waits
            // for exactly these to be released.
            let blockers = if retry_done {
                bundle_lock_blockers(&tx_account_locks, &bundle_locks)
            } else {
                Vec::new()
            };
            drop(bundle_locks);
            if bundle_conflict_fails_fast {
                log_account_in_use_conflicts(attempts, retry_elapsed, true);
                QosService::remove_or_update_costs(
                    std::iter::once(&sanitized_tx),
                    transaction_qos_cost_results.iter(),
                    None,
                    bank.as_ref(),
                );
                return outcome_for(SubmitTransactionStatus::AccountInUse)
                    .with_err("account held by a queued bundle")
                    .with_untouched_lock_conflict(lock_conflict_may_release_untouched(
                        context,
                        bank.as_ref(),
                        &tx_account_locks,
                    ))
                    .with_bundle_lock_blockers(blockers);
            }
            log_account_in_use_conflicts(attempts, retry_elapsed, retry_done);
            if retry_done {
                QosService::remove_or_update_costs(
                    std::iter::once(&sanitized_tx),
                    transaction_qos_cost_results.iter(),
                    None,
                    bank.as_ref(),
                );
                return outcome_for(SubmitTransactionStatus::AccountInUse)
                    .with_err("account in use for the whole retry window")
                    .with_untouched_lock_conflict(lock_conflict_may_release_untouched(
                        context,
                        bank.as_ref(),
                        &tx_account_locks,
                    ))
                    .with_bundle_lock_blockers(blockers);
            }
            drop(payer_guard.take());
            backoff();
            continue;
        }

        // Bundle lock conflicts were checked above, so we can proceed with normal batch preparation.
        loop_log!(
            first_attempt,
            "tx-submit before prepare_sanitized_batch_with_results"
        );
        let prepare_batch_start = Instant::now();
        let batch = bank.prepare_sanitized_batch_with_results(
            std::slice::from_ref(&sanitized_tx),
            transaction_qos_cost_results
                .iter()
                .map(|r| r.as_ref().map(|_| ()).map_err(|e| e.clone())),
        );
        if let Some(timing) = timing.as_deref_mut()
            && timing.first_locked_us.is_none()
            && batch.lock_results().first().is_some_and(Result::is_ok)
        {
            timing.first_locked_us = Some(micros_since(received));
        }
        loop_log!(
            first_attempt,
            "tx-submit timing prepare_batch_us={}",
            prepare_batch_start.elapsed().as_micros()
        );
        drop(bundle_locks);
        loop_log!(
            first_attempt,
            "tx-submit after prepare_sanitized_batch_with_results"
        );

        if matches!(
            batch.lock_results().get(0),
            Some(Err(TransactionError::AccountInUse))
        ) {
            drop(batch);
            let retry_elapsed = lock_budget_elapsed(retry_start.elapsed(), payer_wait);
            let retry_done = account_in_use_retry_done(retry_elapsed, lock_cfg);
            log_account_in_use_conflicts(attempts, retry_elapsed, retry_done);
            if retry_done {
                QosService::remove_or_update_costs(
                    std::iter::once(&sanitized_tx),
                    transaction_qos_cost_results.iter(),
                    None,
                    bank.as_ref(),
                );
                return outcome_for(SubmitTransactionStatus::AccountInUse)
                    .with_err("account in use for the whole retry window")
                    .with_bank_lock_refusal(bank_lock_refusal(
                        context,
                        bank.as_ref(),
                        &tx_account_locks,
                    ));
            }
            drop(payer_guard.take());
            backoff();
            continue;
        }

        // Keep bank retirement from purging state between execution and recording.
        let Some(tx_execution_guard) = bank.try_enter_transaction_execution() else {
            QosService::remove_or_update_costs(
                std::iter::once(&sanitized_tx),
                transaction_qos_cost_results.iter(),
                None,
                bank.as_ref(),
            );
            return outcome_for(SubmitTransactionStatus::NotLeader)
                .with_err("leader bank is retiring");
        };

        // Accounts locks are acquired at this point, so we can proceed with execution
        if let Some(timing) = timing.as_deref_mut() {
            timing.locked_us = Some(micros_since(received));
        }

        let mut execute_timings = ExecuteTimings::default();
        let mut error_counters = TransactionErrorMetrics::default();
        loop_log!(
            first_attempt,
            "tx-submit before load_and_execute_transactions"
        );
        let load_execute_start = Instant::now();

        if let Some(reason) = standing_deadline_reason() {
            return reject_standing_deadline(reason);
        }
        let profit_snapshot = VaultProfitSnapshot::capture_for_program(
            bank.as_ref(),
            &sanitized_tx,
            VAULT_MEV_ARBER_PROGRAM_ID,
        );
        // A committed submission's status needs its pre/post balances (the status service
        // drops a transaction without them), so balances are collected whenever a status
        // will be sent. Simulations commit nothing and send none.
        let transaction_status_sender = if simulate || !transaction_status_enabled() {
            None
        } else {
            context.transaction_status_sender.as_ref()
        };

        let mut load_output = tx_execution_guard.load_and_execute_transactions(
            &batch,
            bank.max_processing_age(),
            &mut execute_timings,
            &mut error_counters,
            TransactionProcessingConfig {
                account_overrides: None,
                log_messages_bytes_limit,
                limit_to_load_programs: true,
                // Keep the stable invocation chain and the configured failure marker for provenance.
                recording_config: ExecutionRecordingConfig {
                    enable_failure_provenance_recording: true,
                    enable_transaction_balance_recording: transaction_status_sender.is_some(),
                    ..ExecutionRecordingConfig::new_single_setting(false)
                },
                drop_on_failure: true,
                all_or_nothing: true,
                strict_nonce_size_check: true,
                drop_noop_transactions: true,
                drop_bail_out_transactions: true,
            },
        );
        if let Some(timing) = timing.as_deref_mut() {
            timing.execute_us = Some(micros_since(load_execute_start));
        }
        loop_log!(
            first_attempt,
            "tx-submit timing load_execute_us={}",
            load_execute_start.elapsed().as_micros()
        );
        loop_log!(
            first_attempt,
            "tx-submit execute_timings {}",
            format_execute_phase_timings(&execute_timings)
        );
        loop_log!(
            first_attempt,
            "tx-submit after load_and_execute_transactions"
        );
        let processing_result = load_output.processing_results.get(0);
        let Some(processing_result) = processing_result else {
            log::info!("tx-submit failed: missing processing result");
            QosService::remove_or_update_costs(
                std::iter::once(&sanitized_tx),
                transaction_qos_cost_results.iter(),
                None,
                bank.as_ref(),
            );
            return outcome_for(SubmitTransactionStatus::ExecutionFailed)
                .with_err("missing processing result");
        };

        if !processing_result.was_processed_with_successful_result() {
            if matches!(
                processing_result.flattened_result(),
                Err(TransactionError::AccountInUse)
            ) {
                // Drop batch to release bank account locks before acquiring bundle locks.
                drop(batch);
                let retry_elapsed = lock_budget_elapsed(retry_start.elapsed(), payer_wait);
                let retry_done = account_in_use_retry_done(retry_elapsed, lock_cfg);
                log_account_in_use_conflicts(attempts, retry_elapsed, retry_done);
                if retry_done {
                    QosService::remove_or_update_costs(
                        std::iter::once(&sanitized_tx),
                        transaction_qos_cost_results.iter(),
                        None,
                        bank.as_ref(),
                    );
                    return outcome_for(SubmitTransactionStatus::AccountInUse)
                        .with_err("account in use for the whole retry window")
                        .with_bank_lock_refusal(bank_lock_refusal(
                            context,
                            bank.as_ref(),
                            &tx_account_locks,
                        ));
                }
                drop(payer_guard.take());
                backoff();
                continue;
            }
            QosService::remove_or_update_costs(
                std::iter::once(&sanitized_tx),
                transaction_qos_cost_results.iter(),
                None,
                bank.as_ref(),
            );
            let execution_result = processing_result.flattened_result();
            step_log!("tx-submit failed: execution error: {execution_result:?}");
            // Include the first guard message in the private result returned to the caller.
            let mut guard_marker: Option<String> = None;
            let mut failure_logs = &[][..];
            if let Some(processed_transaction) = processing_result.processed_transaction() {
                if let Some(details) = processed_transaction.execution_details() {
                    if let Some(logs) = &details.log_messages {
                        failure_logs = logs;
                        for log in logs {
                            if guard_marker.is_none() {
                                if let Some(marker) = log.strip_prefix("Program log: ") {
                                    if solana_svm_log_collector::is_failure_marker(marker) {
                                        guard_marker = Some(marker.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let executed_units = processing_result
                .processed_transaction()
                .map(|processed| processed.executed_units())
                .unwrap_or(0);
            let (err, failure_provenance) = match execution_result.as_ref() {
                Err(error) => (
                    Some(match guard_marker.as_deref() {
                        Some(marker) => format!("{error:?}; {marker}"),
                        None => format!("{error:?}"),
                    }),
                    submit_failure_provenance(error, &sanitized_tx, failure_logs),
                ),
                Ok(()) => (
                    Some("processed without a successful result".to_string()),
                    None,
                ),
            };
            let mut outcome = outcome_for(SubmitTransactionStatus::ExecutionFailed)
                .with_units(executed_units)
                .with_failure_provenance(failure_provenance);
            outcome.cost_refund_watch = cost_refund_watch.clone();
            if let Some(err) = err {
                outcome = outcome.with_err(err);
            }
            return outcome;
        }

        let executed_units = processing_result
            .processed_transaction()
            .map(|processed| processed.executed_units())
            .unwrap_or(0);
        let profit = profit_snapshot.as_ref().and_then(|snapshot| {
            processing_result
                .processed_transaction()?
                .executed_transaction()
                .and_then(|tx| snapshot.finish(&tx.loaded_transaction.accounts))
        });
        let profit_lamports = profit.as_ref().map(|profit| profit.wsol_lamports);
        let mut net_profit_lamports = profit.as_ref().map(|profit| profit.net_lamports);

        if simulate {
            QosService::remove_or_update_costs(
                std::iter::once(&sanitized_tx),
                transaction_qos_cost_results.iter(),
                None,
                bank.as_ref(),
            );

            context
                .last_submit
                .store(Some(Instant::now()), AtomicOrdering::Relaxed);
            return outcome_for(SubmitTransactionStatus::Success)
                .with_units(executed_units)
                .with_profit(profit_lamports, net_profit_lamports);
        }

        let mut pair = if let Some(signer) = payment_signer {
            let start = Instant::now();
            let payment = priority_fee::prepare(
                &bank,
                &tx_execution_guard,
                signer,
                &sanitized_tx,
                profit.as_ref(),
                &mut load_output,
                &mut execute_timings,
            );
            step_log!(
                "tx-submit timing payment_us={}",
                start.elapsed().as_micros()
            );
            match payment {
                Ok(pair) => {
                    net_profit_lamports = Some(pair.net_lamports);
                    Some(pair)
                }
                Err(err) => {
                    QosService::remove_or_update_costs(
                        std::iter::once(&sanitized_tx),
                        transaction_qos_cost_results.iter(),
                        None,
                        bank.as_ref(),
                    );
                    return outcome_for(SubmitTransactionStatus::ExecutionFailed)
                        .with_units(executed_units)
                        .with_err(err);
                }
            }
        } else {
            None
        };
        let (transactions, payment_cost, receipt) = match &mut pair {
            Some(pair) => (
                pair.transactions.as_slice(),
                Some(&mut pair.cost),
                Some(pair.receipt),
            ),
            None => (batch.sanitized_transactions(), None, None),
        };
        let send_transaction_with_accounts = transaction_with_accounts_notifications_enabled();
        let account_filter_version = if send_transaction_with_accounts {
            transaction_with_accounts_filter_version()
        } else {
            0
        };
        let writable_accounts = if send_transaction_with_accounts {
            transactions
                .iter()
                .zip(&load_output.processing_results)
                .map(|(tx, result)| {
                    collect_writable_account_infos(
                        tx.as_sanitized_transaction().as_ref(),
                        result.as_ref().ok(),
                        account_filter_version,
                    )
                })
                .collect()
        } else {
            Vec::new()
        };

        // Only record successful transactions.
        let freeze_lock_start = Instant::now();
        let freeze_lock = bank.freeze_lock();
        // Match BankingStage's handoff: retirement now waits for the record/commit lock.
        drop(tx_execution_guard);
        step_log!(
            "tx-submit timing freeze_lock_us={}",
            freeze_lock_start.elapsed().as_micros()
        );
        step_log!("tx-submit before record_transactions");
        let record_start = Instant::now();
        // Reuse the held hash guard: calling is_frozen() here could deadlock on a
        // recursive read when freeze() is waiting for its write lock.
        if until_slot.is_some()
            && let Some(reason) = submit_deadline_reason_with_frozen(
                context,
                &bank,
                threshold_bps,
                until_slot,
                *freeze_lock != solana_hash::Hash::default(),
            )
        {
            drop(freeze_lock);
            return reject_standing_deadline(reason).with_units(executed_units);
        }
        let record_summary =
            match record_reservation.record(&context.transaction_recorder, transactions) {
                Ok(summary) => summary,
                Err(EntryBytesReserveError::ExceedsSlotLimit) => {
                    drop(freeze_lock);
                    QosService::remove_or_update_costs(
                        std::iter::once(&sanitized_tx),
                        transaction_qos_cost_results.iter(),
                        None,
                        bank.as_ref(),
                    );
                    return outcome_for(SubmitTransactionStatus::EntryBytesLimitExceeded)
                        .with_units(executed_units)
                        .with_err("leader bank entry-byte limit exceeded");
                }
            };
        let starting_transaction_index = record_summary.starting_transaction_index;
        let producer_recorded_at_ms = timestamp();
        step_log!(
            "tx-submit timing record_us={}",
            record_start.elapsed().as_micros()
        );
        step_log!("tx-submit after record_transactions");
        match record_summary.result {
            Ok(_) => {}
            Err(PohRecorderError::MaxHeightReached | PohRecorderError::MinHeightNotReached) => {
                drop(freeze_lock);
                QosService::remove_or_update_costs(
                    std::iter::once(&sanitized_tx),
                    transaction_qos_cost_results.iter(),
                    None,
                    bank.as_ref(),
                );
                return outcome_for(SubmitTransactionStatus::NotLeader)
                    .with_err("poh recorder max height reached: leader bank closed");
            }
            Err(
                PohRecorderError::SendError(_)
                | PohRecorderError::ChannelFull
                | PohRecorderError::ChannelDisconnected,
            ) => {
                update_record_channel_stats(context, bank.slot(), true);
                drop(freeze_lock);
                log::info!("tx-submit failed: record channel error");
                let retry_elapsed = lock_budget_elapsed(retry_start.elapsed(), payer_wait);
                let retry_done = account_in_use_retry_done(retry_elapsed, cfg);
                if retry_done {
                    QosService::remove_or_update_costs(
                        std::iter::once(&sanitized_tx),
                        transaction_qos_cost_results.iter(),
                        None,
                        bank.as_ref(),
                    );
                    return outcome_for(SubmitTransactionStatus::RateLimited)
                        .with_err("poh record channel unavailable for the whole retry window");
                }
                drop(pair);
                drop(batch);
                drop(payer_guard.take());
                backoff();
                continue;
            }
            Err(err) => {
                drop(freeze_lock);
                QosService::remove_or_update_costs(
                    std::iter::once(&sanitized_tx),
                    transaction_qos_cost_results.iter(),
                    None,
                    bank.as_ref(),
                );
                log::info!("tx-submit failed: record_transactions error: {err:?}");
                return outcome_for(SubmitTransactionStatus::ExecutionFailed)
                    .with_err(format!("record_transactions error: {err:?}"));
            }
        }

        let commit_start = Instant::now();
        let commit_results = bank.commit_transactions(
            transactions,
            load_output.processing_results,
            &load_output.processed_counts,
            &mut execute_timings,
        );
        step_log!(
            "tx-submit timing commit_us={} {}",
            commit_start.elapsed().as_micros(),
            format_store_phase_timings(&execute_timings)
        );

        // Sent before the freeze lock is released, as the banking stage's committer does, so
        // the batch reaches the status service ahead of the bank's freeze.
        if let Some(transaction_status_sender) = transaction_status_sender {
            if let Some(status_batch) = tx_submit_status_batch(
                &commit_results,
                &bank,
                transactions,
                load_output.balance_collector,
                starting_transaction_index,
            ) {
                transaction_status_sender.send_transaction_status_batch_with_batch(status_batch);
            }
        }

        drop(freeze_lock);

        let commit_details = Committer::transaction_details(&commit_results);
        // Transfer the payment reservation to the combined cost update. Earlier exits
        // and recorder retries refund it when PendingPair drops.
        let payment_cost = payment_cost.and_then(Option::take);
        QosService::remove_or_update_costs(
            transactions.iter(),
            transaction_qos_cost_results
                .iter()
                .chain(payment_cost.iter()),
            Some(&commit_details),
            bank.as_ref(),
        );
        let committed_ok = commit_results.len() == transactions.len()
            && commit_results
                .iter()
                .all(|result| result.as_ref().is_ok_and(|tx| tx.status.is_ok()));
        if !committed_ok {
            log::error!("tx-submit failed: unexpected commit results after recording");
            return outcome_for(SubmitTransactionStatus::CommitFailed).with_err("commit failed");
        }

        if send_transaction_with_accounts {
            let mut tx_with_accounts_batch = build_tx_submit_with_accounts_batch(
                bank.slot(),
                bank.clock().unix_timestamp,
                transactions
                    .iter()
                    .map(|tx| tx.as_sanitized_transaction().into_owned())
                    .collect(),
                commit_results.clone(),
                writable_accounts,
                account_filter_version,
                build_tx_submit_transaction_index(starting_transaction_index, commit_results.len()),
                producer_recorded_at_ms,
            );
            tx_with_accounts_batch.bank = Some(
                solana_ledger::blockstore_processor::TransactionWithAccountsBank::from_bank(&bank),
            );
            send_transaction_with_accounts_batch(tx_with_accounts_batch);
        }

        context
            .last_submit
            .store(Some(Instant::now()), AtomicOrdering::Relaxed);

        // Publish realized profit only after record and commit succeed. Simulations and
        // transient recorder failures must not advance the landed-profit sequence.
        // An exact unwrap leaves zero WSOL change. Count the paid profit for
        // leader metrics while preserving the original WSOL field on the wire.
        if let Some(profit) = receipt
            .and_then(|payment| i64::try_from(payment.priority_fee_lamports).ok())
            .or(profit_lamports)
        {
            LAST_MEV_PROFIT_LAMPORTS.store(profit, Ordering::Relaxed);
            LAST_MEV_PROFIT_SEQUENCE.fetch_add(1, Ordering::Release);
        }
        let committed_units = match commit_details.first() {
            Some(CommitTransactionDetails::Committed { compute_units, .. }) => *compute_units,
            _ => executed_units,
        };
        let mut outcome = outcome_for(SubmitTransactionStatus::Success)
            .with_units(committed_units)
            .with_profit(profit_lamports, net_profit_lamports);
        outcome.priority_fee_payment = receipt;
        return outcome;
    }
}

/// Return the set of leader slots for the validator for the current epoch and
/// next epoch (if available). The buffer is filled with current-epoch slots
/// first, followed by next-epoch slots, up to `written` entries.
/// # Safety
///
/// `out_slots` must be null or point to `max_len` writable `u64`s for the duration of the call.
pub unsafe extern "C" fn get_leader_slots(
    out_slots: *mut u64,
    max_len: usize,
) -> LeaderSlotsResult {
    let empty = |status: SubmitTransactionStatus, identity: [u8; 32]| LeaderSlotsResult {
        status,
        identity,
        current_epoch: 0,
        current_len: 0,
        next_epoch: 0,
        next_len: 0,
        written: 0,
    };

    let Some(context) = tx_api_context() else {
        return empty(SubmitTransactionStatus::NotInitialized, [0u8; 32]);
    };
    let context = context.as_ref();

    // Get identity from ClusterInfo to support set-identity changes at runtime
    let identity = context.cluster_info.id();
    let identity_bytes = identity.to_bytes();

    let (bank, cache) =
        match leader_schedule_bank_and_cache(&context.poh_recorder, &context.bank_forks) {
            Ok(bank_and_cache) => bank_and_cache,
            Err(status) => return empty(status, identity_bytes),
        };

    let current_epoch = bank.epoch();
    let next_epoch = current_epoch.saturating_add(1);

    let mut all_slots: Vec<u64> = Vec::new();
    let mut current_len = 0usize;
    let mut next_len = 0usize;

    log::info!(
        "tx-submit get_leader_slots: bank_slot={} current_epoch={} next_epoch={}",
        bank.slot(),
        current_epoch,
        next_epoch
    );

    if let Some(slots) = collect_leader_slots_for_epoch(&cache, &bank, &identity, current_epoch) {
        current_len = slots.len();
        all_slots.extend_from_slice(&slots);
    }
    if let Some(slots) = collect_leader_slots_for_epoch(&cache, &bank, &identity, next_epoch) {
        next_len = slots.len();
        all_slots.extend_from_slice(&slots);
    }

    let to_write = all_slots.len().min(max_len);
    if to_write > 0 && !out_slots.is_null() {
        // SAFETY: caller provided a buffer of at least `max_len` entries.
        unsafe {
            ptr::copy_nonoverlapping(all_slots.as_ptr(), out_slots, to_write);
        }
    }

    LeaderSlotsResult {
        status: SubmitTransactionStatus::Success,
        identity: identity_bytes,
        current_epoch,
        current_len: current_len as u64,
        next_epoch,
        next_len: next_len as u64,
        written: to_write as u64,
    }
}

/// Fill `out_hash` with the current leader working bank blockhash if available.
/// # Safety
///
/// `out_hash` must be null or point to 32 writable bytes for the duration of the call.
pub unsafe extern "C" fn get_leader_blockhash(out_hash: *mut u8) -> SubmitTransactionResult {
    let Some(context) = tx_api_context() else {
        return SubmitTransactionResult::new(SubmitTransactionStatus::NotInitialized);
    };
    let context = context.as_ref();

    if out_hash.is_null() {
        return SubmitTransactionResult::new(SubmitTransactionStatus::InvalidArgument);
    }

    let bank = context
        .poh_recorder
        .read()
        .ok()
        .and_then(|poh| leader_bank(&poh));
    let Some(bank) = bank else {
        if let Ok(poh) = context.poh_recorder.read() {
            log_leader_state(context, &poh, "get_leader_blockhash no leader bank");
        }
        log::info!("tx-submit get_leader_blockhash: no leader working bank (not leader)");
        return SubmitTransactionResult::new(SubmitTransactionStatus::NotLeader);
    };

    let hash_bytes = bank.last_blockhash().to_bytes();
    log::info!(
        "tx-submit get_leader_blockhash: leader working bank slot {} blockhash {}",
        bank.slot(),
        bank.last_blockhash()
    );
    // SAFETY: caller promised `out_hash` is valid for 32 bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(hash_bytes.as_ptr(), out_hash, hash_bytes.len());
    }

    SubmitTransactionResult::new(SubmitTransactionStatus::Success)
}

/// Get the current validator identity from ClusterInfo.
/// This reflects the current identity which may change at runtime via set-identity.
///
/// # Safety
///
/// `out_identity` must point to a buffer of at least 32 bytes.
/// # Safety
///
/// `out_identity` must be null or point to 32 writable bytes for the duration of the call.
pub unsafe extern "C" fn get_validator_identity(out_identity: *mut u8) -> SubmitTransactionResult {
    let Some(context) = tx_api_context() else {
        return SubmitTransactionResult::new(SubmitTransactionStatus::NotInitialized);
    };
    let context = context.as_ref();

    if out_identity.is_null() {
        return SubmitTransactionResult::new(SubmitTransactionStatus::InvalidArgument);
    }

    let identity = context.cluster_info.id();
    let identity_bytes = identity.to_bytes();

    log::info!("tx-submit get_validator_identity: {identity}");

    // SAFETY: caller promised `out_identity` is valid for 32 bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(identity_bytes.as_ptr(), out_identity, identity_bytes.len());
    }

    SubmitTransactionResult::new(SubmitTransactionStatus::Success)
}

fn working_bank_account_view(
    status: WorkingBankAccountStatus,
    working_bank_slot: Slot,
    last_write_slot: Slot,
    account: &impl ReadableAccount,
) -> WorkingBankAccountView {
    let data = account.data();
    WorkingBankAccountView {
        status,
        working_bank_slot,
        last_write_slot,
        lamports: account.lamports(),
        owner: account.owner().to_bytes(),
        executable: u8::from(account.executable()),
        rent_epoch: account.rent_epoch(),
        data_ptr: if status == WorkingBankAccountStatus::FoundData && !data.is_empty() {
            data.as_ptr()
        } else {
            ptr::null()
        },
        data_len: data.len(),
    }
}

fn missing_working_bank_account_view(working_bank_slot: Slot) -> WorkingBankAccountView {
    WorkingBankAccountView {
        status: WorkingBankAccountStatus::Missing,
        working_bank_slot,
        last_write_slot: 0,
        lamports: 0,
        owner: [0u8; 32],
        executable: 0,
        rent_epoch: 0,
        data_ptr: ptr::null(),
        data_len: 0,
    }
}

/// Read accounts from one `BankForks::working_bank()` handle.
///
/// `pubkeys_ptr` must point to `pubkeys_len * 32` contiguous bytes. The
/// callback is invoked synchronously in input order, preserving duplicates.
/// Missing accounts produce one callback. Found accounts emit metadata first
/// and produce a second data callback only when the metadata callback requests
/// it. Returning `WORKING_BANK_ACCOUNT_ABORT` stops remaining lookups.
/// # Safety
///
/// The pubkey pointer/length pair must describe readable memory and the callback context pointer must stay valid for the duration of the call.
pub unsafe extern "C" fn get_working_bank_accounts(
    pubkeys_ptr: *const u8,
    pubkeys_len: usize,
    callback: Option<WorkingBankAccountsCallback>,
    user_data: *mut c_void,
) -> WorkingBankAccountsResult {
    let Some(callback) = callback else {
        return WorkingBankAccountsResult::new(WorkingBankAccountsStatus::InvalidArgument, 0);
    };
    if pubkeys_len > 0 && pubkeys_ptr.is_null() {
        return WorkingBankAccountsResult::new(WorkingBankAccountsStatus::InvalidArgument, 0);
    }
    let Some(pubkeys_bytes_len) = pubkeys_len.checked_mul(32) else {
        return WorkingBankAccountsResult::new(WorkingBankAccountsStatus::InvalidArgument, 0);
    };

    let Some(context) = tx_api_context() else {
        return WorkingBankAccountsResult::new(WorkingBankAccountsStatus::NotInitialized, 0);
    };
    let context = context.as_ref();

    let bank = match context.bank_forks.read() {
        Ok(bank_forks) => bank_forks.working_bank(),
        Err(_) => {
            return WorkingBankAccountsResult::new(WorkingBankAccountsStatus::NotInitialized, 0);
        }
    };
    let working_bank_slot = bank.slot();

    let pubkeys_bytes = if pubkeys_bytes_len == 0 {
        &[][..]
    } else {
        // SAFETY: caller provided `pubkeys_len * 32` readable bytes.
        unsafe { slice::from_raw_parts(pubkeys_ptr, pubkeys_bytes_len) }
    };

    for (index, pubkey_bytes) in pubkeys_bytes.chunks_exact(32).enumerate() {
        let mut pubkey_array = [0u8; 32];
        pubkey_array.copy_from_slice(pubkey_bytes);
        let pubkey = Pubkey::new_from_array(pubkey_array);

        if let Some((account, last_write_slot)) = bank.get_account_modified_slot(&pubkey) {
            let metadata_view = working_bank_account_view(
                WorkingBankAccountStatus::FoundMetadata,
                working_bank_slot,
                last_write_slot,
                &account,
            );
            match callback(index, metadata_view, user_data) {
                WORKING_BANK_ACCOUNT_LOAD_DATA => {
                    let data_view = working_bank_account_view(
                        WorkingBankAccountStatus::FoundData,
                        working_bank_slot,
                        last_write_slot,
                        &account,
                    );
                    if callback(index, data_view, user_data) == WORKING_BANK_ACCOUNT_ABORT {
                        break;
                    }
                }
                WORKING_BANK_ACCOUNT_ABORT => break,
                _ => {}
            }
        } else {
            let missing_view = missing_working_bank_account_view(working_bank_slot);
            if callback(index, missing_view, user_data) == WORKING_BANK_ACCOUNT_ABORT {
                break;
            }
        }
    }

    WorkingBankAccountsResult::new(WorkingBankAccountsStatus::Success, working_bank_slot)
}

/// Read accounts from an exact completed BankForks bank. This is intentionally
/// read-only and is called only by the Vault-MEV activation worker, never from
/// replay or banking callbacks.
/// # Safety
///
/// The pubkey pointer/length pair must describe readable memory and the callback context pointer must stay valid for the duration of the call.
pub unsafe extern "C" fn get_completed_bank_accounts(
    slot: Slot,
    pubkeys_ptr: *const u8,
    pubkeys_len: usize,
    callback: Option<WorkingBankAccountsCallback>,
    user_data: *mut c_void,
) -> WorkingBankAccountsResult {
    let Some(callback) = callback else {
        return WorkingBankAccountsResult::new(WorkingBankAccountsStatus::InvalidArgument, slot);
    };
    if pubkeys_len > 0 && pubkeys_ptr.is_null() {
        return WorkingBankAccountsResult::new(WorkingBankAccountsStatus::InvalidArgument, slot);
    }
    let Some(pubkeys_bytes_len) = pubkeys_len.checked_mul(32) else {
        return WorkingBankAccountsResult::new(WorkingBankAccountsStatus::InvalidArgument, slot);
    };
    let Some(context) = tx_api_context() else {
        return WorkingBankAccountsResult::new(WorkingBankAccountsStatus::NotInitialized, slot);
    };
    let context = context.as_ref();
    let bank = match context.bank_forks.read() {
        Ok(bank_forks) => match completed_bank_from_forks(&bank_forks, slot) {
            Ok(bank) => bank,
            Err(status) => return WorkingBankAccountsResult::new(status, slot),
        },
        Err(_) => {
            return WorkingBankAccountsResult::new(WorkingBankAccountsStatus::NotInitialized, slot);
        }
    };
    let pubkeys_bytes = if pubkeys_bytes_len == 0 {
        &[][..]
    } else {
        // SAFETY: caller provided `pubkeys_len * 32` readable bytes.
        unsafe { slice::from_raw_parts(pubkeys_ptr, pubkeys_bytes_len) }
    };
    for (index, pubkey_bytes) in pubkeys_bytes.chunks_exact(32).enumerate() {
        let mut pubkey_array = [0u8; 32];
        pubkey_array.copy_from_slice(pubkey_bytes);
        let pubkey = Pubkey::new_from_array(pubkey_array);
        if let Some((account, last_write_slot)) = bank.get_account_modified_slot(&pubkey) {
            let metadata_view = working_bank_account_view(
                WorkingBankAccountStatus::FoundMetadata,
                slot,
                last_write_slot,
                &account,
            );
            match callback(index, metadata_view, user_data) {
                WORKING_BANK_ACCOUNT_LOAD_DATA => {
                    let data_view = working_bank_account_view(
                        WorkingBankAccountStatus::FoundData,
                        slot,
                        last_write_slot,
                        &account,
                    );
                    if callback(index, data_view, user_data) == WORKING_BANK_ACCOUNT_ABORT {
                        break;
                    }
                }
                WORKING_BANK_ACCOUNT_ABORT => break,
                _ => {}
            }
        } else if callback(index, missing_working_bank_account_view(slot), user_data)
            == WORKING_BANK_ACCOUNT_ABORT
        {
            break;
        }
    }
    WorkingBankAccountsResult::new(WorkingBankAccountsStatus::Success, slot)
        .with_bank_id(u64::from(bank.bank_id()))
}

fn completed_bank_from_forks(
    bank_forks: &BankForks,
    slot: Slot,
) -> Result<Arc<Bank>, WorkingBankAccountsStatus> {
    let bank = bank_forks
        .get(slot)
        .ok_or(WorkingBankAccountsStatus::BankUnavailable)?;
    if !bank.is_complete() {
        return Err(WorkingBankAccountsStatus::BankNotComplete);
    }
    Ok(bank)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_bank_open_submission_waits_for_its_bank_and_no_longer() {
        use std::{
            sync::atomic::AtomicBool,
            time::{Duration, Instant},
        };
        // The previous leader bank is still the working bank, then none, then the target.
        let mut readings = vec![Some(41), Some(41), None, None, Some(42)].into_iter();
        // Bound this case by the scripted readings. A descheduled test thread
        // must not time out before the target. The timeout is tested below.
        let waited = super::wait_for_bank_slot(
            || readings.next().expect("polled past the target bank"),
            42,
            Duration::MAX,
            None,
            Instant::now(),
        );
        assert!(waited.is_ok());
        assert_eq!(
            readings.next(),
            None,
            "it stopped at the first reading of the target"
        );
        // A later bank also satisfies the wait (the target was skipped or we are late).
        assert!(
            super::wait_for_bank_slot(|| Some(43), 42, Duration::ZERO, None, Instant::now())
                .is_ok()
        );
        // The bank never comes: refused after the bound.
        let started = Instant::now();
        let refused =
            super::wait_for_bank_slot(|| Some(41), 42, Duration::from_millis(2), None, started);
        assert_eq!(refused, Err("bank-open target bank did not open in time"));
        assert!(started.elapsed() >= Duration::from_millis(2));
        // A withdrawn submission stops waiting.
        let cancel = AtomicBool::new(true);
        assert_eq!(
            super::wait_for_bank_slot(
                || None,
                42,
                Duration::from_secs(1),
                Some(&cancel),
                Instant::now()
            ),
            Err(super::BANK_OPEN_CANCELLED)
        );
    }

    #[test]
    fn alpenglow_handoff_notifier_handles_early_and_late_attachment() {
        for attach_first in [false, true] {
            let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let seen_clone = seen.clone();
            let notifier = std::sync::Arc::new(move |slot| seen_clone.lock().unwrap().push(slot));
            let mut handoff = super::AlpenglowHandoff::default();
            if attach_first {
                handoff.set_notifier(notifier.clone());
            }
            handoff.notify(100);
            if !attach_first {
                handoff.set_notifier(notifier);
            }
            handoff.notify(100);
            assert_eq!(*seen.lock().unwrap(), vec![100]);
        }
    }

    use {
        super::*,
        solana_genesis_config::create_genesis_config,
        solana_hash::Hash,
        solana_keypair::Keypair,
        solana_message::{VersionedMessage, compiled_instruction::CompiledInstruction, v0, v1},
        solana_signer::Signer,
        solana_system_interface::instruction as system_instruction,
    };

    #[test]
    fn leader_schedule_query_uses_current_root_after_start_bank_is_pruned() {
        use {
            solana_epoch_schedule::EpochSchedule,
            solana_leader_schedule::SlotLeader,
            solana_ledger::{blockstore::Blockstore, get_tmp_ledger_path_auto_delete},
            solana_poh_config::PohConfig,
            solana_runtime::genesis_utils::create_genesis_config_with_leader,
            std::sync::atomic::AtomicBool,
        };

        let mut genesis_config =
            create_genesis_config_with_leader(10_000, &Pubkey::new_unique(), 1_000).genesis_config;
        genesis_config.epoch_schedule = EpochSchedule::custom(32, 32, false);
        let (initial, bank_forks) =
            Bank::new_for_tests(&genesis_config).wrap_with_bank_forks_for_tests();
        let old_bank = Arc::downgrade(&initial);
        let cache = Arc::new(LeaderScheduleCache::new_from_bank(&initial));
        let ledger = get_tmp_ledger_path_auto_delete!();
        let (poh, _entry_receiver) = PohRecorder::new(
            initial.tick_height(),
            initial.last_blockhash(),
            initial.clone(),
            None,
            initial.ticks_per_slot(),
            Arc::new(Blockstore::open(ledger.path()).unwrap()),
            &cache,
            &PohConfig::default(),
            Arc::new(AtomicBool::default()),
        );
        let poh = RwLock::new(poh);

        // Replay enters the next epoch while PoH still reports the previous one.
        let root = Bank::new_from_parent_with_bank_forks(
            &bank_forks,
            initial.clone(),
            SlotLeader::new_unique(),
            32,
        );
        root.freeze();
        bank_forks.write().unwrap().set_root(32, None, Some(32));
        cache.set_root(&root);
        drop(initial);
        assert!(old_bank.upgrade().is_none());
        assert_eq!(poh.read().unwrap().start_slot(), 0);

        let (bank, query_cache) = leader_schedule_bank_and_cache(&poh, &bank_forks).unwrap();
        assert_eq!(bank.slot(), 32);
        assert_eq!(bank.epoch(), 1);
        assert!(Arc::ptr_eq(&query_cache, &cache));

        // An active leader bank remains preferable to the root.
        let leader = Arc::new(Bank::new_from_parent(root, SlotLeader::new_unique(), 33));
        poh.write().unwrap().set_bank_for_test(leader.clone());
        let (bank, _) = leader_schedule_bank_and_cache(&poh, &bank_forks).unwrap();
        assert!(Arc::ptr_eq(&bank, &leader));
    }

    #[test]
    fn deserialize_wire_transaction_accepts_legacy_v0_and_v1() {
        for (message, is_legacy_or_v0) in [
            (
                VersionedMessage::Legacy(solana_message::Message::default()),
                true,
            ),
            (VersionedMessage::V0(v0::Message::default()), true),
            (VersionedMessage::V1(v1::Message::default()), false),
        ] {
            let transaction = VersionedTransaction {
                signatures: Vec::new(),
                message,
            };
            let wire_transaction = wincode::serialize(&transaction).unwrap();

            assert_eq!(
                deserialize_wire_transaction(&wire_transaction).unwrap(),
                transaction,
            );
            if is_legacy_or_v0 {
                let previous_wire_transaction = bincode::serialize(&transaction).unwrap();
                assert_eq!(previous_wire_transaction, wire_transaction);
                assert_eq!(
                    deserialize_wire_transaction(&previous_wire_transaction).unwrap(),
                    transaction,
                );
            }
        }
    }

    #[test]
    fn bank_verification_preserves_sdk_transactions_and_rejects_bad_signatures() {
        // A v0 message resolves against SlotHashes, which is initialized after genesis.
        let (parent, bank_forks) =
            Bank::new_with_bank_forks_for_tests(&create_genesis_config(10_000).0);
        let bank = Bank::new_from_parent_with_bank_forks(
            &bank_forks,
            parent,
            solana_leader_schedule::SlotLeader::new_unique(),
            1,
        );
        let payer = Keypair::new();
        let instruction = system_instruction::transfer(&payer.pubkey(), &Pubkey::new_unique(), 1);
        let message =
            v0::Message::try_compile(&payer.pubkey(), &[instruction], &[], bank.last_blockhash())
                .unwrap();
        let mut transaction =
            VersionedTransaction::try_new(VersionedMessage::V0(message), &[&payer]).unwrap();
        let sanitized = verify_versioned_transaction(&bank, &transaction).unwrap();
        assert_eq!(sanitized.to_versioned_transaction(), transaction);

        transaction.signatures[0] = solana_signature::Signature::default();
        assert_eq!(
            verify_versioned_transaction(&bank, &transaction).unwrap_err(),
            TransactionError::SignatureFailure,
        );
    }

    #[test]
    fn deserialize_wire_transaction_accepts_signed_v0_and_v1_layouts() {
        let payer = Keypair::new();
        let instruction = system_instruction::transfer(&payer.pubkey(), &Pubkey::new_unique(), 1);
        let blockhash = Hash::new_unique();
        let v0_message = v0::Message::try_compile(
            &payer.pubkey(),
            std::slice::from_ref(&instruction),
            &[],
            blockhash,
        )
        .unwrap();
        let v1_message = v1::Message::try_compile_with_config(
            &payer.pubkey(),
            std::slice::from_ref(&instruction),
            blockhash,
            v1::TransactionConfig::default(),
        )
        .unwrap();

        for (message, expected_wire_prefix) in [
            (VersionedMessage::V0(v0_message), 1),
            (VersionedMessage::V1(v1_message), v1::V1_PREFIX),
        ] {
            let transaction = VersionedTransaction::try_new(message, &[&payer]).unwrap();
            let wire_transaction = wincode::serialize(&transaction).unwrap();
            assert_eq!(wire_transaction[0], expected_wire_prefix);
            assert_eq!(
                deserialize_wire_transaction(&wire_transaction).unwrap(),
                transaction,
            );
        }
    }

    #[test]
    fn deserialize_wire_transaction_enforces_version_size_limits() {
        let oversized_v0 = VersionedTransaction {
            signatures: Vec::new(),
            message: VersionedMessage::V0(v0::Message {
                instructions: vec![CompiledInstruction::new_from_raw_parts(
                    0,
                    vec![0; PACKET_DATA_SIZE],
                    Vec::new(),
                )],
                ..v0::Message::default()
            }),
        };
        let oversized_v0_wire = wincode::serialize(&oversized_v0).unwrap();
        assert!(oversized_v0_wire.len() > PACKET_DATA_SIZE);
        assert!(
            deserialize_wire_transaction(&oversized_v0_wire)
                .unwrap_err()
                .contains(&format!("max: {PACKET_DATA_SIZE}"))
        );

        let large_v1 = VersionedTransaction {
            signatures: Vec::new(),
            message: VersionedMessage::V1(v1::Message {
                instructions: vec![CompiledInstruction::new_from_raw_parts(
                    0,
                    vec![0; PACKET_DATA_SIZE],
                    Vec::new(),
                )],
                ..v1::Message::default()
            }),
        };
        let large_v1_wire = wincode::serialize(&large_v1).unwrap();
        assert!(large_v1_wire.len() > PACKET_DATA_SIZE);
        assert!(large_v1_wire.len() <= solana_message::v1::MAX_TRANSACTION_SIZE);
        assert_eq!(
            deserialize_wire_transaction(&large_v1_wire).unwrap(),
            large_v1,
        );

        let oversized_v1 = VersionedTransaction {
            signatures: Vec::new(),
            message: VersionedMessage::V1(v1::Message {
                instructions: vec![CompiledInstruction::new_from_raw_parts(
                    0,
                    vec![0; solana_message::v1::MAX_TRANSACTION_SIZE],
                    Vec::new(),
                )],
                ..v1::Message::default()
            }),
        };
        let oversized_v1_wire = wincode::serialize(&oversized_v1).unwrap();
        assert!(oversized_v1_wire.len() > solana_message::v1::MAX_TRANSACTION_SIZE);
        assert!(
            deserialize_wire_transaction(&oversized_v1_wire)
                .unwrap_err()
                .contains(&format!(
                    "max: {}",
                    solana_message::v1::MAX_TRANSACTION_SIZE
                ))
        );
    }

    #[test]
    fn waiting_for_the_payer_turn_does_not_spend_the_lock_budget() {
        let budget = RetryConfig {
            interval: Duration::from_micros(50),
            max: Duration::from_millis(2),
        };
        // 2.1 ms in the retry window, 1.2 ms of it waiting for the payer turn: 0.9 ms counts.
        let elapsed =
            lock_budget_elapsed(Duration::from_micros(2_100), Duration::from_micros(1_200));
        assert_eq!(elapsed, Duration::from_micros(900));
        assert!(!account_in_use_retry_done(elapsed, budget));
        // Without a wait for the turn the same window is spent.
        assert!(account_in_use_retry_done(
            lock_budget_elapsed(Duration::from_micros(2_100), Duration::ZERO),
            budget
        ));
        // Never negative.
        assert_eq!(
            lock_budget_elapsed(Duration::from_micros(5), Duration::from_micros(9)),
            Duration::ZERO
        );
    }

    #[test]
    fn submissions_of_one_payer_take_turns_and_other_payers_do_not_wait() {
        // Two of our submissions meet: the second waits for the first's attempt instead of
        // failing on our shared payer, and the wait is measured.
        let ours = Pubkey::new_unique();
        let turn = payer_turn(&ours);
        assert!(Arc::ptr_eq(&turn, &payer_turn(&ours)));
        let first = turn.acquire(0, None);
        // Another payer's transaction is not held up by ours.
        let other = payer_turn(&Pubkey::new_unique());
        assert!(!Arc::ptr_eq(&turn, &other));
        drop(other.acquire(0, None));
        let (started, ready) = std::sync::mpsc::channel();
        let waited = std::thread::spawn(move || {
            let turn = payer_turn(&ours);
            let waiting = Instant::now();
            started.send(()).unwrap();
            let _second = turn.acquire(0, None);
            waiting.elapsed()
        });
        // The second copy is waiting (or about to) before the first lets go.
        ready.recv().unwrap();
        std::thread::sleep(Duration::from_millis(5));
        drop(first);
        assert!(waited.join().unwrap() >= Duration::from_millis(5));
    }

    /// Spawn a waiter for `turn` at `priority` that records its grant order in `order`, and
    /// wait until it is queued.
    fn spawn_turn_waiter(
        turn: &Arc<PayerTurn>,
        priority: u64,
        order: &Arc<Mutex<Vec<u64>>>,
    ) -> std::thread::JoinHandle<()> {
        let queued_before = turn.state.lock().unwrap().waiting.len();
        let (turn_clone, order) = (Arc::clone(turn), Arc::clone(order));
        let handle = std::thread::spawn(move || {
            let _guard = turn_clone.acquire(priority, None);
            order.lock().unwrap().push(priority);
            std::thread::sleep(Duration::from_millis(1));
        });
        while turn.state.lock().unwrap().waiting.len() == queued_before {
            std::thread::sleep(Duration::from_micros(50));
        }
        handle
    }

    #[test]
    fn the_payer_turn_goes_to_the_highest_priority_then_in_arrival_order() {
        // Equal priorities preserve arrival order after a higher-priority submission.
        let turn = Arc::new(PayerTurn::default());
        let order = Arc::new(Mutex::new(Vec::new()));
        let holder = turn.acquire(0, None);
        let waiters: Vec<_> = [1, 0, 0, 1, 20, 5]
            .into_iter()
            .map(|priority| spawn_turn_waiter(&turn, priority, &order))
            .collect();
        drop(holder);
        for waiter in waiters {
            waiter.join().unwrap();
        }
        assert_eq!(*order.lock().unwrap(), vec![20, 5, 1, 1, 0, 0]);
    }

    // Both gather tests populate the process-wide HELD_SUBMISSIONS map and
    // update LAST_HOLD_RELEASE_NS. Keep their simulated priorities separate.
    #[test]
    #[serial_test::serial(held_submissions)]
    fn copies_released_from_the_hold_are_gathered_before_the_turn_is_granted() {
        // A copy released from the hold and still parsing keeps the turn from a cheaper copy
        // that is already waiting, so the valuable one can still go first. The gather is long
        // here so the test does not race the scheduler.
        let turn = Arc::new(PayerTurn {
            gather_max: Some(Duration::from_secs(30)),
            ..PayerTurn::default()
        });
        let order = Arc::new(Mutex::new(Vec::new()));
        let parsing = HeldSubmission::enter(1_000_000);
        note_hold_release();
        assert!(held_gather_remaining(Duration::from_secs(30), 1).is_some());
        let cheap = spawn_turn_waiter(&turn, 1, &order);
        std::thread::sleep(Duration::from_millis(2));
        assert!(
            order.lock().unwrap().is_empty(),
            "granted during the gather"
        );
        let valuable = {
            let (turn, order) = (Arc::clone(&turn), Arc::clone(&order));
            std::thread::spawn(move || {
                let _guard = turn.acquire(1_000_000, Some(parsing));
                order.lock().unwrap().push(1_000_000);
            })
        };
        valuable.join().unwrap();
        cheap.join().unwrap();
        assert_eq!(*order.lock().unwrap(), vec![1_000_000, 1]);

        // A held copy that never queues delays the grant by at most the gather.
        let short = PayerTurn {
            gather_max: Some(Duration::from_millis(3)),
            ..PayerTurn::default()
        };
        let _stuck = HeldSubmission::enter(2);
        note_hold_release();
        let waiting = Instant::now();
        drop(short.acquire(1, None));
        let waited = waiting.elapsed();
        assert!(waited >= Duration::from_millis(2), "{waited:?}");
        assert!(waited < Duration::from_secs(5), "{waited:?}");
    }

    #[test]
    #[serial_test::serial(held_submissions)]
    fn a_held_copy_that_does_not_outrank_the_waiter_never_delays_its_grant() {
        // A lower-priority held transaction must not delay the next grant.
        let turn = PayerTurn {
            gather_max: Some(Duration::from_secs(30)),
            ..PayerTurn::default()
        };
        let _straggler = HeldSubmission::enter(7);
        note_hold_release();
        assert!(held_gather_remaining(Duration::from_secs(30), 7_000_001).is_none());
        assert!(held_gather_remaining(Duration::from_secs(30), 7).is_none());
        assert!(held_gather_remaining(Duration::from_secs(30), 6).is_some());
        let waiting = Instant::now();
        drop(turn.acquire(7_000_001, None));
        let waited = waiting.elapsed();
        assert!(waited < Duration::from_secs(5), "{waited:?}");
    }

    #[test]
    fn test_bundle_lock_conflict_is_retryable_and_clears_after_unlock() {
        let writable = Pubkey::new_unique();
        let readonly = Pubkey::new_unique();
        let tx_account_locks = TransactionAccountLocks {
            readonly: vec![&readonly],
            writable: vec![&writable],
        };

        let mut bundle_locks = BundleAccountLocks::default();
        bundle_locks.lock_accounts(vec![std::iter::once((&writable, true))]);

        let conflict = find_bundle_lock_conflict(&tx_account_locks, &bundle_locks);
        assert_eq!(conflict.map(|(access, _)| access), Some("write"));

        let cfg = RetryConfig {
            interval: Duration::from_micros(100),
            max: Duration::from_millis(10),
        };
        assert!(!account_in_use_retry_done(Duration::from_micros(100), cfg));
        assert!(account_in_use_retry_done(Duration::from_millis(10), cfg));

        bundle_locks.unlock_accounts(vec![std::iter::once((&writable, true))]);
        assert_eq!(
            find_bundle_lock_conflict(&tx_account_locks, &bundle_locks),
            None
        );
    }

    #[test]
    fn submission_programdata_locks_follow_bank_feature_and_explicit_access() {
        use {
            solana_instruction::{AccountMeta, Instruction},
            solana_message::Message,
            solana_transaction::Transaction,
        };

        for feature_active in [false, true] {
            for explicit_writable in [None, Some(false), Some(true)] {
                let (genesis, _) = create_genesis_config(10_000);
                let mut bank = Bank::new_for_tests(&genesis);
                let features = Arc::make_mut(&mut bank.feature_set);
                let feature = agave_feature_set::loaderv3_programdata_size_floor::id();
                if feature_active {
                    features.activate(&feature, 0);
                } else {
                    features.deactivate(&feature);
                }
                let program = Pubkey::new_unique();
                let programdata = solana_loader_v3_interface::get_program_data_address(&program);
                let accounts = explicit_writable
                    .map(|writable| AccountMeta {
                        pubkey: programdata,
                        is_signer: false,
                        is_writable: writable,
                    })
                    .into_iter()
                    .collect();
                let transaction = Transaction::new_unsigned(Message::new(
                    &[Instruction {
                        program_id: program,
                        accounts,
                        data: Vec::new(),
                    }],
                    Some(&Pubkey::new_unique()),
                ));
                let transaction = sanitize_transaction(&bank, transaction.into()).unwrap();
                assert_eq!(
                    transaction.implicit_read_locks().contains(&programdata),
                    !feature_active && explicit_writable.is_none(),
                );
                let locks = submission_account_locks(&bank, &transaction).unwrap();
                let mut bundle_locks = BundleAccountLocks::default();
                bundle_locks.lock_accounts(vec![std::iter::once((&programdata, true))]);
                let blockers = bundle_lock_blockers(&locks, &bundle_locks);
                let expected = if !feature_active || explicit_writable.is_some() {
                    vec![BundleLockBlocker {
                        pubkey: programdata,
                        writable: explicit_writable == Some(true),
                    }]
                } else {
                    Vec::new()
                };
                assert_eq!(blockers, expected);
            }
        }
    }

    /// A write conflicts with readers and writers. A read conflicts only with a writer.
    #[test]
    fn bundle_lock_blockers_name_every_account_the_bundle_locks_hold() {
        let vault_a = Pubkey::new_unique();
        let vault_b = Pubkey::new_unique();
        let config = Pubkey::new_unique();
        let program = Pubkey::new_unique();
        let free = Pubkey::new_unique();
        let tx_account_locks = TransactionAccountLocks {
            readonly: vec![&config, &program],
            writable: vec![&vault_a, &vault_b, &free],
        };
        let mut bundle_locks = BundleAccountLocks::default();
        bundle_locks.lock_accounts(vec![
            vec![(&vault_a, true), (&config, true), (&program, false)].into_iter(),
            vec![(&vault_b, false), (&program, false)].into_iter(),
        ]);
        assert_eq!(
            bundle_lock_blockers(&tx_account_locks, &bundle_locks),
            vec![
                BundleLockBlocker {
                    pubkey: vault_a,
                    writable: true,
                },
                BundleLockBlocker {
                    pubkey: vault_b,
                    writable: true,
                },
                BundleLockBlocker {
                    pubkey: config,
                    writable: false,
                },
            ]
        );
        // The first conflict the precheck reports is the first blocker.
        assert_eq!(
            find_bundle_lock_conflict(&tx_account_locks, &bundle_locks),
            Some(("write", vault_a.to_string()))
        );
        bundle_locks.unlock_accounts(vec![
            vec![(&vault_a, true), (&config, true), (&program, false)].into_iter(),
            vec![(&vault_b, false), (&program, false)].into_iter(),
        ]);
        assert!(bundle_lock_blockers(&tx_account_locks, &bundle_locks).is_empty());
    }

    #[test]
    fn tx_submit_transaction_index_uses_starting_index_when_present() {
        assert_eq!(
            build_tx_submit_transaction_index(Some(77), 1),
            vec![Some(77)]
        );
        assert_eq!(
            build_tx_submit_transaction_index(Some(12), 3),
            vec![Some(12), Some(13), Some(14)]
        );
    }

    #[test]
    fn tx_submit_transaction_index_fallback_when_starting_index_missing() {
        let before = TX_SUBMIT_MISSING_STARTING_INDEX_COUNT.load(Ordering::Relaxed);
        let indexes = build_tx_submit_transaction_index(None, 2);
        assert_eq!(indexes, vec![None, None]);
        let after = TX_SUBMIT_MISSING_STARTING_INDEX_COUNT.load(Ordering::Relaxed);
        assert_eq!(after, before + 1);
    }

    #[test]
    fn lock_wait_cap_only_shortens_the_configured_retry_window() {
        let configured = RetryConfig {
            interval: Duration::from_micros(50),
            max: Duration::from_millis(40),
        };
        // No cap: the operator's window.
        assert_eq!(configured.capped(None), configured);
        // A shorter cap applies; the poll interval is untouched.
        let short = configured.capped(Some(Duration::from_millis(2)));
        assert_eq!(short.max, Duration::from_millis(2));
        assert_eq!(short.interval, configured.interval);
        // A longer cap cannot extend the configured window.
        assert_eq!(configured.capped(Some(Duration::from_secs(1))), configured);
        // A zero cap gives up at the first conflict.
        let zero = configured.capped(Some(Duration::ZERO));
        assert!(account_in_use_retry_done(Duration::ZERO, zero));
        assert!(!account_in_use_retry_done(
            Duration::from_millis(1),
            configured.capped(Some(Duration::from_millis(2)))
        ));
        assert!(account_in_use_retry_done(
            Duration::from_millis(2),
            configured.capped(Some(Duration::from_millis(2)))
        ));
    }

    #[test]
    fn submit_hold_config_scales_deadline_with_slots_and_zero_disables() {
        let disabled = SubmitHoldConfig::from_slots(0);
        assert!(!disabled.enabled());
        assert_eq!(disabled.max_wait, SUBMIT_HOLD_DEADLINE_SLACK);

        let one = SubmitHoldConfig::from_slots(1);
        assert!(one.enabled());
        assert_eq!(
            one.max_wait,
            Duration::from_millis(DEFAULT_MS_PER_SLOT) + SUBMIT_HOLD_DEADLINE_SLACK
        );

        let two = SubmitHoldConfig::from_slots(2);
        assert_eq!(
            two.max_wait,
            Duration::from_millis(2 * DEFAULT_MS_PER_SLOT) + SUBMIT_HOLD_DEADLINE_SLACK
        );

        // Every refusal explains itself on the not_leader result.
        for refusal in [
            SubmitHoldRefusal::Disabled,
            SubmitHoldRefusal::NotUpcomingLeader,
            SubmitHoldRefusal::LeaderWindowLost,
            SubmitHoldRefusal::DeadlineExceeded,
        ] {
            assert!(!refusal.reason().is_empty());
        }
    }

    #[test]
    fn tx_submit_batch_sets_producer_provenance() {
        let batch = build_tx_submit_with_accounts_batch(
            123,
            456,
            vec![],
            vec![],
            vec![],
            7,
            vec![Some(1)],
            1,
        );
        assert_eq!(
            batch.producer_source,
            TxWithAccountsProducerSource::TxSubmitApi
        );
        assert_eq!(batch.producer_recorded_at_ms, 1);
        assert!(batch.producer_sent_at_ms > 0);
        assert_eq!(batch.slot, 123);
        assert_eq!(batch.unix_timestamp, 456);
        assert_eq!(batch.account_filter_version, 7);
    }

    #[test]
    fn completed_bank_lookup_requires_exact_retained_complete_bank() {
        let genesis_config = create_genesis_config(10_000).0;
        let bank_forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis_config));
        let guard = bank_forks.read().unwrap();
        assert!(matches!(
            completed_bank_from_forks(&guard, 99),
            Err(WorkingBankAccountsStatus::BankUnavailable)
        ));
        assert!(matches!(
            completed_bank_from_forks(&guard, 0),
            Err(WorkingBankAccountsStatus::BankNotComplete)
        ));
        let bank = guard.get(0).unwrap();
        drop(guard);
        bank.fill_bank_with_ticks_for_tests();
        let guard = bank_forks.read().unwrap();
        assert_eq!(completed_bank_from_forks(&guard, 0).unwrap().slot(), 0);
    }
}

#[cfg(test)]
mod entry_bytes_tests {
    use {
        super::*,
        crate::banking_stage::{committer::Committer, consumer::Consumer},
        solana_entry::entry::Entry,
        solana_gossip::contact_info::ContactInfo,
        solana_keypair::Keypair,
        solana_ledger::{
            blockstore::Blockstore, blockstore_processor::TransactionStatusMessage,
            get_tmp_ledger_path_auto_delete,
        },
        solana_net_utils::SocketAddrSpace,
        solana_poh::record_channels::{RecordReceiver, record_channels},
        solana_poh_config::PohConfig,
        solana_rpc::transaction_status_service::{
            TransactionStatusService, TransactionStatusServiceConfig,
        },
        solana_runtime::genesis_utils::{
            GenesisConfigInfo, bootstrap_validator_stake_lamports,
            create_genesis_config_with_leader_with_mint_keypair,
        },
        solana_signer::Signer,
        solana_system_transaction::transfer,
        solana_transaction::Transaction,
        std::sync::atomic::AtomicBool,
        test_case::test_case,
    };

    fn with_leader_bank(test: impl FnOnce(&TxApiContext, &Arc<Bank>, &Keypair, RecordReceiver)) {
        with_leader_bank_and_status(None, test)
    }

    fn with_leader_bank_and_status(
        transaction_status_sender: Option<TransactionStatusSender>,
        test: impl FnOnce(&TxApiContext, &Arc<Bank>, &Keypair, RecordReceiver),
    ) {
        with_leader_fixture(
            transaction_status_sender,
            false,
            |ctx, bank, payer, receiver, _| test(&ctx, bank, payer, receiver),
        )
    }

    pub(super) fn with_leader_fixture(
        transaction_status_sender: Option<TransactionStatusSender>,
        with_token_program: bool,
        test: impl FnOnce(
            TxApiContext,
            &Arc<Bank>,
            &Keypair,
            RecordReceiver,
            &solana_genesis_config::GenesisConfig,
        ),
    ) {
        let identity = Arc::new(Keypair::new());
        let GenesisConfigInfo {
            mut genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config_with_leader_with_mint_keypair(
            Keypair::new(), // Isolate the process-wide payer-turn registry between fixtures.
            10_000_000,
            &identity.pubkey(),
            bootstrap_validator_stake_lamports(),
        );
        genesis_config.fee_rate_governor.lamports_per_signature = 5_000;
        if with_token_program {
            genesis_config.rent = solana_rent::Rent::default();
            let accounts =
                solana_program_binaries::by_id(&spl_token_interface::id(), &genesis_config.rent)
                    .unwrap();
            genesis_config.accounts.extend(
                accounts
                    .into_iter()
                    .map(|(key, account)| (key, account.into())),
            );
        }
        let (mut bank, bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        if with_token_program {
            // The token program deployed in genesis becomes executable in slot 1.
            bank =
                Bank::new_from_parent_with_bank_forks(&bank_forks, bank.clone(), *bank.leader(), 1);
        }
        let cache = Arc::new(LeaderScheduleCache::new_from_bank(&bank));
        let ledger = get_tmp_ledger_path_auto_delete!();
        let (mut poh, _entry_receiver) = PohRecorder::new(
            bank.tick_height(),
            bank.last_blockhash(),
            bank.clone(),
            None,
            bank.ticks_per_slot(),
            Arc::new(Blockstore::open(ledger.path()).unwrap()),
            &cache,
            &PohConfig::default(),
            Arc::new(AtomicBool::default()),
        );
        poh.set_bank_for_test(bank.clone());
        let (record_sender, mut record_receiver) = record_channels(true);
        record_receiver.restart(bank.bank_id());
        // The real block creation loop publishes the exact bank deadline before accepting work.
        let alpenglow_slot_clock = SharedAlpenglowSlotClock::default();
        alpenglow_slot_clock.update_recording_deadline(
            u64::from(bank.bank_id()),
            Instant::now() + Duration::from_secs(30),
        );
        let context = TxApiContext {
            priority_fee_keypair: None,
            bam_enabled: Arc::new(AtomicU8::new(BamConnectionState::Disconnected as u8)),
            alpenglow_slot_clock,
            shared_leader_state: poh.shared_leader_state(),
            poh_recorder: Arc::new(RwLock::new(poh)),
            bank_forks,
            transaction_recorder: TransactionRecorder::new(record_sender),
            bundle_account_locker: BundleAccountLocker::default(),
            cluster_info: Arc::new(ClusterInfo::new(
                ContactInfo::new_localhost(&identity.pubkey(), timestamp()),
                identity,
                SocketAddrSpace::Unspecified,
            )),
            transaction_status_sender,
            last_submit: AtomicOptionInstant::none(),
            record_stats: Mutex::default(),
            alpenglow_handoff: Mutex::default(),
        };
        test(
            context,
            &bank,
            &mint_keypair,
            record_receiver,
            &genesis_config,
        );
    }

    pub(super) fn status_channel() -> (TransactionStatusSender, Receiver<TransactionStatusMessage>)
    {
        let (sender, receiver) = unbounded();
        (
            TransactionStatusSender {
                sender,
                dependency_tracker: None,
            },
            receiver,
        )
    }

    fn entry_size(tx: &Transaction) -> u64 {
        wincode::serialized_size(&vec![Entry {
            num_hashes: 1,
            hash: tx.message.recent_blockhash,
            transactions: vec![tx.clone().into()],
        }])
        .unwrap()
    }

    fn submit(context: &TxApiContext, tx: &Transaction) -> LeaderSubmitTransactionResult {
        submit_until(context, tx, None)
    }
    fn submit_until(
        context: &TxApiContext,
        tx: &Transaction,
        until_slot: Option<Slot>,
    ) -> LeaderSubmitTransactionResult {
        process_tx_with_context(
            context,
            None,
            Some(&tx.clone().into()),
            false,
            false,
            0,
            None,
            None,
            InternalOptions {
                pay_profit_as_priority_fee: false,
                priority: 0,
                until_slot,
                not_before_slot: None,
                quiet: true,
                lock_spin: Duration::ZERO,
                bundle_conflict_fails_fast: false,
                received: Instant::now(),
                timing: None,
            },
        )
        .into_result()
    }

    #[test]
    fn direct_submission_checks_precompile_shape_before_charging_or_recording() {
        with_leader_bank(|context, bank, payer, receiver| {
            let precompile = |data| solana_instruction::Instruction {
                program_id: solana_sdk_ids::ed25519_program::id(),
                accounts: vec![],
                data,
            };
            let build_tx = |data| {
                Transaction::new_signed_with_payer(
                    &[precompile(data)],
                    Some(&payer.pubkey()),
                    &[payer],
                    bank.last_blockhash(),
                )
            };
            let payer_balance = bank.get_balance(&payer.pubkey());
            let result = submit(context, &build_tx(vec![0]));
            assert_eq!(
                result.status,
                SubmitTransactionStatus::DeserializationFailed
            );
            assert_eq!(
                result.err.as_deref(),
                Some("truncated precompile instruction")
            );
            assert_eq!(bank.read_cost_tracker().unwrap().block_cost(), 0);
            assert_eq!(bank.get_balance(&payer.pubkey()), payer_balance);
            assert!(receiver.try_recv().is_err());

            let valid = build_tx(vec![0, 0]);
            assert_eq!(
                submit(context, &valid).status,
                SubmitTransactionStatus::Success
            );
            assert_eq!(
                receiver.try_recv().unwrap().transactions,
                vec![valid.into()]
            );
        });
    }

    #[test_case(true; "exact_limit")]
    #[test_case(false; "one_byte_over")]
    fn direct_submission_respects_entry_bytes(exact_limit: bool) {
        with_leader_bank(|context, bank, payer, receiver| {
            let recipient = Pubkey::new_unique();
            let tx = transfer(payer, &recipient, 1_000_000, bank.last_blockhash());
            let budget = bank.entry_bytes_budget();
            let limit = budget.slot_limit();
            let consumed = limit - entry_size(&tx) + u64::from(!exact_limit);
            budget.reserve(consumed).unwrap();
            let refunds = bank.read_cost_tracker().unwrap().shared_refund_generation();
            let before_refund = refunds.load(Ordering::Acquire);

            let result = submit(context, &tx);
            assert_eq!(result.bank_id, Some(u64::from(bank.bank_id())));
            let tracker = bank.read_cost_tracker().unwrap();
            assert_eq!(tracker.in_flight_transaction_count(), 0);
            if exact_limit {
                assert_eq!(result.status, SubmitTransactionStatus::Success);
                assert_eq!(budget.consumed(), limit);
                assert_eq!(bank.get_balance(&recipient), 1_000_000);
                let record = receiver.try_recv().unwrap();
                assert_eq!(record.bank_id, bank.bank_id());
                assert_eq!(record.transactions, vec![VersionedTransaction::from(tx)]);
                assert_eq!(tracker.transaction_count(), 1);
            } else {
                assert_eq!(
                    result.status,
                    SubmitTransactionStatus::EntryBytesLimitExceeded
                );
                assert_eq!(budget.consumed(), consumed);
                assert_eq!(bank.get_balance(&recipient), 0);
                assert_eq!(tracker.block_cost(), 0);
                assert_eq!(tracker.transaction_count(), 0);
                assert_eq!(refunds.load(Ordering::Acquire), before_refund + 1);
            }
            assert!(receiver.try_recv().is_err());
        });
    }

    #[test]
    fn direct_submission_shares_banking_stage_entry_bytes() {
        with_leader_bank(|context, bank, payer, receiver| {
            let banking_tx = transfer(
                payer,
                &Pubkey::new_unique(),
                1_000_000,
                bank.last_blockhash(),
            );
            let vault_tx = transfer(
                payer,
                &Pubkey::new_unique(),
                1_000_000,
                bank.last_blockhash(),
            );
            let budget = bank.entry_bytes_budget();
            budget
                .reserve(budget.slot_limit() - entry_size(&banking_tx) - entry_size(&vault_tx) + 1)
                .unwrap();

            let (vote_sender, _vote_receiver) = unbounded();
            let consumer = Consumer::new(
                Committer::new(None, vote_sender, None),
                context.transaction_recorder.clone(),
                None,
            );
            let banking_runtime_tx = RuntimeTransaction::from_transaction_for_tests(banking_tx);
            let output = consumer.process_and_record_transactions(bank, &[banking_runtime_tx]);
            assert!(
                output
                    .execute_and_commit_transactions_output
                    .commit_transactions_result
                    .is_ok()
            );
            receiver.try_recv().unwrap();
            assert_eq!(
                budget.consumed(),
                budget.slot_limit() - entry_size(&vault_tx) + 1
            );
            let cost_before_vault = bank.read_cost_tracker().unwrap().block_cost();
            assert!(cost_before_vault > 0);

            assert_eq!(
                submit(context, &vault_tx).status,
                SubmitTransactionStatus::EntryBytesLimitExceeded,
            );
            assert_eq!(
                bank.read_cost_tracker().unwrap().block_cost(),
                cost_before_vault
            );
            assert!(receiver.try_recv().is_err());
        });
    }

    #[test]
    fn standing_slot_expiry_is_checked_on_the_actual_bank_before_qos() {
        with_leader_bank(|context, bank, payer, receiver| {
            let child = Arc::new(Bank::new_from_parent(
                bank.clone(),
                bank.leader().clone(),
                1,
            ));
            {
                let mut poh = context.poh_recorder.write().unwrap();
                poh.clear_bank_for_test();
                poh.set_bank_for_test(child.clone());
            }
            let tx = transfer(payer, &Pubkey::new_unique(), 1_000, child.last_blockhash());
            let result = submit_until(context, &tx, Some(0));
            assert_eq!(result.status, SubmitTransactionStatus::TooCloseToEndOfSlot);
            assert_eq!(result.slot, 1);
            assert_eq!(result.bank_id, Some(u64::from(child.bank_id())));
            assert!(result.err.unwrap().contains("exceeds until_slot"));
            assert_eq!(child.read_cost_tracker().unwrap().block_cost(), 0);
            assert_eq!(child.entry_bytes_budget().consumed(), 0);
            assert!(receiver.try_recv().is_err());
        });
    }

    /// An active batch holds a write lock needed by the submission.
    #[test]
    fn a_bank_lock_refusal_names_the_held_accounts_and_their_release_moves_the_generation() {
        with_leader_bank(|context, bank, payer, receiver| {
            let vault = Pubkey::new_unique();
            let holder = RuntimeTransaction::from_transaction_for_tests(transfer(
                &Keypair::new(),
                &vault,
                1,
                bank.last_blockhash(),
            ));
            let holder_batch = bank.prepare_sanitized_batch(std::slice::from_ref(&holder));
            assert_eq!(holder_batch.lock_results(), &[Ok(())]);

            let ours = transfer(payer, &vault, 1_000_000, bank.last_blockhash());
            let result = submit(context, &ours);
            assert_eq!(result.status, SubmitTransactionStatus::AccountInUse);
            assert!(
                !result.untouched_lock_conflict,
                "the holder writes what we write"
            );
            assert!(result.bundle_lock_blockers.is_empty());
            let blockers = result.bank_lock_blockers.expect("a bank-lock refusal");
            assert_eq!(
                blockers,
                vec![BundleLockBlocker {
                    pubkey: vault,
                    writable: true,
                }]
            );
            let bank_id = u64::from(bank.bank_id());
            assert_eq!(
                working_bank_lock_blockers_held(bank, bank_id, &blockers),
                Some(vec![true])
            );
            assert_eq!(
                working_bank_lock_blockers_held(bank, bank_id + 1, &blockers),
                Some(vec![false]),
                "another bank holds none of the refusing bank's locks"
            );

            let waiter = ACCOUNT_LOCK_RELEASES.register_waiter();
            let before = ACCOUNT_LOCK_RELEASES.generation();
            drop(holder_batch);
            assert!(ACCOUNT_LOCK_RELEASES.generation() > before);
            drop(waiter);
            assert_eq!(
                working_bank_lock_blockers_held(bank, bank_id, &blockers),
                Some(vec![false])
            );
            assert_eq!(
                submit(context, &ours).status,
                SubmitTransactionStatus::Success
            );
            drop(receiver);
        });
    }

    #[test]
    fn standing_deadline_after_payer_wait_refunds_qos_exactly_once() {
        with_leader_bank(|context, bank, payer, receiver| {
            let tx = transfer(payer, &Pubkey::new_unique(), 1_000, bank.last_blockhash());
            let turn = payer_turn(&payer.pubkey());
            let guard = turn.acquire(100, None);
            let refunds = bank.read_cost_tracker().unwrap().shared_refund_generation();
            let before = refunds.load(Ordering::Acquire);
            std::thread::scope(|scope| {
                let execution = scope.spawn(|| submit_until(context, &tx, Some(bank.slot())));
                let deadline = Instant::now() + Duration::from_secs(5);
                while turn.state.lock().unwrap().waiting.is_empty() {
                    assert!(
                        Instant::now() < deadline,
                        "submission did not reach payer turn"
                    );
                    std::thread::yield_now();
                }
                assert!(bank.read_cost_tracker().unwrap().block_cost() > 0);
                bank.freeze();
                drop(guard);
                let result = execution.join().unwrap();
                assert_eq!(result.status, SubmitTransactionStatus::TooCloseToEndOfSlot);
                assert_eq!(result.units_consumed, 0);
            });
            assert_eq!(bank.read_cost_tracker().unwrap().block_cost(), 0);
            assert_eq!(refunds.load(Ordering::Acquire), before + 1);
            assert_eq!(bank.entry_bytes_budget().consumed(), 0);
            assert!(receiver.try_recv().is_err());
        });
    }

    #[test]
    fn direct_vault_cost_refunds_follow_live_bam_ownership() {
        with_leader_bank(|context, bank, payer, receiver| {
            let tx = transfer(payer, &Pubkey::new_unique(), 1_000, bank.last_blockhash());
            let mut tracker = bank.write_cost_tracker().unwrap();
            let mut limits = tracker.get_limits();
            limits.block_cost = 1;
            tracker.set_limits(limits);
            drop(tracker);
            for state in [
                BamConnectionState::Disconnected,
                BamConnectionState::Connecting,
                BamConnectionState::DrainingBlockEngine,
                BamConnectionState::BlockEngineDrained,
                BamConnectionState::Connected,
            ] {
                context.bam_enabled.store(state as u8, Ordering::Release);
                let result = submit(context, &tx);
                assert_eq!(result.status, SubmitTransactionStatus::ExecutionFailed);
                assert_eq!(
                    result.cost_refund_watch.is_some(),
                    state != BamConnectionState::Connected
                );
            }
            context
                .bam_enabled
                .store(BamConnectionState::Disconnected as u8, Ordering::Release);
            let mut watch = submit(context, &tx).cost_refund_watch.unwrap();
            context
                .bam_enabled
                .store(BamConnectionState::Connected as u8, Ordering::Release);
            assert_eq!(
                watch.poll_with_context(context, 0, Slot::MAX),
                CostRefundStatus::Disabled
            );
            context
                .bam_enabled
                .store(BamConnectionState::Disconnected as u8, Ordering::Release);
            assert_eq!(
                watch.poll_with_context(context, 0, Slot::MAX),
                CostRefundStatus::Waiting
            );
            assert_eq!(bank.read_cost_tracker().unwrap().block_cost(), 0);
            assert!(receiver.try_recv().is_err());
        });
    }

    #[test]
    fn bam_ownership_keeps_existing_direct_vault_submission_available() {
        with_leader_bank(|context, bank, payer, receiver| {
            context
                .bam_enabled
                .store(BamConnectionState::Connected as u8, Ordering::Release);
            let recipient = Pubkey::new_unique();
            let tx = transfer(payer, &recipient, 1_000, bank.last_blockhash());
            assert_eq!(
                submit(context, &tx).status,
                SubmitTransactionStatus::Success
            );
            assert_eq!(bank.get_balance(&recipient), 1_000);
            assert_eq!(
                receiver.try_recv().unwrap().transactions,
                vec![VersionedTransaction::from(tx)]
            );
        });
    }

    #[test]
    fn bam_ownership_disables_bank_lock_refusal_blockers() {
        with_leader_bank(|context, bank, payer, receiver| {
            let vault = Pubkey::new_unique();
            let holder = RuntimeTransaction::from_transaction_for_tests(transfer(
                &Keypair::new(),
                &vault,
                1,
                bank.last_blockhash(),
            ));
            let holder_batch = bank.prepare_sanitized_batch(std::slice::from_ref(&holder));
            assert_eq!(holder_batch.lock_results(), &[Ok(())]);

            let ours = transfer(payer, &vault, 1_000_000, bank.last_blockhash());
            context
                .bam_enabled
                .store(BamConnectionState::Connected as u8, Ordering::Release);
            let blocked = submit(context, &ours);
            assert_eq!(blocked.status, SubmitTransactionStatus::AccountInUse);
            assert!(
                blocked.bank_lock_blockers.is_none(),
                "BAM ownership must omit bank_lock_blockers so no release wake arms"
            );
            assert!(!blocked.untouched_lock_conflict);

            // Direct submission itself remains available once the holder unlocks.
            drop(holder_batch);
            assert_eq!(
                submit(context, &ours).status,
                SubmitTransactionStatus::Success
            );
            assert!(receiver.try_recv().is_ok());
        });
    }

    #[test]
    fn direct_cost_refusal_carries_the_exact_bank_watch_without_reserving() {
        with_leader_bank(|context, bank, payer, receiver| {
            let tx = transfer(payer, &Pubkey::new_unique(), 1_000, bank.last_blockhash());
            let mut tracker = bank.write_cost_tracker().unwrap();
            let mut limits = tracker.get_limits();
            limits.block_cost = 1;
            tracker.set_limits(limits);
            drop(tracker);
            let result = submit(context, &tx);
            assert_eq!(result.status, SubmitTransactionStatus::ExecutionFailed);
            assert_eq!(result.units_consumed, 0);
            assert!(result.err.unwrap().contains("WouldExceedMaxBlockCostLimit"));
            let watch = result.cost_refund_watch.unwrap();
            assert_eq!(watch.slot, bank.slot());
            assert_eq!(watch.bank_id, u64::from(bank.bank_id()));
            assert!(!watch.changed());
            assert_eq!(bank.read_cost_tracker().unwrap().block_cost(), 0);
            assert_eq!(bank.entry_bytes_budget().consumed(), 0);
            assert!(receiver.try_recv().is_err());
        });
    }

    #[test]
    fn direct_submission_retains_entry_bytes_across_full_record_channel() {
        with_leader_bank(|context, bank, payer, receiver| {
            let tx = transfer(
                payer,
                &Pubkey::new_unique(),
                1_000_000,
                bank.last_blockhash(),
            );
            let size = entry_size(&tx);
            let recorder = &context.transaction_recorder;
            let tx = RuntimeTransaction::from_transaction_for_tests(tx);
            let budget = bank.entry_bytes_budget();
            budget.reserve(budget.slot_limit() - size).unwrap();

            for _ in 0..receiver.inner().capacity().unwrap() {
                recorder
                    .record(
                        bank.bank_id(),
                        bank.last_blockhash(),
                        vec![tx.to_versioned_transaction()],
                        true,
                    )
                    .unwrap();
            }

            let mut reservation = VaultRecordReservation {
                bank,
                reserved: false,
            };
            assert!(matches!(
                reservation
                    .record(recorder, slice::from_ref(&tx))
                    .unwrap()
                    .result,
                Err(PohRecorderError::ChannelFull)
            ));
            assert_eq!(budget.consumed(), budget.slot_limit());

            receiver.try_recv().unwrap();
            assert!(
                reservation
                    .record(recorder, slice::from_ref(&tx))
                    .unwrap()
                    .result
                    .is_ok()
            );
            assert_eq!(budget.consumed(), budget.slot_limit());
        });
    }

    #[test]
    fn a_committed_submission_sends_its_transaction_status() {
        let (status_sender, status_receiver) = status_channel();
        with_leader_bank_and_status(Some(status_sender), |context, bank, payer, _receiver| {
            let recipient = Pubkey::new_unique();
            let payer_before = bank.get_balance(&payer.pubkey());
            let tx = transfer(payer, &recipient, 1_000_000, bank.last_blockhash());

            let result = submit(context, &tx);
            assert_eq!(result.status, SubmitTransactionStatus::Success);
            let payer_after = bank.get_balance(&payer.pubkey());

            let Ok(TransactionStatusMessage::Batch((batch, _))) = status_receiver.try_recv() else {
                panic!("a committed submission must send one status batch");
            };
            assert!(status_receiver.try_recv().is_err());
            assert_eq!(batch.slot, bank.slot());
            assert_eq!(batch.bank_id, bank.bank_id());
            assert_eq!(batch.transactions.len(), 1);
            assert_eq!(batch.transactions[0].signature(), &tx.signatures[0]);
            let committed = batch.commit_results[0].as_ref().unwrap();
            assert_eq!(committed.status, Ok(()));
            // Failure-provenance lines are not the transaction's log.
            assert_eq!(committed.log_messages, None);
            let (pre, post) = (
                &batch.balances.pre_balances[0],
                &batch.balances.post_balances[0],
            );
            assert_eq!((pre[0], pre[1]), (payer_before, 0));
            assert_eq!((post[0], post[1]), (payer_after, 1_000_000));
            assert_eq!(
                payer_before - payer_after,
                1_000_000 + committed.fee_details.total_fee()
            );
            assert!(batch.costs[0].is_some_and(|cost| cost > 0));
            assert_eq!(batch.transaction_indexes.len(), 1);
        });
    }

    #[test]
    fn failed_and_simulated_submissions_send_no_transaction_status() {
        let (status_sender, status_receiver) = status_channel();
        with_leader_bank_and_status(Some(status_sender), |context, bank, payer, _receiver| {
            let recipient = Pubkey::new_unique();
            let overdraft = bank.get_balance(&payer.pubkey()) + 1;
            let tx = transfer(payer, &recipient, overdraft, bank.last_blockhash());
            assert_ne!(
                submit(context, &tx).status,
                SubmitTransactionStatus::Success
            );
            assert!(status_receiver.try_recv().is_err());

            let tx = transfer(payer, &recipient, 1_000_000, bank.last_blockhash());
            let simulated = process_tx_with_context(
                context,
                None,
                Some(&tx.clone().into()),
                false,
                true,
                0,
                None,
                None,
                InternalOptions {
                    pay_profit_as_priority_fee: false,
                    priority: 0,
                    until_slot: None,
                    not_before_slot: None,
                    quiet: true,
                    lock_spin: Duration::ZERO,
                    bundle_conflict_fails_fast: false,
                    received: Instant::now(),
                    timing: None,
                },
            )
            .into_result();
            assert_eq!(simulated.status, SubmitTransactionStatus::Success);
            assert_eq!(bank.get_balance(&recipient), 0);
            assert!(status_receiver.try_recv().is_err());
        });
    }

    #[test]
    fn the_status_service_stores_a_committed_submission() {
        let (status_sender, status_receiver) = status_channel();
        let ledger = get_tmp_ledger_path_auto_delete!();
        let blockstore = Arc::new(Blockstore::open(ledger.path()).unwrap());
        let exit = Arc::new(AtomicBool::new(false));
        let service = TransactionStatusService::new(
            status_receiver,
            Arc::new(AtomicU64::default()),
            Arc::new(AtomicU64::default()),
            blockstore.clone(),
            TransactionStatusServiceConfig {
                enable_rpc_transaction_history: true,
                enable_extended_tx_metadata_storage: true,
                ..TransactionStatusServiceConfig::default_for_tests()
            },
            exit.clone(),
            None,
        );
        with_leader_bank_and_status(Some(status_sender), |context, bank, payer, _receiver| {
            let recipient = Pubkey::new_unique();
            let tx = transfer(payer, &recipient, 1_000_000, bank.last_blockhash());
            assert_eq!(
                submit(context, &tx).status,
                SubmitTransactionStatus::Success
            );

            let deadline = Instant::now() + Duration::from_secs(10);
            let meta = loop {
                if let Some(meta) = blockstore
                    .read_transaction_status((tx.signatures[0], bank.slot()))
                    .unwrap()
                {
                    break meta;
                }
                assert!(Instant::now() < deadline, "the status was never written");
                thread::sleep(Duration::from_millis(10));
            };
            assert_eq!(meta.status, Ok(()));
            assert_eq!(meta.pre_balances[1], 0);
            assert_eq!(meta.post_balances[1], 1_000_000);
            assert_eq!(meta.log_messages, None);
        });
        exit.store(true, Ordering::Relaxed);
        service.join().unwrap();
    }
}

#[cfg(test)]
mod alpenglow_submission_tests {
    use {super::*, agave_votor::slot_clock::AlpenglowSlotInfo};
    #[test]
    fn alpenglow_submission_deadline_uses_reserved_record_time() {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(144);
        assert!(!alpenglow_tail_reached(
            start + Duration::from_millis(123),
            Some(deadline),
            Duration::from_millis(200),
            1000
        ));
        assert!(alpenglow_tail_reached(
            start + Duration::from_millis(124),
            Some(deadline),
            Duration::from_millis(200),
            1000
        ));
        assert!(alpenglow_tail_reached(
            deadline,
            Some(deadline),
            Duration::from_millis(200),
            0
        ));
        assert!(alpenglow_tail_reached(
            start,
            None,
            Duration::from_millis(200),
            0
        ));
    }
    #[test]
    fn alpenglow_submission_hold_uses_observed_window_not_poh_ticks() {
        let start = Instant::now();
        let clock = AlpenglowSlotInfo {
            slot: 100,
            started_at: start,
            slot_duration: Duration::from_millis(200),
        };
        let clock = Some(clock);
        assert!(!alpenglow_upcoming_leader(
            clock,
            None,
            Some((104, 107)),
            start + Duration::from_millis(599),
            1
        ));
        assert!(alpenglow_upcoming_leader(
            clock,
            None,
            Some((104, 107)),
            start + Duration::from_millis(600),
            1
        ));
        assert!(alpenglow_upcoming_leader(
            clock,
            None,
            Some((104, 107)),
            start + Duration::from_millis(801),
            1
        ));
        assert!(!alpenglow_upcoming_leader(
            clock,
            None,
            Some((104, 107)),
            start + Duration::from_secs(2),
            1
        ));
        assert!(!alpenglow_upcoming_leader(clock, None, None, start, 1));
        assert!(!alpenglow_upcoming_leader(
            None,
            None,
            Some((104, 107)),
            start,
            1
        ));
    }

    #[test]
    fn alpenglow_submission_hold_counts_the_slot_after_the_highest_frozen_bank() {
        // Simulate a freeze two slots before the next leader window.
        let start = Instant::now();
        let clock = Some(AlpenglowSlotInfo {
            slot: 100,
            started_at: start,
            slot_duration: Duration::from_millis(400),
        });
        let at = start + Duration::from_millis(420);
        // The window clock alone reads 101: three slots before 104, refused.
        assert!(!alpenglow_upcoming_leader(
            clock,
            None,
            Some((104, 107)),
            at,
            1
        ));
        // With 102 frozen, 103 is being replayed: one slot before our window, held.
        assert!(alpenglow_upcoming_leader(
            clock,
            Some(102),
            Some((104, 107)),
            at,
            1
        ));
        // A copy sent while 102 still replays (the lead-two round) is still refused.
        assert!(!alpenglow_upcoming_leader(
            clock,
            Some(101),
            Some((104, 107)),
            at,
            1
        ));
        // The frozen floor alone suffices when the window clock is stale or missing.
        assert!(alpenglow_upcoming_leader(
            None,
            Some(103),
            Some((104, 107)),
            at,
            1
        ));
        // Past our window, never.
        assert!(!alpenglow_upcoming_leader(
            None,
            Some(107),
            Some((104, 107)),
            at,
            1
        ));
    }

    #[test]
    fn a_missing_bank_is_abandoned_only_when_off_the_rooted_chain() {
        use MissingBankVerdict::*;
        // A bank outside the rooted chain has been pruned.
        assert_eq!(classify_missing_bank(23, 24, false, Some(20)), Abandoned);
        // An ancestor pruned below the new root still stands.
        assert_eq!(classify_missing_bank(20, 24, true, Some(20)), Rooted);
        // Anything above the root that BankForks lacks is gone.
        assert_eq!(classify_missing_bank(25, 24, false, Some(20)), Abandoned);
        // Older than the previous root: cannot tell.
        assert_eq!(classify_missing_bank(19, 24, false, Some(20)), Unknown);
        assert_eq!(classify_missing_bank(19, 24, false, None), Unknown);
    }
    #[test]
    fn alpenglow_submission_replacement_cannot_reuse_old_deadline() {
        let clock = SharedAlpenglowSlotClock::default();
        let now = Instant::now();
        clock.update_recording_deadline(99, now + Duration::from_millis(200));
        assert_eq!(clock.recording_deadline(4), None);
        clock.update_recording_deadline(4, now + Duration::from_millis(144));
        assert_eq!(clock.recording_deadline(99), None);
        assert_eq!(
            clock.recording_deadline(4),
            Some(now + Duration::from_millis(144))
        );
    }
}
