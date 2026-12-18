//! Standing submissions are bound to an IPC session and a slot range.
//! A watched write can requeue a prepared transaction until it lands, expires or is cancelled.
//! Track account-lock releases separately because a failed batch may free locks without a write.
//! The executor enforces per-slot limits and discards stale work at a bank handoff.

use {
    ahash::{AHashMap, AHashSet},
    arc_swap::ArcSwap,
    solana_account::{AccountSharedData, ReadableAccount},
    solana_clock::Slot,
    solana_core::tx_submit_api::{
        BundleLockBlocker, CostRefundStatus, CostRefundWatch, LeaderSubmitTransactionResult,
        PreparedTransaction, SubmitTransactionStatus, settlement_program_id,
    },
    solana_ledger::blockstore_processor::{
        TransactionWithAccountsBatch, TxWithAccountsProducerSource,
    },
    solana_pubkey::Pubkey,
    std::{
        cmp::Reverse,
        collections::VecDeque,
        sync::{
            Arc, Mutex,
            atomic::{AtomicU64, AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    },
    vault_mev_api::{StandingPolicy, StreamSessionId},
};

/// Maximum number of active entries. Reject new registrations at capacity.
pub const STANDING_MAX_ENTRIES: usize = 256;
/// Ceiling on a client's `max_attempts`.
pub const STANDING_MAX_ATTEMPTS: u32 = 64;
/// Ceiling on standing re-executions per leader slot, across all entries. One execution is
/// roughly 1.5 ms of the leader bank's time; 200 is half a slot, which is already far more
/// than any window needs and still leaves the bank to its own scheduler.
pub const STANDING_MAX_EXECUTIONS_PER_SLOT: u32 = 200;
/// Lock timeouts an entry may take before they count against its attempts again. At
/// [`STANDING_LOCK_RETRY_DELAY`] plus a 2 ms lock wait this is about 190 ms of retrying, and it
/// keeps a pool that never frees from cycling for the rest of the window.
pub const STANDING_MAX_LOCK_RETRIES: u32 = 64;
/// Delay before an entry whose execution timed out on its locks is queued again without a
/// touch.
pub const STANDING_LOCK_RETRY_DELAY: Duration = Duration::from_millis(1);
/// Timed retries for a blocker that can release without a watched write. Where a release
/// notification is available, wait on its generation instead of relying on the timer.
pub const STANDING_HOLDER_LOCK_RETRIES: u32 = 6;
/// Delay before an entry the block cost limit refused is queued again (see the module docs).
pub const STANDING_COST_LIMIT_RETRY_DELAY: Duration = Duration::from_millis(2);
/// Retries at [`STANDING_COST_LIMIT_RETRY_DELAY`] an entry gets per leader slot; later ones in
/// the same slot wait [`STANDING_COST_LIMIT_SLOW_RETRY_DELAY`]. A refused execution costs the
/// serial executor some 20-40 us, so a full block costs it about a millisecond per entry and
/// slot.
pub const STANDING_COST_LIMIT_FAST_RETRIES_PER_SLOT: u32 = 16;
/// Delay of a cost-limit retry once the slot's fast ones are spent.
pub const STANDING_COST_LIMIT_SLOW_RETRY_DELAY: Duration = Duration::from_millis(10);
/// Cost-limit retries an entry may take over its whole standing span; past them a refusal
/// counts against its attempts like any failed execution.
pub const STANDING_MAX_COST_LIMIT_RETRIES: u32 = 96;

/// Whether a result is the leader bank's cost tracker refusing the transaction before it
/// executed: the block, or one of its writable accounts, has no compute left for its request.
pub fn is_cost_limit_refusal(status: SubmitTransactionStatus, err: Option<&str>) -> bool {
    status == SubmitTransactionStatus::ExecutionFailed
        && err.is_some_and(|err| {
            err.contains("WouldExceedMaxBlockCostLimit")
                || err.contains("WouldExceedMaxAccountCostLimit")
        })
}

/// Delay before the holder retry that follows `used` earlier ones (see
/// [`STANDING_HOLDER_LOCK_RETRIES`]).
pub fn holder_lock_retry_delay(used: u32) -> Duration {
    STANDING_LOCK_RETRY_DELAY.saturating_mul(1u32 << used.min(16))
}
/// Default cap on how long one standing execution waits for its account locks.
pub const STANDING_LOCK_WAIT_DEFAULT: Duration = Duration::from_millis(2);

/// Lock wait passed to tx-submit for standing executions and for the initial attempt of a
/// standing submission. Override with `VAULT_MEV_STANDING_LOCK_WAIT_US`; tx-submit never lets
/// it exceed its own configured window.
pub fn standing_lock_wait() -> Duration {
    static WAIT: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *WAIT.get_or_init(|| {
        std::env::var("VAULT_MEV_STANDING_LOCK_WAIT_US")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .map(Duration::from_micros)
            .unwrap_or(STANDING_LOCK_WAIT_DEFAULT)
    })
}

/// Default cap on how long a standing re-execution on the executor waits for its account
/// locks: the lock spin, so a contended attempt gives the executor back after spinning.
pub const STANDING_EXECUTION_LOCK_WAIT_DEFAULT: Duration = Duration::from_micros(300);

/// Lock wait of a re-execution on the executor (see [`STANDING_EXECUTION_LOCK_WAIT_DEFAULT`]).
/// Override with `VAULT_MEV_STANDING_EXECUTION_LOCK_WAIT_US`.
pub fn standing_execution_lock_wait() -> Duration {
    static WAIT: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *WAIT.get_or_init(|| {
        std::env::var("VAULT_MEV_STANDING_EXECUTION_LOCK_WAIT_US")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .map(Duration::from_micros)
            .unwrap_or(STANDING_EXECUTION_LOCK_WAIT_DEFAULT)
    })
}

/// Whether a lock timeout is queued again [`STANDING_LOCK_RETRY_DELAY`] later without a touch.
/// Off by default (see the module docs); `VAULT_MEV_STANDING_LOCK_RETRY=1` turns it on.
pub fn standing_lock_retry() -> bool {
    static RETRY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *RETRY.get_or_init(|| {
        std::env::var("VAULT_MEV_STANDING_LOCK_RETRY")
            .is_ok_and(|value| matches!(value.trim(), "1" | "true" | "yes" | "on"))
    })
}

/// Wrapped native mint used to identify settlement accounts.
pub const WSOL_MINT: Pubkey = solana_pubkey::pubkey!("So11111111111111111111111111111111111111112");

/// The clock sysvar can be watched for a bank opening without a transaction write.
pub const BANK_OPEN_WATCH: Pubkey =
    solana_pubkey::pubkey!("SysvarC1ock11111111111111111111111111111111");

/// How a touch's balance moves bear on an entry's direction (see the module docs).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TouchDirection {
    /// The trigger moved one of the entry's legs the way that opens its cycle.
    Favored,
    /// No leg information, no balance move on a leg, or moves that cancel.
    #[default]
    Unknown,
    /// The trigger moved a leg the way that opens the reverse cycle.
    Disfavored,
}

impl TouchDirection {
    pub fn label(self) -> &'static str {
        match self {
            Self::Favored => "favored",
            Self::Unknown => "unknown",
            Self::Disfavored => "disfavored",
        }
    }

    fn queue_rank(self) -> u8 {
        match self {
            Self::Favored => 0,
            Self::Unknown => 1,
            Self::Disfavored => 2,
        }
    }
}

/// The watched WSOL token accounts of an envelope's first leg (its pool's WSOL vault, which we
/// deposit into) and of its last leg (the vault we withdraw from, with any WSOL fee accounts
/// of that pool).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StandingLegs {
    pub first: Vec<Pubkey>,
    pub last: Vec<Pubkey>,
}

/// Classify watched WSOL accounts relative to the payer's settlement account in the
/// configured instruction. Unrecognized layouts leave the entry undirected.
fn standing_legs(
    watch: &[Pubkey],
    prepared: &PreparedTransaction,
    program_id: Pubkey,
) -> Option<StandingLegs> {
    let is_watched = |key: &Pubkey| watch.binary_search(key).is_ok();
    let payer = prepared.fee_payer();
    let mut watched_wsol = AHashSet::new();
    let mut own_wsol = AHashSet::new();
    for account in prepared.token_accounts() {
        if account.mint != WSOL_MINT {
            continue;
        }
        if account.owner == payer {
            own_wsol.insert(account.pubkey);
        } else if is_watched(&account.pubkey) {
            watched_wsol.insert(account.pubkey);
        }
    }
    prepared
        .instructions()
        .iter()
        .filter(|instruction| instruction.program_id == program_id)
        .find_map(|instruction| {
            let accounts = &instruction.accounts;
            let first_own = accounts.iter().position(|key| own_wsol.contains(key))?;
            let last_own = accounts.iter().rposition(|key| own_wsol.contains(key))?;
            if first_own == last_own {
                return None;
            }
            let mut legs = StandingLegs::default();
            for (position, key) in accounts.iter().enumerate() {
                if !watched_wsol.contains(key) {
                    continue;
                }
                let leg = if position < first_own {
                    continue;
                } else if position < last_own {
                    &mut legs.first
                } else {
                    &mut legs.last
                };
                if !leg.contains(key) {
                    leg.push(*key);
                }
            }
            (!legs.first.is_empty() || !legs.last.is_empty()).then_some(legs)
        })
}

/// Direction of one touch for an entry with `legs`, from the balance moves of the touched
/// token accounts (`moves`: account, post minus last seen balance), weighed by size.
pub fn touch_direction(legs: Option<&StandingLegs>, moves: &[(Pubkey, i128)]) -> TouchDirection {
    let Some(legs) = legs else {
        return TouchDirection::Unknown;
    };
    let mut score = 0i128;
    for (pubkey, delta) in moves {
        if legs.first.contains(pubkey) {
            // WSOL left the first leg's pool: the token is cheap there, buy it.
            score -= delta;
        }
        if legs.last.contains(pubkey) {
            // WSOL entered the last leg's pool: the token is dear there, sell it.
            score += delta;
        }
    }
    match score.signum() {
        1 => TouchDirection::Favored,
        -1 => TouchDirection::Disfavored,
        _ => TouchDirection::Unknown,
    }
}

/// Default minimum balance move, in basis points, for a write to a watched SPL token account
/// to count as a touch. 0 disables the filter: every write to a watched account is a touch.
pub const STANDING_MIN_MOVE_BPS_DEFAULT: u32 = 0;

/// Minimum balance move for a touch (see the module docs). Override with
/// `VAULT_MEV_STANDING_MIN_MOVE_BPS`.
pub fn standing_min_move_bps() -> u32 {
    static BPS: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *BPS.get_or_init(|| {
        std::env::var("VAULT_MEV_STANDING_MIN_MOVE_BPS")
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(STANDING_MIN_MOVE_BPS_DEFAULT)
    })
}

/// Whether a standing re-execution gives up at once on a queued bundle's account locks
/// (`SubmitOptions::bundle_conflict_fails_fast`). Default on; `VAULT_MEV_STANDING_BUNDLE_LOCK_SPIN=1`
/// spins on them like any other conflict.
pub fn bundle_conflict_fails_fast() -> bool {
    static FAIL_FAST: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FAIL_FAST.get_or_init(|| {
        !std::env::var("VAULT_MEV_STANDING_BUNDLE_LOCK_SPIN")
            .is_ok_and(|value| matches!(value.trim(), "1" | "true" | "yes" | "on"))
    })
}

/// Whether an entry refused on a queued bundle's account locks is queued again when the bundle
/// locker releases them, instead of on doubling timers (see the module docs). Default on;
/// `VAULT_MEV_STANDING_BUNDLE_RELEASE_WAKE=0` turns it off.
pub fn standing_bundle_release_wake() -> bool {
    static WAKE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *WAKE.get_or_init(|| {
        !std::env::var("VAULT_MEV_STANDING_BUNDLE_RELEASE_WAKE")
            .is_ok_and(|value| matches!(value.trim(), "0" | "false" | "no" | "off"))
    })
}

/// Whether an entry refused on the leader bank's own account locks waits for their release
/// (see the module docs). Default on; `VAULT_MEV_STANDING_BANK_RELEASE_WAKE=0` turns it off, and
/// such a refusal then takes the timed holder retries ([`STANDING_HOLDER_LOCK_RETRIES`]).
pub fn standing_bank_release_wake() -> bool {
    static WAKE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *WAKE.get_or_init(|| {
        !std::env::var("VAULT_MEV_STANDING_BANK_RELEASE_WAKE")
            .is_ok_and(|value| matches!(value.trim(), "0" | "false" | "no" | "off"))
    })
}

/// Default lock wait of an execution a bank-lock release queued: a single attempt.
pub const STANDING_BANK_RELEASE_LOCK_WAIT_DEFAULT: Duration = Duration::ZERO;

/// Lock wait of an execution a bank-lock release queued ([`QueuedBy::BankRelease`]). The release
/// was seen microseconds earlier; if another batch took the account in between, the entry waits
/// for the next release rather than spinning the serial executor. Override with
/// `VAULT_MEV_STANDING_BANK_RELEASE_LOCK_WAIT_US`.
pub fn standing_bank_release_lock_wait() -> Duration {
    static WAIT: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *WAIT.get_or_init(|| {
        std::env::var("VAULT_MEV_STANDING_BANK_RELEASE_LOCK_WAIT_US")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .map(Duration::from_micros)
            .unwrap_or(STANDING_BANK_RELEASE_LOCK_WAIT_DEFAULT)
    })
}

/// What queued a standing execution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum QueuedBy {
    /// A watched write (or one during the previous execution, replayed).
    #[default]
    Touch,
    /// A timed retry after a lock timeout.
    LockRetry,
    /// A timed retry after the bank refused block or account cost.
    CostLimitRetry,
    /// The same bank refunded capacity and the refused request now fits.
    CostRefund,
    /// The bundle locker released every account a queued bundle held against the entry.
    BundleRelease,
    /// The leader bank's account locks released every account another batch held against the
    /// entry (or a later leader bank opened).
    BankRelease,
    /// One of our leader banks is opening and the entry watches [`BANK_OPEN_WATCH`]: the job
    /// waits for that bank and runs at its top.
    BankOpen,
}

impl QueuedBy {
    pub fn label(self) -> &'static str {
        match self {
            Self::Touch => "touch",
            Self::LockRetry => "lock_retry",
            Self::CostLimitRetry => "cost_limit_retry",
            Self::CostRefund => "cost_refund",
            Self::BundleRelease => "bundle_release",
            Self::BankRelease => "bank_release",
            Self::BankOpen => "bank_open",
        }
    }
}

/// A scheduled timer and the refusal that scheduled it.
#[derive(Debug, Clone, Copy)]
struct TimedRetry {
    at: Instant,
    queued_by: QueuedBy,
}

/// One charged cost retry waiting for capacity, with the fallback timer kept separately.
#[derive(Debug, Clone)]
struct CostWait {
    /// Unique per installed wait; cancellation and reuse of a request ID must invalidate an
    /// in-progress probe even when the bank, cost and refund generation are identical.
    identity: Arc<()>,
    watch: CostRefundWatch,
    refused_at: Instant,
}

#[derive(Debug, Clone, Copy)]
struct CostRefundStamp {
    /// Preserve the already-charged legacy timer across a BAM ownership change.
    retry_at: Instant,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct CostRefundRequeue {
    pub checked: usize,
    pub queued: usize,
    pub insufficient: usize,
    pub next_bank: usize,
    pub bam_disabled: usize,
}

/// Bound expensive probes per executor housekeeping pass. Every unchanged generation is
/// checked only at the slow fallback cadence; refunds can wake before the fast timer.
const COST_REFUND_PROBES_PER_PASS: usize = 16;

/// Maximum unique `(pubkey, writable)` pairs probed under the leader bank's `account_locks` mutex
/// in a single acquisition during [`StandingRegistry::requeue_bank_releases`].
const BANK_RELEASE_PROBES_PER_PASS: usize = 64;

/// An entry refused on a queued bundle's locks: the accounts they held and when.
#[derive(Debug, Clone)]
struct BundleWait {
    blockers: Arc<[BundleLockBlocker]>,
    refused_at: Instant,
}

/// An entry refused on the leader bank's own account locks: the refusing bank, the accounts its
/// locks held (possibly none: the holder released before they were read), and when.
#[derive(Debug, Clone)]
struct BankWait {
    bank_id: u64,
    blockers: Arc<[BundleLockBlocker]>,
    refused_at: Instant,
}

/// What one pass of [`StandingRegistry::requeue_bank_releases`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BankReleaseRequeue {
    /// Waiting entries whose accounts were to be checked against the bank's locks.
    pub checked: usize,
    /// Entries queued because the locks held none of their accounts any more.
    pub queued: usize,
    /// Entries left waiting because the locks could not be read (no leader bank, or its lock
    /// mutex was busy): check again.
    pub unknown: usize,
    /// Eligible waiting entries remaining in the current bounded sweep after hitting
    /// [`BANK_RELEASE_PROBES_PER_PASS`]; check again after yielding the bank lock mutex.
    pub deferred: usize,
}

/// When an entry was refused on bundle locks and when their release queued it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleReleaseStamp {
    pub refused_at: Instant,
    pub queued_at: Instant,
}

/// What one pass of [`StandingRegistry::requeue_bundle_releases`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BundleReleaseRequeue {
    /// Waiting entries whose accounts were checked against the bundle locks.
    pub checked: usize,
    /// Entries queued because the locks held none of their accounts any more.
    pub queued: usize,
}

/// What [`StandingRegistry::park_bundle_blocked`] did with a job whose accounts a queued bundle
/// still holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleParkOutcome {
    /// Back to waiting for the release; nothing ran and nothing was charged.
    Parked,
    /// Cancelled while taken: removed, and this is its final notice.
    Cancelled(StandingNotice),
    /// The entry is gone (registry reset underneath the job).
    Gone,
}

/// Default spin window for a standing execution's lock retries (`SubmitOptions::lock_spin`).
pub const STANDING_LOCK_SPIN_DEFAULT: Duration = Duration::from_micros(300);

/// Spin window passed to tx-submit for standing executions: lock conflicts are retried without
/// sleeping for this long. Override with `VAULT_MEV_STANDING_LOCK_SPIN_US` (0 restores the
/// configured 50 us sleeps).
pub fn standing_lock_spin() -> Duration {
    static SPIN: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *SPIN.get_or_init(|| {
        std::env::var("VAULT_MEV_STANDING_LOCK_SPIN_US")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .map(Duration::from_micros)
            .unwrap_or(STANDING_LOCK_SPIN_DEFAULT)
    })
}

/// Default window after the last leader-bank batch during which the standing executor polls its
/// queue instead of sleeping on its channel.
pub const STANDING_POLL_WINDOW_DEFAULT: Duration = Duration::from_millis(20);

/// Poll window of the standing executor (see the default). It busy-polls one core while our
/// leader bank produces and entries stand, about the four slots of a window. Override with
/// `VAULT_MEV_STANDING_POLL_WINDOW_MS`; 0 turns polling off.
pub fn standing_poll_window() -> Duration {
    static WINDOW: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *WINDOW.get_or_init(|| {
        std::env::var("VAULT_MEV_STANDING_POLL_WINDOW_MS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .map(Duration::from_millis)
            .unwrap_or(STANDING_POLL_WINDOW_DEFAULT)
    })
}

/// A watched account written by a committed leader-bank transaction, with its post-execution
/// SPL token balance when the account is a token account and the block index of the transaction
/// that wrote it (the last write in the batch wins).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchedAccount {
    pub pubkey: Pubkey,
    pub token_balance: Option<u64>,
    pub tx_index: Option<usize>,
}

/// When and where a touch reached an entry: the notifier callback's clock (it runs on the
/// banking thread right after the touching batch's PoH record), the slot, and the lowest block
/// index among the transactions that last wrote each of the entry's watched accounts in the
/// batch (in practice the trigger: one transaction per batch writes a pool).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchStamp {
    pub at: Instant,
    pub slot: Slot,
    pub tx_index: Option<usize>,
}

/// Outcome of matching one batch's writes against the registry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TouchOutcome {
    /// Entries newly queued for execution.
    pub queued: usize,
    /// Entries the write reached but did not move enough to queue.
    pub filtered: usize,
}

/// The token balance of an SPL Token / Token-2022 token account, `None` for anything else.
/// Reads the `amount` field straight out of the fixed 165-byte layout shared by both programs;
/// Token-2022 extensions follow that layout and do not move it.
pub fn token_account_balance(account: &AccountSharedData) -> Option<u64> {
    const TOKEN_ACCOUNT_LEN: usize = 165;
    const AMOUNT_OFFSET: usize = 64;
    let owner = account.owner();
    if owner != &spl_token_interface::ID && owner != &spl_token_2022_interface::ID {
        return None;
    }
    let data = account.data();
    if data.len() < TOKEN_ACCOUNT_LEN {
        return None;
    }
    let bytes = <[u8; 8]>::try_from(&data[AMOUNT_OFFSET..AMOUNT_OFFSET + 8]).ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// Whether a balance moved by at least `min_move_bps` basis points of `baseline`. A change
/// away from an empty baseline always counts; no change never does.
fn balance_moved(baseline: u64, balance: u64, min_move_bps: u32) -> bool {
    let delta = baseline.abs_diff(balance) as u128;
    delta != 0 && delta * 10_000 >= u128::from(baseline) * u128::from(min_move_bps)
}

/// One registered standing submission.
#[derive(Debug)]
pub struct StandingEntry {
    pub session_id: StreamSessionId,
    pub request_id: u64,
    pub tx: Arc<Vec<u8>>,
    pub threshold_bps: u16,
    pub until_slot: Slot,
    pub attempts_left: u32,
    /// Executions so far, including the initial submission (attempt 0).
    pub attempt: u32,
    pub watch: Vec<Pubkey>,
    pub signature: Option<String>,
    in_flight: bool,
    /// Touched while in flight: queue again as soon as the running execution completes.
    retouched: bool,
    /// Cancelled while in flight: remove as soon as the running execution completes.
    cancelled: bool,
    /// Lock timeouts left before they count against `attempts_left`.
    lock_retries_left: u32,
    /// Timed retries left for timeouts on read-only locks (see [`STANDING_HOLDER_LOCK_RETRIES`]).
    holder_retries_left: u32,
    /// Queue again at this instant after a lock timeout or a cost-limit refusal, unless a touch
    /// queues it first.
    timed_retry: Option<TimedRetry>,
    /// Cost-limit retries left over the standing span ([`STANDING_MAX_COST_LIMIT_RETRIES`]).
    cost_retries_left: u32,
    /// The slot of the last cost-limit refusal, and the fast retries left in it.
    cost_retry_slot: Slot,
    cost_fast_retries_left: u32,
    cost_wait: Option<CostWait>,
    cost_refund_stamp: Option<CostRefundStamp>,
    /// Balance of each watched token account at the touch that last queued the entry.
    token_baselines: AHashMap<Pubkey, u64>,
    /// A touch has queued this entry at least once.
    touched_once: bool,
    /// The bytes deserialized and verified once (`prepare_transaction`), attached right after
    /// registration; `None` until then, or when preparation failed (the bytes path is used).
    prepared: Option<Arc<PreparedTransaction>>,
    /// The touch that queued the current or next execution.
    queued_touch: Option<TouchStamp>,
    /// First watched write following the triggering touch.
    followup_touch: Option<TouchStamp>,
    /// Read from the prepared transaction (see [`standing_legs`]).
    legs: Option<StandingLegs>,
    /// How the touch that queued the current or next execution bears on this entry.
    queued_direction: TouchDirection,
    /// The request's priority (protocol v10): orders the queue and the payer turn.
    priority: u64,
    /// Refused on a queued bundle's locks: queued again only once the bundle locker holds none
    /// of their accounts (see the module docs).
    bundle_wait: Option<BundleWait>,
    /// What queued the current or next execution.
    queued_by: QueuedBy,
    /// Set when a bundle release queued the current or next execution.
    bundle_release: Option<BundleReleaseStamp>,
    /// Refused on the leader bank's own locks: queued again only once they hold none of the
    /// accounts (see the module docs).
    bank_wait: Option<BankWait>,
    /// Set when a bank-lock release queued the current or next execution.
    bank_release: Option<BundleReleaseStamp>,
    /// Watches [`BANK_OPEN_WATCH`].
    bank_open: bool,
    /// The highest leader bank a bank-open queuing has been made for (never twice per bank).
    bank_open_queued_slot: Slot,
    /// The bank the current or next execution must wait for, when a bank opening queued it.
    bank_open_target: Option<Slot>,
}

impl StandingEntry {
    /// The delay of a timed retry after a lock timeout, if one is due: always with timed lock
    /// retries on, and while holder retries last for a timeout on a read-only lock (which uses
    /// one up). None while the entry waits for a bundle-lock release.
    fn lock_retry_delay(
        &mut self,
        timed_lock_retries: bool,
        untouched_conflict: bool,
    ) -> Option<Duration> {
        // A wait for a lock release is ended by the release, never by a timer.
        if self.bundle_wait.is_some() || self.bank_wait.is_some() {
            return None;
        }
        if timed_lock_retries {
            return Some(STANDING_LOCK_RETRY_DELAY);
        }
        if !untouched_conflict || self.holder_retries_left == 0 {
            return None;
        }
        let used = STANDING_HOLDER_LOCK_RETRIES - self.holder_retries_left;
        self.holder_retries_left -= 1;
        Some(holder_lock_retry_delay(used))
    }

    /// The delay of the timed retry after a cost-limit refusal in `slot`, using one up, or
    /// `None` once the span's cost-limit retries are spent.
    fn cost_limit_retry_delay(&mut self, slot: Slot) -> Option<Duration> {
        if self.cost_retries_left == 0 {
            return None;
        }
        if slot != self.cost_retry_slot {
            self.cost_retry_slot = slot;
            self.cost_fast_retries_left = STANDING_COST_LIMIT_FAST_RETRIES_PER_SLOT;
        }
        self.cost_retries_left -= 1;
        if self.cost_fast_retries_left > 0 {
            self.cost_fast_retries_left -= 1;
            Some(STANDING_COST_LIMIT_RETRY_DELAY)
        } else {
            Some(STANDING_COST_LIMIT_SLOW_RETRY_DELAY)
        }
    }

    /// Decide whether a batch's writes queue this entry under `min_move_bps`, and move the
    /// baselines forward when they do. `watch` is sorted and deduplicated by registration.
    fn note_touch(&mut self, accounts: &[TouchedAccount], min_move_bps: u32) -> bool {
        if min_move_bps == 0 {
            return true;
        }
        let mut saw_token = false;
        let mut significant = false;
        for account in accounts {
            if self.watch.binary_search(&account.pubkey).is_err() {
                continue;
            }
            let Some(balance) = account.token_balance else {
                continue;
            };
            saw_token = true;
            significant |= match self.token_baselines.get(&account.pubkey) {
                None => true,
                Some(&baseline) => balance_moved(baseline, balance, min_move_bps),
            };
        }
        if !saw_token {
            // A write that moved no watched token balance: the first one is taken on trust
            // (the batch may be the only notice of a state change we cannot price), later
            // ones are not.
            significant = !self.touched_once;
        }
        if significant {
            self.touched_once = true;
            for account in accounts {
                if let Some(balance) = account.token_balance {
                    if self.watch.binary_search(&account.pubkey).is_ok() {
                        self.token_baselines.insert(account.pubkey, balance);
                    }
                }
            }
        }
        significant
    }
}

/// What the executor needs to run one re-execution, copied out of the registry so the lock is
/// never held across the leader-bank execution.
#[derive(Debug, Clone)]
pub struct StandingJob {
    generation: u64,
    pub session_id: StreamSessionId,
    pub request_id: u64,
    pub tx: Arc<Vec<u8>>,
    pub threshold_bps: u16,
    /// Attempt number this execution will report.
    pub attempt: u32,
    /// Slot whose execution budget this job was charged to.
    pub slot: Slot,
    pub until_slot: Slot,
    /// See [`StandingEntry`]'s `prepared`.
    pub prepared: Option<Arc<PreparedTransaction>>,
    /// The touch that queued this execution: for a replay after a touch in flight, the first
    /// write seen during the previous execution; `None` for a lock retry.
    pub queued_touch: Option<TouchStamp>,
    /// How the queuing touch bears on this entry's direction.
    pub direction: TouchDirection,
    /// See [`StandingEntry`]'s `priority`.
    pub priority: u64,
    /// When the executor took the job.
    pub taken_at: Instant,
    /// What queued this execution.
    pub queued_by: QueuedBy,
    /// For an execution a bundle release queued: when the entry was refused and queued.
    pub bundle_release: Option<BundleReleaseStamp>,
    /// The accounts a queued bundle held at the entry's last refusal, while it waits for their
    /// release: the executor runs the job only if the locker holds none of them now, and parks
    /// it otherwise ([`StandingRegistry::park_bundle_blocked`]).
    pub bundle_blockers: Option<Arc<[BundleLockBlocker]>>,
    /// For an execution a bank-lock release queued: when the entry was refused and queued.
    #[cfg(test)]
    pub bank_release: Option<BundleReleaseStamp>,
    /// The refusing bank and the accounts its locks held at the entry's last refusal, while it
    /// waits for their release: the executor runs the job only if the current leader bank's
    /// locks hold none of them now, and parks it otherwise.
    pub bank_blockers: Option<(u64, Arc<[BundleLockBlocker]>)>,
    #[cfg(test)]
    cost_refund_stamp: Option<CostRefundStamp>,
    /// For an execution [`QueuedBy::BankOpen`] queued: the bank it must run in. The submission
    /// waits for a leader bank of at least this slot (`SubmitOptions::not_before_slot`).
    pub not_before_slot: Option<Slot>,
}

/// The per-slot execution budget ([`STANDING_MAX_EXECUTIONS_PER_SLOT`]) was spent with entries
/// still queued; they wait for the next slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetExhaustion {
    pub slot: Slot,
    /// Entries queued when the budget was found spent.
    pub pending: usize,
}

/// Outcome bookkeeping of a completed re-execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandingCompletion {
    pub attempt: u32,
    /// The entry is still registered after this result.
    pub standing: bool,
    pub removal: Option<StandingRemoval>,
    /// The first watched write after the queuing touch, seen before this result.
    pub followup_touch: Option<TouchStamp>,
    /// The refusal queued another execution, immediately on retouch or on the cost timer.
    pub cost_retry_scheduled: bool,
}

/// Why an entry left the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandingRemoval {
    Landed,
    Terminal,
    AttemptsExhausted,
    Expired,
    Cancelled,
}

impl StandingRemoval {
    pub fn label(self) -> &'static str {
        match self {
            Self::Landed => "landed",
            Self::Terminal => "terminal",
            Self::AttemptsExhausted => "attempts_exhausted",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }
}

/// A final notice for an entry the registry removed without executing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandingNotice {
    pub session_id: StreamSessionId,
    pub request_id: u64,
    pub attempt: u32,
    pub signature: Option<String>,
    pub removal: StandingRemoval,
}

#[derive(Default)]
struct RegistryState {
    generation: u64,
    entries: AHashMap<u64, StandingEntry>,
    by_account: AHashMap<Pubkey, Vec<u64>>,
    pending: VecDeque<u64>,
    pending_set: AHashSet<u64>,
    executions_slot: Slot,
    executions_in_slot: u32,
    /// The slot whose execution budget [`StandingRegistry::take_job`] last found spent with
    /// work queued, and that work: reported once per slot (`take_budget_exhaustion`).
    budget_exhausted_slot: Slot,
    budget_exhaustion: Option<BudgetExhaustion>,
    /// Last seen balance of each watched token account: every write in our bank or in a
    /// replayed block updates it, preparation seeds it.
    balances: AHashMap<Pubkey, u64>,
    /// Entries with a `bundle_wait`.
    bundle_waiters: usize,
    /// Entries with a `bank_wait`.
    bank_waiters: usize,
}

/// Registry of standing submissions plus the executor's work queue.
pub struct StandingRegistry {
    state: Mutex<RegistryState>,
    /// Lock-free view of every watched account, for the notifier callback.
    watch: ArcSwap<AHashSet<Pubkey>>,
    len: AtomicUsize,
    /// Length of the work queue as of its last change, readable without the mutex: the
    /// executor polls it while the leader bank is producing, and the notifier callback (on a
    /// banking thread) must never wait on the executor for the registry lock.
    pending_hint: AtomicUsize,
    /// See [`standing_min_move_bps`].
    min_move_bps: u32,
    /// See [`standing_lock_retry`].
    lock_retry: bool,
    /// See [`standing_bundle_release_wake`].
    bundle_release_wake: bool,
    /// Entries waiting for a bundle release as of the last change, readable without the mutex.
    bundle_waiting_hint: AtomicUsize,
    /// Moves every time an entry starts waiting for a bundle release: the executor checks the
    /// bundle locks when it or the locker's release generation moved since its last check.
    bundle_wait_epoch: AtomicU64,
    /// See [`standing_bank_release_wake`].
    bank_release_wake: bool,
    /// Entries waiting for a bank-lock release as of the last change, readable without the
    /// mutex.
    bank_waiting_hint: AtomicUsize,
    /// Moves every time an entry starts waiting for a bank-lock release (see
    /// `bundle_wait_epoch`).
    bank_wait_epoch: AtomicU64,
    /// Offset into the priority-sorted `bank_wait` list when a sweep spans multiple bounded probes.
    bank_probe_cursor: AtomicUsize,
}

impl Default for StandingRegistry {
    fn default() -> Self {
        Self::with_min_move_bps(standing_min_move_bps())
            .with_lock_retry(standing_lock_retry())
            .with_bundle_release_wake(standing_bundle_release_wake())
            .with_bank_release_wake(standing_bank_release_wake())
    }
}

/// Whether a status leaves the signature free to execute again. Only successful transactions
/// are recorded by the tx-submit path, so every execution failure and every pre-execution
/// refusal qualifies — except a commit failure, which does not prove non-execution, and an
/// execution error that says the runtime already knows the signature or the blockhash is gone.
pub fn status_is_retryable(status: SubmitTransactionStatus, err: Option<&str>) -> bool {
    match status {
        SubmitTransactionStatus::ExecutionFailed => !err.is_some_and(|err| {
            err.contains("AlreadyProcessed") || err.contains("BlockhashNotFound")
        }),
        SubmitTransactionStatus::AccountInUse
        | SubmitTransactionStatus::RecordFailed
        | SubmitTransactionStatus::EntryBytesLimitExceeded
        | SubmitTransactionStatus::TooCloseToEndOfSlot
        | SubmitTransactionStatus::NotLeader
        | SubmitTransactionStatus::RateLimited => true,
        SubmitTransactionStatus::Success
        | SubmitTransactionStatus::CommitFailed
        | SubmitTransactionStatus::NotInitialized
        | SubmitTransactionStatus::DeserializationFailed
        | SubmitTransactionStatus::InvalidArgument
        | SubmitTransactionStatus::UnsupportedMode
        | SubmitTransactionStatus::Enqueued
        | SubmitTransactionStatus::EnqueueFailed
        // Withdrawn by the submitter before it executed: never stands.
        | SubmitTransactionStatus::Cancelled => false,
    }
}

/// Only local leader writes trigger a retry. The early notification follows a successful
/// record and may replace the committer notification. Account locks serialize retries.
pub fn source_is_leader_bank_write(source: TxWithAccountsProducerSource) -> bool {
    matches!(
        source,
        TxWithAccountsProducerSource::LeaderBankingEarly
            | TxWithAccountsProducerSource::LeaderBundleEarly
            | TxWithAccountsProducerSource::LeaderBankingCommitter
            | TxWithAccountsProducerSource::LeaderUnifiedSchedulerCommitter
            | TxWithAccountsProducerSource::LeaderBundleCommitter
            | TxWithAccountsProducerSource::TxSubmitApi
    )
}

impl StandingRegistry {
    pub fn with_min_move_bps(min_move_bps: u32) -> Self {
        Self {
            state: Mutex::new(RegistryState::default()),
            watch: ArcSwap::from_pointee(AHashSet::new()),
            len: AtomicUsize::new(0),
            pending_hint: AtomicUsize::new(0),
            min_move_bps,
            lock_retry: false,
            bundle_release_wake: true,
            bundle_waiting_hint: AtomicUsize::new(0),
            bundle_wait_epoch: AtomicU64::new(0),
            bank_release_wake: true,
            bank_waiting_hint: AtomicUsize::new(0),
            bank_wait_epoch: AtomicU64::new(0),
            bank_probe_cursor: AtomicUsize::new(0),
        }
    }

    /// Wait for bank-lock releases (see [`standing_bank_release_wake`]).
    pub fn with_bank_release_wake(mut self, bank_release_wake: bool) -> Self {
        self.bank_release_wake = bank_release_wake;
        self
    }

    /// Whether entries refused on the leader bank's locks wait for their release.
    pub fn bank_release_wake(&self) -> bool {
        self.bank_release_wake
    }

    /// Entries waiting for a bank-lock release as of the last change.
    pub fn bank_waiting_hint(&self) -> usize {
        self.bank_waiting_hint.load(Ordering::Relaxed)
    }

    /// See `bank_wait_epoch`. Read before checking the locks.
    pub fn bank_wait_epoch(&self) -> u64 {
        self.bank_wait_epoch.load(Ordering::Acquire)
    }

    /// Start or stop an entry's wait for a bank-lock release, keeping the waiter count.
    fn set_bank_wait(&self, state: &mut RegistryState, id: u64, wait: Option<BankWait>) {
        let Some(entry) = state.entries.get_mut(&id) else {
            return;
        };
        let starts = wait.is_some();
        match (entry.bank_wait.is_some(), starts) {
            (false, true) => state.bank_waiters += 1,
            (true, false) => state.bank_waiters = state.bank_waiters.saturating_sub(1),
            _ => {}
        }
        entry.bank_wait = wait;
        self.bank_waiting_hint
            .store(state.bank_waiters, Ordering::Relaxed);
        if starts {
            self.bank_wait_epoch.fetch_add(1, Ordering::Release);
        }
    }

    /// Wait for bundle-lock releases (see [`standing_bundle_release_wake`]).
    pub fn with_bundle_release_wake(mut self, bundle_release_wake: bool) -> Self {
        self.bundle_release_wake = bundle_release_wake;
        self
    }

    /// Whether entries refused on bundle locks wait for their release.
    pub fn bundle_release_wake(&self) -> bool {
        self.bundle_release_wake
    }

    /// Entries waiting for a bundle release as of the last change (see `bundle_waiting_hint`).
    pub fn bundle_waiting_hint(&self) -> usize {
        self.bundle_waiting_hint.load(Ordering::Relaxed)
    }

    /// See `bundle_wait_epoch`. Read before checking the locks.
    pub fn bundle_wait_epoch(&self) -> u64 {
        self.bundle_wait_epoch.load(Ordering::Acquire)
    }

    /// Start or stop an entry's wait for a bundle release, keeping the waiter count.
    fn set_bundle_wait(&self, state: &mut RegistryState, id: u64, wait: Option<BundleWait>) {
        let Some(entry) = state.entries.get_mut(&id) else {
            return;
        };
        let starts = wait.is_some();
        match (entry.bundle_wait.is_some(), starts) {
            (false, true) => state.bundle_waiters += 1,
            (true, false) => state.bundle_waiters = state.bundle_waiters.saturating_sub(1),
            _ => {}
        }
        entry.bundle_wait = wait;
        self.bundle_waiting_hint
            .store(state.bundle_waiters, Ordering::Relaxed);
        if starts {
            self.bundle_wait_epoch.fetch_add(1, Ordering::Release);
        }
    }

    /// Queue lock timeouts again on a timer (see [`standing_lock_retry`]).
    pub fn with_lock_retry(mut self, lock_retry: bool) -> Self {
        self.lock_retry = lock_retry;
        self
    }

    pub fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }

    /// Queued executions as of the last queue change (see `pending_hint`).
    pub fn pending_hint(&self) -> usize {
        self.pending_hint.load(Ordering::Relaxed)
    }

    fn sync_pending(&self, state: &RegistryState) {
        self.pending_hint
            .store(state.pending.len(), Ordering::Relaxed);
        self.bundle_waiting_hint
            .store(state.bundle_waiters, Ordering::Relaxed);
        self.bank_waiting_hint
            .store(state.bank_waiters, Ordering::Relaxed);
        if state.bank_waiters == 0 {
            self.bank_probe_cursor.store(0, Ordering::Relaxed);
        }
    }

    /// Attach the prepared form of a registered entry's transaction. Returns whether the entry
    /// was still registered.
    /// Also reads the entry's legs from it, and seeds the last seen balance of each watched
    /// token account that no write has reported yet.
    pub fn attach_prepared(&self, request_id: u64, prepared: Arc<PreparedTransaction>) -> bool {
        self.attach_prepared_for_program(request_id, prepared, settlement_program_id())
    }

    fn attach_prepared_for_program(
        &self,
        request_id: u64,
        prepared: Arc<PreparedTransaction>,
        program_id: Option<Pubkey>,
    ) -> bool {
        let mut state = self.state.lock().unwrap();
        let state = &mut *state;
        let Some(entry) = state.entries.get_mut(&request_id) else {
            return false;
        };
        entry.legs = program_id.and_then(|id| standing_legs(&entry.watch, &prepared, id));
        for account in prepared.token_accounts() {
            if entry.watch.binary_search(&account.pubkey).is_ok() {
                state
                    .balances
                    .entry(account.pubkey)
                    .or_insert(account.amount);
            }
        }
        entry.prepared = Some(prepared);
        true
    }

    /// The legs read from an entry's prepared transaction.
    #[cfg(test)]
    pub fn legs(&self, request_id: u64) -> Option<StandingLegs> {
        let state = self.state.lock().unwrap();
        state
            .entries
            .get(&request_id)
            .and_then(|entry| entry.legs.clone())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// [`Self::register_with_priority`] at priority 0.
    #[cfg(test)]
    pub fn register(
        &self,
        session_id: StreamSessionId,
        request_id: u64,
        tx: Arc<Vec<u8>>,
        threshold_bps: u16,
        policy: StandingPolicy,
        signature: Option<String>,
        current_slot: Slot,
    ) -> Result<(), &'static str> {
        self.register_with_priority(
            session_id,
            request_id,
            tx,
            threshold_bps,
            policy,
            signature,
            current_slot,
            0,
            None,
        )
    }

    /// Register an entry after its initial, non-landing execution. `Err` names the reason the
    /// entry was refused; the caller reports the initial result as final in that case.
    #[allow(clippy::too_many_arguments)]
    pub fn register_with_priority(
        &self,
        session_id: StreamSessionId,
        request_id: u64,
        tx: Arc<Vec<u8>>,
        threshold_bps: u16,
        policy: StandingPolicy,
        signature: Option<String>,
        current_slot: Slot,
        priority: u64,
        initial_cost_watch: Option<CostRefundWatch>,
    ) -> Result<(), &'static str> {
        if policy.watch.is_empty() {
            return Err("standing policy watches no accounts");
        }
        if policy.max_attempts == 0 {
            return Err("standing policy allows no attempts");
        }
        if current_slot > policy.until_slot {
            return Err("standing policy already expired");
        }
        let mut state = self.state.lock().unwrap();
        if state.entries.len() >= STANDING_MAX_ENTRIES {
            return Err("standing registry full");
        }
        if state.entries.contains_key(&request_id) {
            return Err("request id already standing");
        }
        let mut watch = policy.watch;
        watch.sort_unstable();
        watch.dedup();
        let bank_open = watch.binary_search(&BANK_OPEN_WATCH).is_ok();
        for account in &watch {
            state
                .by_account
                .entry(*account)
                .or_default()
                .push(request_id);
        }
        state.entries.insert(
            request_id,
            StandingEntry {
                session_id,
                request_id,
                tx,
                threshold_bps,
                until_slot: policy.until_slot,
                attempts_left: policy.max_attempts.min(STANDING_MAX_ATTEMPTS),
                attempt: 0,
                watch,
                signature,
                in_flight: false,
                retouched: false,
                cancelled: false,
                lock_retries_left: STANDING_MAX_LOCK_RETRIES,
                holder_retries_left: STANDING_HOLDER_LOCK_RETRIES,
                timed_retry: None,
                cost_retries_left: STANDING_MAX_COST_LIMIT_RETRIES,
                cost_retry_slot: 0,
                cost_fast_retries_left: 0,
                cost_wait: None,
                cost_refund_stamp: None,
                token_baselines: AHashMap::new(),
                touched_once: false,
                prepared: None,
                queued_touch: None,
                followup_touch: None,
                legs: None,
                queued_direction: TouchDirection::Unknown,
                priority,
                bundle_wait: None,
                queued_by: QueuedBy::Touch,
                bundle_release: None,
                bank_wait: None,
                bank_release: None,
                bank_open,
                bank_open_queued_slot: 0,
                bank_open_target: None,
            },
        );
        // Install the cost wait before publishing watch membership or releasing the registry
        // lock. A notifier/executor can otherwise run a touched entry between registration
        // and installing its initial refusal's retry, bypassing the capacity gate.
        if let Some(watch) = initial_cost_watch {
            let now = Instant::now();
            let entry = state.entries.get_mut(&request_id).unwrap();
            let delay = entry.cost_limit_retry_delay(watch.slot).unwrap();
            entry.timed_retry = Some(TimedRetry {
                at: now + delay,
                queued_by: QueuedBy::CostLimitRetry,
            });
            entry.cost_wait = Some(CostWait {
                identity: Arc::new(()),
                watch,
                refused_at: now,
            });
        }
        self.publish_membership(&state);
        Ok(())
    }

    /// Whether [`Self::register`] would accept this policy now, apart from a duplicate request
    /// id. The service asks before an initial submission so it only shortens the lock wait
    /// of a submission that can actually fall back on the registry.
    pub fn would_accept(&self, policy: &StandingPolicy, current_slot: Slot) -> bool {
        !policy.watch.is_empty()
            && policy.max_attempts > 0
            && current_slot <= policy.until_slot
            && self.len() < STANDING_MAX_ENTRIES
    }

    /// Schedule a lock retry for an entry whose initial submission timed out on its locks, when
    /// timed lock retries are on, or when its holder may release it without touching the entry
    /// (`untouched_conflict`, see [`STANDING_HOLDER_LOCK_RETRIES`]). Returns whether a retry was
    /// scheduled.
    pub fn schedule_lock_retry(
        &self,
        request_id: u64,
        now: Instant,
        untouched_conflict: bool,
    ) -> bool {
        let mut state = self.state.lock().unwrap();
        let Some(entry) = state.entries.get_mut(&request_id) else {
            return false;
        };
        if entry.cancelled || entry.in_flight || entry.lock_retries_left == 0 {
            return false;
        }
        let Some(delay) = entry.lock_retry_delay(self.lock_retry, untouched_conflict) else {
            return false;
        };
        entry.lock_retries_left -= 1;
        entry.timed_retry = Some(TimedRetry {
            at: now + delay,
            queued_by: QueuedBy::LockRetry,
        });
        true
    }

    /// Schedule the timed retry of an entry whose initial submission the block cost limit
    /// refused in `slot` (see [`is_cost_limit_refusal`]). Returns whether one was scheduled.
    pub fn schedule_cost_limit_retry(
        &self,
        request_id: u64,
        now: Instant,
        slot: Slot,
        watch: Option<CostRefundWatch>,
    ) -> bool {
        let mut state = self.state.lock().unwrap();
        let Some(entry) = state.entries.get_mut(&request_id) else {
            return false;
        };
        if entry.cancelled || entry.in_flight {
            return false;
        }
        if entry.cost_wait.is_some() {
            return true;
        }
        let Some(delay) = entry.cost_limit_retry_delay(slot) else {
            return false;
        };
        entry.timed_retry = Some(TimedRetry {
            at: now + delay,
            queued_by: QueuedBy::CostLimitRetry,
        });
        entry.cost_wait = watch.map(|watch| CostWait {
            identity: Arc::new(()),
            watch,
            refused_at: now,
        });
        entry.cost_refund_stamp = None;
        if entry.cost_wait.is_some() {
            state.pending_set.remove(&request_id);
            state.pending.retain(|id| *id != request_id);
        }
        self.sync_pending(&state);
        true
    }

    /// Queue every entry whose lock or cost retry is due. Returns how many were queued.
    pub fn requeue_lock_retries(&self, now: Instant) -> usize {
        let mut state = self.state.lock().unwrap();
        let due: Vec<_> = state
            .entries
            .values()
            .filter_map(|entry| {
                let retry = entry.timed_retry?;
                (entry.cost_wait.is_none() && retry.at <= now)
                    .then_some((entry.request_id, retry.queued_by))
            })
            .collect();
        let mut queued = 0;
        for (id, queued_by) in due {
            let Some(entry) = state.entries.get_mut(&id) else {
                continue;
            };
            entry.timed_retry = None;
            if entry.cancelled || entry.in_flight || entry.attempts_left == 0 {
                continue;
            }
            if state.pending_set.insert(id) {
                if let Some(entry) = state.entries.get_mut(&id) {
                    entry.queued_by = queued_by;
                    entry.bundle_release = None;
                    entry.bank_release = None;
                }
                state.pending.push_back(id);
                queued += 1;
            }
        }
        self.sync_pending(&state);
        queued
    }

    /// Restore only the new refund-triggered work to its already-charged legacy timer.
    /// Existing direct work and executions already in flight retain their normal policy.
    fn disable_cost_refund_wakes_locked(
        state: &mut RegistryState,
        now: Instant,
        slot: Slot,
    ) -> usize {
        let ids: Vec<_> = state
            .entries
            .values()
            .filter(|entry| {
                !entry.in_flight
                    && (entry.cost_wait.is_some()
                        || (entry.queued_by == QueuedBy::CostRefund
                            && entry.cost_refund_stamp.is_some()))
            })
            .map(|entry| entry.request_id)
            .collect();
        for id in &ids {
            let entry = state.entries.get_mut(id).unwrap();
            let retry_at = entry
                .timed_retry
                .map(|retry| retry.at)
                .or_else(|| entry.cost_refund_stamp.map(|stamp| stamp.retry_at))
                .expect("refund work retains its charged timer");
            entry.cost_wait = None;
            entry.cost_refund_stamp = None;
            entry.queued_by = QueuedBy::CostLimitRetry;
            entry.timed_retry = Some(TimedRetry {
                at: retry_at,
                queued_by: QueuedBy::CostLimitRetry,
            });
            let due = retry_at <= now
                && !entry.cancelled
                && entry.attempts_left > 0
                && slot <= entry.until_slot;
            if due {
                entry.timed_retry = None;
            }
            state.pending_set.remove(id);
            state.pending.retain(|queued| queued != id);
            if due {
                state.pending_set.insert(*id);
                state.pending.push_back(*id);
            }
        }
        ids.len()
    }

    pub fn disable_cost_refund_wakes(&self, now: Instant, slot: Slot) -> CostRefundRequeue {
        let mut state = self.state.lock().unwrap();
        let bam_disabled = Self::disable_cost_refund_wakes_locked(&mut state, now, slot);
        self.sync_pending(&state);
        CostRefundRequeue {
            bam_disabled,
            ..CostRefundRequeue::default()
        }
    }

    /// Probe at most a bounded number of refused requests outside the registry lock.
    /// The already charged retry is queued once: on a same-bank refund with room, or on the
    /// existing timer once a new open leader bank is available. Repeated full-bank timers
    /// and watched touches do not execute or consume further retry/attempt budgets.
    pub fn requeue_cost_refunds(
        &self,
        now: Instant,
        current_slot: Slot,
        mut check: impl FnMut(&mut CostRefundWatch, u16, Slot) -> CostRefundStatus,
    ) -> CostRefundRequeue {
        let mut candidates: Vec<_> = {
            let state = self.state.lock().unwrap();
            state
                .entries
                .values()
                .filter_map(|entry| {
                    let wait = entry.cost_wait.as_ref()?;
                    let retry = entry.timed_retry?;
                    (!entry.cancelled
                        && !entry.in_flight
                        && entry.attempts_left > 0
                        && current_slot <= entry.until_slot
                        && !state.pending_set.contains(&entry.request_id)
                        && (wait.watch.changed() || retry.at <= now))
                        .then(|| {
                            (
                                (
                                    entry.queued_direction == TouchDirection::Disfavored,
                                    Reverse(entry.priority),
                                    wait.refused_at,
                                    entry.request_id,
                                ),
                                entry.request_id,
                                state.generation,
                                wait.clone(),
                                entry.threshold_bps,
                                entry.until_slot,
                                retry.at <= now,
                            )
                        })
                })
                .collect()
        };
        candidates.sort_unstable_by_key(|candidate| candidate.0);
        candidates.truncate(COST_REFUND_PROBES_PER_PASS);
        let mut outcome = CostRefundRequeue::default();
        for (_, id, generation, original, threshold, until_slot, timer_due) in candidates {
            let mut updated = original.watch.clone();
            updated.observe_refunds();
            let status = check(&mut updated, threshold, until_slot);
            outcome.checked += 1;
            let mut state = self.state.lock().unwrap();
            if state.generation != generation {
                continue;
            }
            let pending = state.pending_set.contains(&id);
            let Some(entry) = state.entries.get_mut(&id) else {
                continue;
            };
            if entry.cancelled
                || entry.in_flight
                || pending
                || entry.attempts_left == 0
                || current_slot > entry.until_slot
                || entry.cost_wait.as_ref().is_none_or(|wait| {
                    !Arc::ptr_eq(&wait.identity, &original.identity) || wait.watch != original.watch
                })
            {
                continue;
            }
            if status == CostRefundStatus::Disabled {
                outcome.bam_disabled +=
                    Self::disable_cost_refund_wakes_locked(&mut state, now, current_slot);
                self.sync_pending(&state);
                break;
            }
            let wait = entry.cost_wait.as_mut().unwrap();
            if status == CostRefundStatus::Busy {
                // Keep the pre-probe marker and fallback timer: the write that owns the
                // tracker may already have published a refund. Acknowledging it here would
                // delay a feasible retry until the slow timer instead of the next pass.
                outcome.insufficient += 1;
                continue;
            }
            wait.watch = updated;
            let ready = status == CostRefundStatus::Ready;
            let next_bank = status == CostRefundStatus::NewBank && timer_due;
            if ready || next_bank {
                entry.queued_by = if ready {
                    QueuedBy::CostRefund
                } else {
                    QueuedBy::CostLimitRetry
                };
                entry.cost_refund_stamp = ready.then_some(CostRefundStamp {
                    retry_at: entry.timed_retry.unwrap().at,
                });
                entry.cost_wait = None;
                entry.timed_retry = None;
                state.pending_set.insert(id);
                state.pending.push_back(id);
                outcome.queued += usize::from(ready);
                outcome.next_bank += usize::from(next_bank);
                self.sync_pending(&state);
            } else if timer_due {
                // Preserve one bounded retry, rather than spending it repeatedly on capacity
                // that has not changed. Keep polling for the next leader bank at the old cap.
                entry.timed_retry = Some(TimedRetry {
                    at: now + STANDING_COST_LIMIT_SLOW_RETRY_DELAY,
                    queued_by: QueuedBy::CostLimitRetry,
                });
                outcome.insufficient += 1;
            } else {
                outcome.insufficient += 1;
            }
        }
        outcome
    }

    /// Time until the earliest scheduled lock or cost retry, if any.
    pub fn next_lock_retry_in(&self, now: Instant) -> Option<Duration> {
        let state = self.state.lock().unwrap();
        state
            .entries
            .values()
            .filter_map(|entry| {
                entry.timed_retry.map(|retry| {
                    if entry.cost_wait.is_some() {
                        retry.at.min(now + Duration::from_millis(1))
                    } else {
                        retry.at
                    }
                })
            })
            .min()
            .map(|at| at.saturating_duration_since(now))
    }

    /// Make an entry whose initial submission ended on a queued bundle's locks (`blockers`) wait
    /// for their release instead of a timed retry. Charges a lock retry, like
    /// [`Self::schedule_lock_retry`]. Returns whether the entry now waits; `false` with the wake
    /// off, no blockers, or no lock budget left.
    pub fn wait_for_bundle_release(
        &self,
        request_id: u64,
        blockers: &[BundleLockBlocker],
        now: Instant,
    ) -> bool {
        if !self.bundle_release_wake || blockers.is_empty() {
            return false;
        }
        let mut state = self.state.lock().unwrap();
        let Some(entry) = state.entries.get_mut(&request_id) else {
            return false;
        };
        if entry.cancelled || entry.in_flight || entry.lock_retries_left <= 1 {
            return false;
        }
        entry.lock_retries_left -= 1;
        entry.timed_retry = None;
        let wait = BundleWait {
            blockers: blockers.into(),
            refused_at: now,
        };
        self.set_bundle_wait(&mut state, request_id, Some(wait));
        true
    }

    /// Queue every entry waiting for a bundle release whose accounts the bundle locks no longer
    /// hold. `held` answers, for a list of blocking accounts, whether the locks hold each one
    /// now; it is called once, without the registry lock (it takes the bundle locker's mutex,
    /// which the notifier callback must never wait behind). Entries already queued or running
    /// are left to the check at take time.
    pub fn requeue_bundle_releases(
        &self,
        now: Instant,
        current_slot: Slot,
        held: impl FnOnce(&[BundleLockBlocker]) -> Vec<bool>,
    ) -> BundleReleaseRequeue {
        let mut outcome = BundleReleaseRequeue::default();
        // The waiting entries and their accounts, flattened for one locker read.
        let (generation, candidates, blockers) = {
            let state = self.state.lock().unwrap();
            if state.bundle_waiters == 0 {
                return outcome;
            }
            let mut candidates: Vec<(u64, Arc<[BundleLockBlocker]>, usize)> = Vec::new();
            let mut blockers: Vec<BundleLockBlocker> = Vec::new();
            for entry in state.entries.values() {
                let Some(wait) = entry.bundle_wait.as_ref() else {
                    continue;
                };
                if !Self::bundle_release_eligible(entry, current_slot)
                    || state.pending_set.contains(&entry.request_id)
                {
                    continue;
                }
                candidates.push((entry.request_id, Arc::clone(&wait.blockers), blockers.len()));
                blockers.extend_from_slice(&wait.blockers);
            }
            (state.generation, candidates, blockers)
        };
        if candidates.is_empty() {
            return outcome;
        }
        outcome.checked = candidates.len();
        let held = held(&blockers);
        let mut state = self.state.lock().unwrap();
        if state.generation != generation {
            return outcome;
        }
        let mut queued: Vec<u64> = Vec::new();
        for (id, waited_on, start) in candidates {
            let still_held = held
                .get(start..start + waited_on.len())
                .is_none_or(|flags| flags.iter().any(|held| *held));
            if still_held || state.pending_set.contains(&id) {
                continue;
            }
            let Some(entry) = state.entries.get_mut(&id) else {
                continue;
            };
            // Refused again, or no longer waiting, since the accounts were read.
            let Some(wait) = entry
                .bundle_wait
                .as_ref()
                .filter(|wait| Arc::ptr_eq(&wait.blockers, &waited_on))
            else {
                continue;
            };
            if !Self::bundle_release_eligible(entry, current_slot) {
                continue;
            }
            if entry.bank_open_target.is_some() {
                entry.queued_by = QueuedBy::BankOpen;
                entry.bundle_release = None;
            } else {
                entry.queued_by = QueuedBy::BundleRelease;
                entry.bundle_release = Some(BundleReleaseStamp {
                    refused_at: wait.refused_at,
                    queued_at: now,
                });
            }
            queued.push(id);
        }
        // `take_job` orders the queue by priority.
        for id in queued {
            if state.pending_set.insert(id) {
                state.pending.push_back(id);
                outcome.queued += 1;
            }
        }
        self.sync_pending(&state);
        outcome
    }

    /// Make an entry whose initial submission ended on the leader bank's own locks (`bank_id`,
    /// `blockers`) wait for their release instead of a touch. Charges a lock retry, like
    /// [`Self::schedule_lock_retry`]. Returns whether the entry now waits; `false` with the wake
    /// off or no lock budget left. Empty `blockers` (the holder released before they were read)
    /// wait too: the next check finds nothing held and queues the entry at once.
    pub fn wait_for_bank_release(
        &self,
        request_id: u64,
        bank_id: u64,
        blockers: &[BundleLockBlocker],
        now: Instant,
    ) -> bool {
        if !self.bank_release_wake {
            return false;
        }
        let mut state = self.state.lock().unwrap();
        let Some(entry) = state.entries.get_mut(&request_id) else {
            return false;
        };
        if entry.cancelled || entry.in_flight || entry.lock_retries_left <= 1 {
            return false;
        }
        entry.lock_retries_left -= 1;
        entry.timed_retry = None;
        let wait = BankWait {
            bank_id,
            blockers: blockers.into(),
            refused_at: now,
        };
        self.set_bank_wait(&mut state, request_id, Some(wait));
        true
    }

    /// Clear waiting and queued bank-lock release retries when BAM takes ownership.
    /// Existing direct/touch/bank-open work and executions already in flight keep running.
    fn disable_bank_release_wakes_locked(state: &mut RegistryState) -> usize {
        let mut disabled = 0usize;
        let mut dequeue = Vec::new();
        for entry in state.entries.values_mut() {
            if entry.in_flight {
                continue;
            }
            let had_wait = entry.bank_wait.take().is_some();
            if had_wait {
                state.bank_waiters = state.bank_waiters.saturating_sub(1);
            }
            let was_queued = entry.queued_by == QueuedBy::BankRelease;
            if was_queued {
                if entry.bank_open_target.is_some() {
                    entry.queued_by = QueuedBy::BankOpen;
                } else {
                    entry.queued_by = QueuedBy::Touch;
                    if state.pending_set.remove(&entry.request_id) {
                        dequeue.push(entry.request_id);
                    }
                }
            }
            if had_wait
                && entry.bank_open_target.is_some()
                && !entry.cancelled
                && entry.attempts_left > 0
            {
                entry.queued_by = QueuedBy::BankOpen;
                if state.pending_set.insert(entry.request_id) {
                    state.pending.push_back(entry.request_id);
                }
            }
            if had_wait || was_queued || entry.bank_release.is_some() {
                entry.bank_release = None;
                disabled += 1;
            }
        }
        if !dequeue.is_empty() {
            state.pending.retain(|queued| !dequeue.contains(queued));
        }
        disabled
    }

    pub fn disable_bank_release_wakes(&self) -> usize {
        let mut state = self.state.lock().unwrap();
        let disabled = Self::disable_bank_release_wakes_locked(&mut state);
        self.sync_pending(&state);
        disabled
    }

    /// Queue waiting entries whose leader-bank blocking accounts are no longer held, bounded to
    /// [`BANK_RELEASE_PROBES_PER_PASS`] deduplicated `(pubkey, writable)` lookups per `held` call
    /// so banking threads calling `account_locks.lock()` never stall behind a full registry scan.
    /// When more entries remain in the sweep, `outcome.deferred > 0` and the next pass resumes from
    /// `bank_probe_cursor` so lower-priority entries cannot starve. Entries already queued or
    /// running are left to the check at take time.
    pub fn requeue_bank_releases(
        &self,
        now: Instant,
        current_slot: Slot,
        mut held: impl FnMut(u64, &[BundleLockBlocker]) -> Option<Vec<bool>>,
    ) -> BankReleaseRequeue {
        let mut outcome = BankReleaseRequeue::default();
        let (generation, mut candidates) = {
            let state = self.state.lock().unwrap();
            if state.bank_waiters == 0 {
                self.bank_probe_cursor.store(0, Ordering::Relaxed);
                return outcome;
            }
            let candidates: Vec<_> = state
                .entries
                .values()
                .filter_map(|entry| {
                    let wait = entry.bank_wait.as_ref()?;
                    (Self::bundle_release_eligible(entry, current_slot)
                        && !state.pending_set.contains(&entry.request_id))
                    .then(|| {
                        (
                            (
                                entry.queued_direction == TouchDirection::Disfavored,
                                Reverse(entry.priority),
                                wait.refused_at,
                                entry.request_id,
                            ),
                            entry.request_id,
                            wait.bank_id,
                            Arc::clone(&wait.blockers),
                        )
                    })
                })
                .collect();
            (state.generation, candidates)
        };
        if candidates.is_empty() {
            self.bank_probe_cursor.store(0, Ordering::Relaxed);
            return outcome;
        }
        candidates.sort_unstable_by_key(|candidate| candidate.0);
        let raw_cursor = self.bank_probe_cursor.load(Ordering::Relaxed);
        let start_idx = if raw_cursor < candidates.len() {
            raw_cursor
        } else {
            0
        };

        type BankProbeGroup = (
            Vec<BundleLockBlocker>,
            AHashMap<BundleLockBlocker, usize>,
            Vec<(u64, Arc<[BundleLockBlocker]>, Vec<usize>)>,
        );
        let mut by_bank: std::collections::BTreeMap<u64, BankProbeGroup> =
            std::collections::BTreeMap::new();
        let mut released: Vec<(u64, Arc<[BundleLockBlocker]>)> = Vec::new();
        let mut oversized: Option<(u64, u64, Arc<[BundleLockBlocker]>, Vec<BundleLockBlocker>)> =
            None;
        let mut scratch_new: AHashSet<BundleLockBlocker> = AHashSet::new();
        let mut total_unique = 0usize;
        let mut consumed = 0usize;

        for (_, id, bank_id, blockers) in &candidates[start_idx..] {
            if blockers.is_empty() {
                released.push((*id, Arc::clone(blockers)));
                outcome.checked += 1;
                consumed += 1;
                continue;
            }
            scratch_new.clear();
            let existing = by_bank.get(bank_id).map(|(_, index, _)| index);
            for blocker in blockers.iter().copied() {
                if existing.is_none_or(|map| !map.contains_key(&blocker)) {
                    scratch_new.insert(blocker);
                }
            }
            let added = scratch_new.len();
            if total_unique + added <= BANK_RELEASE_PROBES_PER_PASS {
                let (unique, index, group) = by_bank.entry(*bank_id).or_default();
                let mut indices = Vec::with_capacity(blockers.len());
                for blocker in blockers.iter().copied() {
                    let slot = *index.entry(blocker).or_insert_with(|| {
                        let next = unique.len();
                        unique.push(blocker);
                        next
                    });
                    if !indices.contains(&slot) {
                        indices.push(slot);
                    }
                }
                group.push((*id, Arc::clone(blockers), indices));
                total_unique += added;
                outcome.checked += 1;
                consumed += 1;
            } else if consumed == 0 {
                // Single entry exceeds `BANK_RELEASE_PROBES_PER_PASS` unique blockers: probe its
                // deduplicated accounts in bounded chunks so no single mutex hold exceeds the cap.
                let mut unique = Vec::with_capacity(added);
                let mut seen = AHashSet::with_capacity(added);
                for blocker in blockers.iter().copied() {
                    if seen.insert(blocker) {
                        unique.push(blocker);
                    }
                }
                oversized = Some((*id, *bank_id, Arc::clone(blockers), unique));
                outcome.checked += 1;
                consumed += 1;
                break;
            } else {
                break;
            }
        }
        outcome.deferred = candidates.len().saturating_sub(start_idx + consumed);

        if let Some((id, bank_id, blockers, unique)) = oversized {
            let mut still_held = false;
            let mut unknown = false;
            for chunk in unique.chunks(BANK_RELEASE_PROBES_PER_PASS) {
                let Some(flags) = held(bank_id, chunk) else {
                    unknown = true;
                    break;
                };
                if flags.len() < chunk.len() || flags.iter().any(|held| *held) {
                    still_held = true;
                    break;
                }
            }
            if unknown {
                outcome.unknown += 1;
            } else if !still_held {
                released.push((id, blockers));
            }
        }
        for (bank_id, (unique, _, group)) in by_bank {
            let Some(flags) = held(bank_id, &unique) else {
                outcome.unknown += group.len();
                continue;
            };
            for (id, blockers, indices) in group {
                let still_held = indices
                    .iter()
                    .any(|&idx| flags.get(idx).copied().unwrap_or(true));
                if !still_held {
                    released.push((id, blockers));
                }
            }
        }
        let mut generation_changed = false;
        if !released.is_empty() {
            let mut state = self.state.lock().unwrap();
            if state.generation == generation {
                let mut queued: Vec<u64> = Vec::new();
                for (id, waited_on) in released {
                    if state.pending_set.contains(&id) {
                        continue;
                    }
                    let Some(entry) = state.entries.get_mut(&id) else {
                        continue;
                    };
                    // Refused again, or no longer waiting, since the accounts were read.
                    let Some(wait) = entry
                        .bank_wait
                        .as_ref()
                        .filter(|wait| Arc::ptr_eq(&wait.blockers, &waited_on))
                    else {
                        continue;
                    };
                    if !Self::bundle_release_eligible(entry, current_slot) {
                        continue;
                    }
                    if entry.bank_open_target.is_some() {
                        entry.queued_by = QueuedBy::BankOpen;
                        entry.bank_release = None;
                    } else {
                        entry.queued_by = QueuedBy::BankRelease;
                        entry.bank_release = Some(BundleReleaseStamp {
                            refused_at: wait.refused_at,
                            queued_at: now,
                        });
                    }
                    queued.push(id);
                }
                // `take_job` orders the queue by priority.
                for id in queued {
                    if state.pending_set.insert(id) {
                        state.pending.push_back(id);
                        outcome.queued += 1;
                    }
                }
                self.sync_pending(&state);
            } else {
                generation_changed = true;
            }
        }
        let next_cursor = if generation_changed || outcome.deferred == 0 {
            0
        } else if outcome.unknown > 0 {
            start_idx
        } else {
            (start_idx + consumed).saturating_sub(outcome.queued)
        };
        self.bank_probe_cursor.store(next_cursor, Ordering::Relaxed);
        outcome
    }

    /// Whether a waiting entry may be queued by a bundle or bank-lock release: idle, live, with
    /// attempts and lock retries left.
    fn bundle_release_eligible(entry: &StandingEntry, current_slot: Slot) -> bool {
        !entry.in_flight
            && !entry.cancelled
            && entry.attempts_left > 0
            && entry.lock_retries_left > 0
            && current_slot <= entry.until_slot
    }

    /// Put back a taken job whose entry's blocking accounts a queued bundle (or the leader bank's
    /// locks, for a bank-lock wait) still holds, without running it: it waits for their
    /// release, keeps the touch that queued it (so the timing line of the eventual run still
    /// reports that touch), and gives the slot its execution back.
    pub fn park_bundle_blocked(&self, job: &StandingJob) -> BundleParkOutcome {
        let mut state = self.state.lock().unwrap();
        if job.generation != state.generation {
            return BundleParkOutcome::Gone;
        }
        let (cancelled, requeue) = {
            let Some(entry) = state.entries.get_mut(&job.request_id) else {
                return BundleParkOutcome::Gone;
            };
            let retouched = std::mem::replace(&mut entry.retouched, false);
            entry.in_flight = false;
            if let Some(target) = job.not_before_slot {
                entry.bank_open_target = Some(
                    entry
                        .bank_open_target
                        .map_or(target, |current| current.max(target)),
                );
                entry.queued_by = QueuedBy::BankOpen;
            }
            let cancelled = entry.cancelled;
            let requeue = !cancelled && retouched && entry.attempts_left > 0;
            if requeue {
                if let Some(followup) = entry.followup_touch.take() {
                    entry.queued_touch = Some(followup);
                }
                entry.queued_by = if entry.bank_open_target.is_some() {
                    QueuedBy::BankOpen
                } else {
                    QueuedBy::Touch
                };
                entry.bundle_release = None;
                entry.bank_release = None;
            }
            (cancelled, requeue)
        };
        if state.executions_slot == job.slot {
            state.executions_in_slot = state.executions_in_slot.saturating_sub(1);
        }
        if cancelled {
            let Some(entry) = Self::remove_locked(&mut state, job.request_id) else {
                return BundleParkOutcome::Gone;
            };
            self.publish_membership(&state);
            self.sync_pending(&state);
            return BundleParkOutcome::Cancelled(StandingNotice {
                session_id: entry.session_id,
                request_id: entry.request_id,
                attempt: entry.attempt,
                signature: entry.signature,
                removal: StandingRemoval::Cancelled,
            });
        }
        if requeue {
            if state.pending_set.insert(job.request_id) {
                state.pending.push_back(job.request_id);
            }
            self.sync_pending(&state);
        }
        BundleParkOutcome::Parked
    }

    fn publish_membership(&self, state: &RegistryState) {
        self.len.store(state.entries.len(), Ordering::Relaxed);
        self.watch
            .store(Arc::new(state.by_account.keys().copied().collect()));
    }

    fn remove_locked(state: &mut RegistryState, request_id: u64) -> Option<StandingEntry> {
        let entry = state.entries.remove(&request_id)?;
        if entry.bundle_wait.is_some() {
            state.bundle_waiters = state.bundle_waiters.saturating_sub(1);
        }
        if entry.bank_wait.is_some() {
            state.bank_waiters = state.bank_waiters.saturating_sub(1);
        }
        for account in &entry.watch {
            if let Some(ids) = state.by_account.get_mut(account) {
                ids.retain(|id| *id != request_id);
                if ids.is_empty() {
                    state.by_account.remove(account);
                    state.balances.remove(account);
                }
            }
        }
        if state.pending_set.remove(&request_id) {
            state.pending.retain(|id| *id != request_id);
        }
        Some(entry)
    }

    /// Notifier-side match: the watched accounts written by committed transactions of a
    /// leader-bank batch, each with its post-execution token balance when it is a token
    /// account (the last write in the batch wins). Reads only the lock-free snapshot; empty
    /// for every other batch.
    pub fn touched_accounts(&self, batch: &TransactionWithAccountsBatch) -> Vec<TouchedAccount> {
        if !source_is_leader_bank_write(batch.producer_source) {
            return Vec::new();
        }
        self.watched_writes(batch)
    }

    /// The watched accounts a batch's committed transactions wrote, from any producer source,
    /// with the same per-account fold as [`Self::touched_accounts`].
    pub fn watched_writes(&self, batch: &TransactionWithAccountsBatch) -> Vec<TouchedAccount> {
        if self.len.load(Ordering::Relaxed) == 0 {
            return Vec::new();
        }
        let watch = self.watch.load();
        if watch.is_empty() {
            return Vec::new();
        }
        let mut touched: Vec<TouchedAccount> = Vec::new();
        for (index, accounts) in batch.writable_accounts.iter().enumerate() {
            let committed = batch
                .commit_results
                .get(index)
                .map_or(true, |result| result.is_ok());
            if !committed {
                continue;
            }
            let tx_index = batch.transaction_index.get(index).copied().flatten();
            for account in accounts {
                if !watch.contains(&account.pubkey) {
                    continue;
                }
                let observed = TouchedAccount {
                    pubkey: account.pubkey,
                    token_balance: token_account_balance(&account.account),
                    tx_index,
                };
                match touched
                    .iter_mut()
                    .find(|seen| seen.pubkey == account.pubkey)
                {
                    Some(seen) => *seen = observed,
                    None => touched.push(observed),
                }
            }
        }
        touched
    }

    /// Record the balances of watched token accounts written by a block we replayed. Not a
    /// touch: our bank never runs on it, but the first touch of our window compares with it.
    pub fn observe_balances(&self, accounts: &[TouchedAccount]) {
        if !accounts
            .iter()
            .any(|account| account.token_balance.is_some())
        {
            return;
        }
        let mut state = self.state.lock().unwrap();
        for account in accounts {
            if let Some(balance) = account.token_balance {
                if state.by_account.contains_key(&account.pubkey) {
                    state.balances.insert(account.pubkey, balance);
                }
            }
        }
    }

    /// [`Self::touch_observed`] for writes with no balance information: every write counts
    /// as a touch under `min_move_bps == 0`, and as a balance-less write otherwise.
    #[cfg(test)]
    pub fn touch(&self, slot: Slot, accounts: &[Pubkey]) -> usize {
        let accounts: Vec<TouchedAccount> = accounts
            .iter()
            .map(|pubkey| TouchedAccount {
                pubkey: *pubkey,
                token_balance: None,
                tx_index: None,
            })
            .collect();
        self.touch_observed(slot, &accounts, Instant::now()).queued
    }

    /// Schedule eligible clock watchers once per target leader bank. In-flight entries
    /// defer the new request until their current attempt completes.
    pub fn queue_bank_open(&self, target_slot: Slot, at: Instant) -> usize {
        let mut state = self.state.lock().unwrap();
        let Some(ids) = state.by_account.get(&BANK_OPEN_WATCH).cloned() else {
            return 0;
        };
        let mut queued = 0usize;
        for id in ids {
            let pending = state.pending_set.contains(&id);
            let Some(entry) = state.entries.get_mut(&id) else {
                continue;
            };
            if !entry.bank_open
                || entry.cancelled
                || entry.attempts_left == 0
                || target_slot > entry.until_slot
                || entry.bank_open_queued_slot >= target_slot
                || entry.cost_wait.is_some()
            {
                continue;
            }
            entry.bank_open_queued_slot = target_slot;
            entry.bank_open_target = Some(target_slot);
            entry.queued_by = QueuedBy::BankOpen;
            entry.bundle_release = None;
            entry.bank_release = None;
            entry.queued_touch = Some(TouchStamp {
                at,
                slot: target_slot,
                tx_index: None,
            });
            entry.followup_touch = None;
            queued += 1;
            if entry.in_flight {
                entry.retouched = true;
                continue;
            }
            if !pending && state.pending_set.insert(id) {
                state.pending.push_back(id);
            }
        }
        self.sync_pending(&state);
        queued
    }

    pub fn touch_observed(
        &self,
        slot: Slot,
        accounts: &[TouchedAccount],
        at: Instant,
    ) -> TouchOutcome {
        let mut state = self.state.lock().unwrap();
        let mut outcome = TouchOutcome::default();
        let mut ids: Vec<u64> = Vec::new();
        for account in accounts {
            if let Some(watchers) = state.by_account.get(&account.pubkey) {
                ids.extend(watchers.iter().copied());
            }
        }
        ids.sort_unstable();
        ids.dedup();
        // Each token balance move against the last balance seen for the account.
        let moves: Vec<(Pubkey, i128)> = accounts
            .iter()
            .filter_map(|account| {
                let balance = account.token_balance?;
                let previous = *state.balances.get(&account.pubkey)?;
                Some((account.pubkey, i128::from(balance) - i128::from(previous)))
            })
            .collect();
        let mut newly_queued: Vec<(TouchDirection, u64)> = Vec::new();
        for id in ids {
            let pending = state.pending_set.contains(&id);
            let Some(entry) = state.entries.get_mut(&id) else {
                continue;
            };
            if entry.cancelled || entry.attempts_left == 0 || slot > entry.until_slot {
                continue;
            }
            let stamp = TouchStamp {
                at,
                slot,
                tx_index: accounts
                    .iter()
                    .filter(|account| entry.watch.binary_search(&account.pubkey).is_ok())
                    .filter_map(|account| account.tx_index)
                    .min(),
            };
            if (pending || entry.in_flight)
                && entry.queued_touch.is_some()
                && entry.followup_touch.is_none()
            {
                entry.followup_touch = Some(stamp);
            }
            if !entry.note_touch(accounts, self.min_move_bps) {
                outcome.filtered += 1;
                continue;
            }
            let direction = touch_direction(entry.legs.as_ref(), &moves);
            if entry.in_flight {
                entry.retouched = true;
                // The running job copied its own direction; this one is the replay's.
                entry.queued_direction = direction;
                continue;
            }
            if entry.cost_wait.is_some() {
                entry.queued_touch = Some(stamp);
                entry.queued_direction = direction;
                continue;
            }
            if state.pending_set.insert(id) {
                if let Some(entry) = state.entries.get_mut(&id) {
                    entry.queued_touch = Some(stamp);
                    entry.followup_touch = None;
                    entry.queued_direction = direction;
                    entry.queued_by = QueuedBy::Touch;
                    entry.bundle_release = None;
                    entry.bank_release = None;
                }
                newly_queued.push((direction, id));
                outcome.queued += 1;
            }
        }
        // Favoured entries first, disfavoured last; ids keep their order within each.
        newly_queued.sort_by_key(|(direction, _)| direction.queue_rank());
        state
            .pending
            .extend(newly_queued.into_iter().map(|(_, id)| id));
        for account in accounts {
            if let Some(balance) = account.token_balance {
                state.balances.insert(account.pubkey, balance);
            }
        }
        self.sync_pending(&state);
        outcome
    }

    /// Select an eligible entry within the slot budget. Defer disfavored directions,
    /// then prefer higher priorities and break ties in queue order.
    #[cfg(test)]
    pub fn take_job(&self, slot: Slot) -> Option<StandingJob> {
        self.take_job_with_refund_policy(slot, true)
    }

    pub fn take_job_with_refund_policy(
        &self,
        slot: Slot,
        refund_wakes_enabled: bool,
    ) -> Option<StandingJob> {
        let mut state = self.state.lock().unwrap();
        if !refund_wakes_enabled {
            Self::disable_cost_refund_wakes_locked(&mut state, Instant::now(), slot);
            Self::disable_bank_release_wakes_locked(&mut state);
        }
        if state.executions_slot != slot {
            state.executions_slot = slot;
            state.executions_in_slot = 0;
        }
        if state.executions_in_slot >= STANDING_MAX_EXECUTIONS_PER_SLOT {
            if !state.pending.is_empty() && state.budget_exhausted_slot != slot {
                state.budget_exhausted_slot = slot;
                state.budget_exhaustion = Some(BudgetExhaustion {
                    slot,
                    pending: state.pending.len(),
                });
            }
            self.sync_pending(&state);
            return None;
        }
        while let Some(index) = Self::next_pending_index(&state) {
            let id = state.pending.remove(index).expect("index from the queue");
            state.pending_set.remove(&id);
            let Some(entry) = state.entries.get_mut(&id) else {
                continue;
            };
            if entry.cancelled
                || entry.attempts_left == 0
                || slot > entry.until_slot
                || entry.cost_wait.is_some()
            {
                continue;
            }
            entry.in_flight = true;
            entry.retouched = false;
            entry.timed_retry = None;
            let not_before_slot = if entry.queued_by == QueuedBy::BankOpen {
                entry.bank_open_target.take()
            } else {
                entry.bank_open_target = None;
                None
            };
            state.executions_in_slot += 1;
            let entry = state.entries.get(&id).expect("just visited");
            let job = StandingJob {
                generation: state.generation,
                session_id: entry.session_id,
                request_id: entry.request_id,
                tx: Arc::clone(&entry.tx),
                threshold_bps: entry.threshold_bps,
                attempt: entry.attempt + 1,
                slot,
                until_slot: entry.until_slot,
                prepared: entry.prepared.clone(),
                queued_touch: entry.queued_touch,
                direction: entry.queued_direction,
                priority: entry.priority,
                taken_at: Instant::now(),
                queued_by: entry.queued_by,
                bundle_release: entry.bundle_release,
                #[cfg(test)]
                cost_refund_stamp: entry.cost_refund_stamp,
                bundle_blockers: entry
                    .bundle_wait
                    .as_ref()
                    .map(|wait| Arc::clone(&wait.blockers)),
                #[cfg(test)]
                bank_release: entry.bank_release,
                bank_blockers: entry
                    .bank_wait
                    .as_ref()
                    .map(|wait| (wait.bank_id, Arc::clone(&wait.blockers))),
                not_before_slot,
            };
            self.sync_pending(&state);
            return Some(job);
        }
        self.sync_pending(&state);
        None
    }

    /// The queue position [`Self::take_job`] takes next: not disfavoured first, then the highest
    /// priority, then the earliest queued. Entries that left the registry sort first so they are
    /// cleared out.
    fn next_pending_index(state: &RegistryState) -> Option<usize> {
        state
            .pending
            .iter()
            .enumerate()
            .min_by_key(|(index, id)| match state.entries.get(id) {
                None => (0u8, Reverse(u64::MAX), *index),
                Some(entry) => (
                    1 + u8::from(entry.queued_direction == TouchDirection::Disfavored),
                    Reverse(entry.priority),
                    *index,
                ),
            })
            .map(|(index, _)| index)
    }

    /// The per-slot execution budget ran out with work queued since the last call: at most once
    /// per slot.
    pub fn take_budget_exhaustion(&self) -> Option<BudgetExhaustion> {
        self.state.lock().unwrap().budget_exhaustion.take()
    }

    /// Record the outcome of a job. The returned completion says which attempt the result
    /// reports and whether the entry is still registered.
    #[cfg(test)]
    pub fn complete_job(
        &self,
        job: &StandingJob,
        result: &LeaderSubmitTransactionResult,
        current_slot: Slot,
        now: Instant,
    ) -> StandingCompletion {
        self.complete_job_with_wake_policy(job, result, current_slot, now, true)
    }

    /// Record the outcome and gate new bank-lock release waits on live BAM ownership.
    pub fn complete_job_with_wake_policy(
        &self,
        job: &StandingJob,
        result: &LeaderSubmitTransactionResult,
        current_slot: Slot,
        now: Instant,
        bank_release_wakes_enabled: bool,
    ) -> StandingCompletion {
        let mut state = self.state.lock().unwrap();
        let Some(entry) = (job.generation == state.generation)
            .then(|| state.entries.get_mut(&job.request_id))
            .flatten()
        else {
            // Cleared underneath the execution (session replaced): nothing to keep.
            return StandingCompletion {
                attempt: job.attempt,
                standing: false,
                removal: Some(StandingRemoval::Cancelled),
                followup_touch: None,
                cost_retry_scheduled: false,
            };
        };
        entry.in_flight = false;
        entry.attempt = job.attempt;
        // The follow-up belongs to this execution; a retouch replay starts from it.
        let followup_touch = entry.followup_touch.take();
        entry.queued_touch = if entry.retouched {
            followup_touch
        } else {
            None
        };
        if !entry.retouched {
            entry.queued_direction = TouchDirection::Unknown;
        }
        // A lock timeout executed nothing: charge the lock-retry budget instead of the
        // client's attempts while it lasts.
        let lock_timeout =
            result.status == SubmitTransactionStatus::AccountInUse && entry.lock_retries_left > 0;
        // So did a cost-limit refusal: it draws on its own retry budget (charged when the retry
        // is scheduled below) while that lasts.
        let cost_refusal = !lock_timeout
            && is_cost_limit_refusal(result.status, result.err.as_deref())
            && entry.cost_retries_left > 0;
        if lock_timeout {
            entry.lock_retries_left -= 1;
        } else if !cost_refusal {
            entry.attempts_left = entry.attempts_left.saturating_sub(1);
        }
        if cost_refusal && !entry.retouched {
            entry.queued_direction = job.direction;
        }
        let retryable = status_is_retryable(result.status, result.err.as_deref());
        let removal = if result.status == SubmitTransactionStatus::Success {
            Some(StandingRemoval::Landed)
        } else if entry.cancelled {
            Some(StandingRemoval::Cancelled)
        } else if !retryable {
            Some(StandingRemoval::Terminal)
        } else if entry.attempts_left == 0 {
            Some(StandingRemoval::AttemptsExhausted)
        } else if current_slot > entry.until_slot {
            Some(StandingRemoval::Expired)
        } else {
            None
        };
        let id = job.request_id;
        if (lock_timeout || cost_refusal) && state.executions_slot == job.slot {
            // Nothing ran on the bank: give the slot its execution back.
            state.executions_in_slot = state.executions_in_slot.saturating_sub(1);
        }
        if removal.is_none() {
            self.settle_lock_wait(
                &mut state,
                id,
                result,
                lock_timeout,
                now,
                bank_release_wakes_enabled,
            );
        }
        let mut cost_retry_scheduled = false;
        if removal.is_some() {
            Self::remove_locked(&mut state, id);
            self.publish_membership(&state);
        } else if state.entries[&id].retouched
            && !(cost_refusal && result.cost_refund_watch.is_some())
        {
            if let Some(entry) = state.entries.get_mut(&id) {
                entry.retouched = false;
                // A cost-limit refusal queued again by a touch still spends a cost-limit retry
                // (a lock timeout already spent its lock retry above): otherwise a full block
                // whose commits keep touching the entry re-runs it without bound.
                if cost_refusal {
                    entry.cost_retries_left = entry.cost_retries_left.saturating_sub(1);
                    cost_retry_scheduled = true;
                }
            }
            if state.pending_set.insert(id) {
                state.pending.push_back(id);
            }
        } else if lock_timeout {
            // With the bank-lock wake off, a refusal on the bank's own locks takes the timed
            // holder retries: its holder may release without touching the entry.
            let untouched = result.untouched_lock_conflict
                || (!self.bank_release_wake && result.bank_lock_blockers.is_some());
            if let Some(entry) = state.entries.get_mut(&id) {
                if let Some(delay) = entry.lock_retry_delay(self.lock_retry, untouched) {
                    entry.timed_retry = Some(TimedRetry {
                        at: now + delay,
                        queued_by: QueuedBy::LockRetry,
                    });
                }
            }
        } else if cost_refusal {
            let slot = if result.slot == 0 {
                job.slot
            } else {
                result.slot
            };
            if let Some(entry) = state.entries.get_mut(&id) {
                if let Some(delay) = entry.cost_limit_retry_delay(slot) {
                    entry.timed_retry = Some(TimedRetry {
                        at: now + delay,
                        queued_by: QueuedBy::CostLimitRetry,
                    });
                    entry.cost_wait = result.cost_refund_watch.clone().map(|watch| CostWait {
                        identity: Arc::new(()),
                        watch,
                        refused_at: now,
                    });
                    entry.retouched = false;
                    cost_retry_scheduled = true;
                }
            }
        }
        self.sync_pending(&state);
        StandingCompletion {
            attempt: job.attempt,
            standing: removal.is_none(),
            removal,
            followup_touch,
            cost_retry_scheduled,
        }
    }

    /// After a completed execution of a still-standing entry: wait for a bundle release when it
    /// was refused on a queued bundle's locks, or for a bank-lock release when it was refused on
    /// the leader bank's own locks, with that wake on and lock retries left (a refusal that
    /// spends the last one waits for touches, like any lock timeout then); stop waiting after
    /// any other outcome. A waiting entry takes no timed lock retry
    /// ([`StandingEntry::lock_retry_delay`]).
    fn settle_lock_wait(
        &self,
        state: &mut RegistryState,
        id: u64,
        result: &LeaderSubmitTransactionResult,
        lock_timeout: bool,
        now: Instant,
        bank_release_wakes_enabled: bool,
    ) {
        let Some(entry) = state.entries.get_mut(&id) else {
            return;
        };
        // The next execution is queued by a touch unless a lock retry or a release says so, or a
        // bank opening queued it while this one ran.
        entry.queued_by = if entry.bank_open_target.is_some() {
            QueuedBy::BankOpen
        } else {
            QueuedBy::Touch
        };
        entry.bundle_release = None;
        entry.bank_release = None;
        entry.cost_refund_stamp = None;
        entry.cost_wait = None;
        let may_wait = lock_timeout && entry.lock_retries_left > 0;
        let bundle_wait = (self.bundle_release_wake
            && may_wait
            && !result.bundle_lock_blockers.is_empty())
        .then(|| BundleWait {
            blockers: result.bundle_lock_blockers.as_slice().into(),
            refused_at: now,
        });
        let bank_wait = match (result.bank_lock_blockers.as_deref(), result.bank_id) {
            (Some(blockers), Some(bank_id))
                if bundle_wait.is_none()
                    && self.bank_release_wake
                    && bank_release_wakes_enabled
                    && may_wait =>
            {
                Some(BankWait {
                    bank_id,
                    blockers: blockers.into(),
                    refused_at: now,
                })
            }
            _ => None,
        };
        let (was_bundle_waiting, was_bank_waiting) =
            (entry.bundle_wait.is_some(), entry.bank_wait.is_some());
        if bundle_wait.is_some() || was_bundle_waiting {
            self.set_bundle_wait(state, id, bundle_wait);
        }
        if bank_wait.is_some() || was_bank_waiting {
            self.set_bank_wait(state, id, bank_wait);
        }
    }

    /// Withdraw an entry. `Some` carries the notice to send when the entry was idle; an
    /// in-flight entry is removed by its running execution's completion instead, and an unknown
    /// id needs no answer.
    pub fn cancel(&self, session_id: StreamSessionId, request_id: u64) -> Option<StandingNotice> {
        let mut state = self.state.lock().unwrap();
        let entry = state.entries.get_mut(&request_id)?;
        if entry.session_id != session_id {
            return None;
        }
        if entry.in_flight {
            entry.cancelled = true;
            return None;
        }
        let entry = Self::remove_locked(&mut state, request_id)?;
        self.publish_membership(&state);
        self.sync_pending(&state);
        Some(StandingNotice {
            session_id: entry.session_id,
            request_id,
            attempt: entry.attempt,
            signature: entry.signature,
            removal: StandingRemoval::Cancelled,
        })
    }

    /// Remove every idle entry whose `until_slot` is behind `current_slot`.
    pub fn expire(&self, current_slot: Slot) -> Vec<StandingNotice> {
        let mut state = self.state.lock().unwrap();
        let expired: Vec<u64> = state
            .entries
            .values()
            .filter(|entry| !entry.in_flight && current_slot > entry.until_slot)
            .map(|entry| entry.request_id)
            .collect();
        if expired.is_empty() {
            return Vec::new();
        }
        let mut notices = Vec::with_capacity(expired.len());
        for id in expired {
            if let Some(entry) = Self::remove_locked(&mut state, id) {
                notices.push(StandingNotice {
                    session_id: entry.session_id,
                    request_id: id,
                    attempt: entry.attempt,
                    signature: entry.signature,
                    removal: StandingRemoval::Expired,
                });
            }
        }
        self.publish_membership(&state);
        self.sync_pending(&state);
        notices
    }

    /// Withdraw the old bank generation and reset balances, queues and execution budgets.
    /// In-flight jobs report their own final result; idle entries receive cancellation now.
    pub fn reset_for_handoff(&self) -> Vec<StandingNotice> {
        let mut state = self.state.lock().unwrap();
        let notices = state
            .entries
            .values()
            .filter(|entry| !entry.in_flight)
            .map(|entry| StandingNotice {
                session_id: entry.session_id,
                request_id: entry.request_id,
                attempt: entry.attempt,
                signature: entry.signature.clone(),
                removal: StandingRemoval::Cancelled,
            })
            .collect();
        let generation = state.generation.wrapping_add(1);
        *state = RegistryState {
            generation,
            ..RegistryState::default()
        };
        self.publish_membership(&state);
        self.sync_pending(&state);
        notices
    }

    /// Drop everything (session replaced or stream closed). No notices: the session that
    /// registered the entries is gone.
    pub fn clear(&self) -> usize {
        let mut state = self.state.lock().unwrap();
        let count = state.entries.len();
        let generation = state.generation.wrapping_add(1);
        *state = RegistryState {
            generation,
            ..RegistryState::default()
        };
        self.publish_membership(&state);
        self.sync_pending(&state);
        count
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_core::tx_submit_api::{PreparedInstruction, PreparedTokenAccount},
        solana_ledger::blockstore_processor::{TransactionAccountInfo, TransactionLeaderStatus},
    };

    fn result(status: SubmitTransactionStatus, err: Option<&str>) -> LeaderSubmitTransactionResult {
        LeaderSubmitTransactionResult {
            bank_id: None,
            status,
            slot: 10,
            units_consumed: 0,
            profit_lamports: None,
            net_profit_lamports: None,
            cost_refund_watch: None,
            err: err.map(str::to_string),
            failure_provenance: None,
            signature: Some("sig".to_string()),
            untouched_lock_conflict: false,
            bundle_lock_blockers: Vec::new(),
            bank_lock_blockers: None,
        }
    }

    fn policy(until_slot: Slot, max_attempts: u32, watch: &[u8]) -> StandingPolicy {
        StandingPolicy {
            until_slot,
            max_attempts,
            watch: watch
                .iter()
                .map(|byte| Pubkey::new_from_array([*byte; 32]))
                .collect(),
        }
    }

    fn register(registry: &StandingRegistry, id: u64, policy: StandingPolicy) {
        registry
            .register(
                [1; 16],
                id,
                Arc::new(vec![id as u8]),
                0,
                policy,
                Some(format!("sig{id}")),
                10,
            )
            .unwrap();
    }

    #[test]
    fn alpenglow_handoff_cancels_old_generation_and_resets_budget() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(160, 5, &[7]));
        register(&registry, 2, policy(160, 5, &[8]));
        registry.touch(150, &[Pubkey::new_from_array([7; 32])]);
        let old_job = registry.take_job(150).unwrap();
        registry.state.lock().unwrap().executions_in_slot = STANDING_MAX_EXECUTIONS_PER_SLOT;
        let notices = registry.reset_for_handoff();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].request_id, 2);
        assert_eq!(notices[0].removal, StandingRemoval::Cancelled);
        assert!(registry.is_empty());
        assert_eq!(registry.pending_hint(), 0);
        assert!(registry.watch.load().is_empty());
        // A new policy in the rewound slot range works, including a reused request id.
        registry
            .register(
                Default::default(),
                1,
                Arc::new(vec![]),
                0,
                policy(104, 5, &[7]),
                None,
                101,
            )
            .unwrap();
        registry.touch(101, &[Pubkey::new_from_array([7; 32])]);
        let new_job = registry.take_job(101).unwrap();
        let completion = registry.complete_job(
            &old_job,
            &result(SubmitTransactionStatus::Success, None),
            150,
            Instant::now(),
        );
        assert_eq!(completion.removal, Some(StandingRemoval::Cancelled));
        assert_eq!(
            registry.len(),
            1,
            "old result cannot remove the new generation's request"
        );
        let completion = registry.complete_job(
            &new_job,
            &result(
                SubmitTransactionStatus::ExecutionFailed,
                Some("Custom(6001)"),
            ),
            101,
            Instant::now(),
        );
        assert!(completion.standing);
        assert!(registry.expire(104).is_empty());
        assert_eq!(registry.expire(105).len(), 1);
    }

    #[test]
    fn touch_queues_watchers_and_execution_keeps_entry_until_it_lands() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(14, 3, &[7, 8]));
        register(&registry, 2, policy(14, 3, &[9]));
        assert_eq!(registry.len(), 2);

        assert_eq!(registry.touch(10, &[Pubkey::new_from_array([8; 32])]), 1);
        assert_eq!(registry.touch(10, &[Pubkey::new_from_array([8; 32])]), 0);
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.request_id, 1);
        assert_eq!(job.attempt, 1);
        assert!(registry.take_job(10).is_none());

        // Touched while in flight: runs once more after this execution.
        assert_eq!(registry.touch(10, &[Pubkey::new_from_array([7; 32])]), 0);
        let completion = registry.complete_job(
            &job,
            &result(
                SubmitTransactionStatus::ExecutionFailed,
                Some("Custom(6001)"),
            ),
            10,
            Instant::now(),
        );
        assert_eq!(
            (completion.attempt, completion.standing, completion.removal),
            (1, true, None)
        );
        // The second touch (while queued) is this execution's follow-up, and the replay starts
        // from it.
        let followup = completion.followup_touch.expect("follow-up recorded");
        assert_eq!(followup.slot, 10);
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.attempt, 2);
        assert_eq!(job.queued_touch, Some(followup));
        let completion = registry.complete_job(
            &job,
            &result(SubmitTransactionStatus::Success, None),
            10,
            Instant::now(),
        );
        assert_eq!(completion.removal, Some(StandingRemoval::Landed));
        assert!(!completion.standing);
        assert_eq!(registry.len(), 1);
        assert!(
            !registry
                .watch
                .load()
                .contains(&Pubkey::new_from_array([7; 32]))
        );
        assert!(
            registry
                .watch
                .load()
                .contains(&Pubkey::new_from_array([9; 32]))
        );
    }

    #[test]
    fn clock_watchers_run_at_the_top_of_each_leader_bank_of_their_span() {
        let registry = StandingRegistry::default();
        let mut bank_open = policy(14, 5, &[7]);
        bank_open.watch.push(BANK_OPEN_WATCH);
        register(&registry, 1, bank_open);
        // An ordinary entry is never queued by a bank opening.
        register(&registry, 2, policy(14, 5, &[8]));
        let at = Instant::now();

        assert_eq!(registry.queue_bank_open(11, at), 1);
        // Once per bank: the creation of the bank the freeze already queued adds nothing.
        assert_eq!(registry.queue_bank_open(11, at), 0);
        let job = registry.take_job(10).unwrap();
        assert_eq!(
            (job.request_id, job.queued_by, job.not_before_slot),
            (1, QueuedBy::BankOpen, Some(11))
        );
        assert!(registry.take_job(10).is_none());
        // The next bank opens while this execution runs: it runs again, for that bank.
        assert_eq!(registry.queue_bank_open(12, at), 1);
        registry.complete_job(
            &job,
            &result(
                SubmitTransactionStatus::ExecutionFailed,
                Some("Custom(6001)"),
            ),
            11,
            Instant::now(),
        );
        let job = registry.take_job(11).unwrap();
        assert_eq!(
            (job.queued_by, job.not_before_slot),
            (QueuedBy::BankOpen, Some(12))
        );
        registry.complete_job(
            &job,
            &result(
                SubmitTransactionStatus::ExecutionFailed,
                Some("Custom(6001)"),
            ),
            12,
            Instant::now(),
        );
        // A touch queues it as before, with no bank to wait for.
        assert_eq!(registry.touch(12, &[Pubkey::new_from_array([7; 32])]), 1);
        let job = registry.take_job(12).unwrap();
        assert_eq!(
            (job.queued_by, job.not_before_slot),
            (QueuedBy::Touch, None)
        );
        registry.complete_job(
            &job,
            &result(
                SubmitTransactionStatus::ExecutionFailed,
                Some("Custom(6001)"),
            ),
            12,
            Instant::now(),
        );
        // A touch-queued entry is moved to the opening bank.
        assert_eq!(registry.touch(12, &[Pubkey::new_from_array([7; 32])]), 1);
        assert_eq!(registry.queue_bank_open(13, at), 1);
        let job = registry.take_job(12).unwrap();
        assert_eq!(
            (job.queued_by, job.not_before_slot),
            (QueuedBy::BankOpen, Some(13))
        );
        registry.complete_job(
            &job,
            &result(
                SubmitTransactionStatus::ExecutionFailed,
                Some("Custom(6001)"),
            ),
            13,
            Instant::now(),
        );
        // Past the span nothing is queued.
        assert_eq!(registry.queue_bank_open(15, at), 0);
        assert!(registry.take_job(13).is_none());
    }

    #[test]
    fn attempts_exhaust_and_terminal_errors_remove() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(14, 1, &[7]));
        register(&registry, 2, policy(14, 5, &[7]));
        assert_eq!(registry.touch(10, &[Pubkey::new_from_array([7; 32])]), 2);

        let job = registry.take_job(10).unwrap();
        let completion = registry.complete_job(
            &job,
            &result(
                SubmitTransactionStatus::ExecutionFailed,
                Some("Custom(6000)"),
            ),
            10,
            Instant::now(),
        );
        assert_eq!(completion.removal, Some(StandingRemoval::AttemptsExhausted));

        let job = registry.take_job(10).unwrap();
        assert_eq!(job.request_id, 2);
        let completion = registry.complete_job(
            &job,
            &result(
                SubmitTransactionStatus::ExecutionFailed,
                Some("AlreadyProcessed"),
            ),
            10,
            Instant::now(),
        );
        assert_eq!(completion.removal, Some(StandingRemoval::Terminal));
        assert!(registry.is_empty());
        assert!(registry.watch.load().is_empty());
    }

    #[test]
    fn expiry_cancel_and_clear() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(12, 3, &[7]));
        register(&registry, 2, policy(20, 3, &[7]));
        register(&registry, 3, policy(20, 3, &[8]));

        // A touch past until_slot does not queue, and expiry notices the idle entry.
        assert_eq!(registry.touch(13, &[Pubkey::new_from_array([7; 32])]), 1);
        let notices = registry.expire(13);
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].request_id, 1);
        assert_eq!(notices[0].removal, StandingRemoval::Expired);

        // Cancelling an idle entry answers at once; an in-flight one answers on completion.
        let job = registry.take_job(13).unwrap();
        assert_eq!(job.request_id, 2);
        assert!(registry.cancel([1; 16], 2).is_none());
        let completion = registry.complete_job(
            &job,
            &result(
                SubmitTransactionStatus::ExecutionFailed,
                Some("Custom(6001)"),
            ),
            13,
            Instant::now(),
        );
        assert_eq!(completion.removal, Some(StandingRemoval::Cancelled));
        let notice = registry.cancel([1; 16], 3).unwrap();
        assert_eq!(notice.removal, StandingRemoval::Cancelled);
        assert!(registry.cancel([2; 16], 3).is_none());
        assert!(registry.is_empty());

        register(&registry, 4, policy(20, 3, &[8]));
        assert_eq!(registry.clear(), 1);
        assert!(registry.is_empty());
    }

    #[test]
    fn registration_limits() {
        let registry = StandingRegistry::default();
        assert_eq!(
            registry.register(
                [1; 16],
                1,
                Arc::new(vec![]),
                0,
                policy(20, 3, &[]),
                None,
                10
            ),
            Err("standing policy watches no accounts")
        );
        assert_eq!(
            registry.register(
                [1; 16],
                1,
                Arc::new(vec![]),
                0,
                policy(9, 3, &[7]),
                None,
                10
            ),
            Err("standing policy already expired")
        );
        assert_eq!(
            registry.register(
                [1; 16],
                1,
                Arc::new(vec![]),
                0,
                policy(20, 0, &[7]),
                None,
                10
            ),
            Err("standing policy allows no attempts")
        );
        for id in 0..STANDING_MAX_ENTRIES as u64 {
            register(&registry, id, policy(20, 1000, &[7]));
        }
        assert_eq!(
            registry.register(
                [1; 16],
                9999,
                Arc::new(vec![]),
                0,
                policy(20, 3, &[7]),
                None,
                10
            ),
            Err("standing registry full")
        );
        assert_eq!(
            registry.touch(10, &[Pubkey::new_from_array([7; 32])]),
            STANDING_MAX_ENTRIES
        );
        let mut taken = 0;
        while registry.take_job(10).is_some() {
            taken += 1;
        }
        assert_eq!(taken as u32, STANDING_MAX_EXECUTIONS_PER_SLOT);
        // Reported once for the slot, with what was left queued.
        assert_eq!(
            registry.take_budget_exhaustion(),
            Some(BudgetExhaustion {
                slot: 10,
                pending: STANDING_MAX_ENTRIES - STANDING_MAX_EXECUTIONS_PER_SLOT as usize,
            })
        );
        assert!(registry.take_job(10).is_none());
        assert_eq!(registry.take_budget_exhaustion(), None);
        // The budget resets with the slot.
        assert!(registry.take_job(11).is_some());
    }

    #[test]
    fn a_touch_runs_the_most_valuable_copy_first_and_the_disfavoured_last() {
        // A single touch can admit several priorities at once.
        let registry = StandingRegistry::default();
        for (id, priority) in [(1u64, 0u64), (2, 1), (3, 20), (4, 1)] {
            registry
                .register_with_priority(
                    [1; 16],
                    id,
                    Arc::new(vec![id as u8]),
                    0,
                    policy(20, 3, &[7]),
                    None,
                    10,
                    priority,
                    None,
                )
                .unwrap();
        }
        assert_eq!(registry.touch(10, &[Pubkey::new_from_array([7; 32])]), 4);
        let mut order = Vec::new();
        while let Some(job) = registry.take_job(10) {
            order.push((job.request_id, job.priority));
        }
        assert_eq!(order, [(3, 20), (2, 1), (4, 1), (1, 0)]);

        // A disfavoured entry yields to every other whatever its priority.
        let mut state = registry.state.lock().unwrap();
        for id in [1u64, 3] {
            state.entries.get_mut(&id).unwrap().in_flight = false;
            state.pending.push_back(id);
            state.pending_set.insert(id);
        }
        state.entries.get_mut(&3).unwrap().queued_direction = TouchDirection::Disfavored;
        drop(state);
        assert_eq!(registry.take_job(11).unwrap().request_id, 1);
        assert_eq!(registry.take_job(11).unwrap().request_id, 3);
    }

    #[test]
    fn retryable_statuses() {
        assert!(status_is_retryable(
            SubmitTransactionStatus::ExecutionFailed,
            Some("Custom(6001)")
        ));
        assert!(!status_is_retryable(
            SubmitTransactionStatus::ExecutionFailed,
            Some("AlreadyProcessed")
        ));
        assert!(!status_is_retryable(
            SubmitTransactionStatus::ExecutionFailed,
            Some("BlockhashNotFound")
        ));
        assert!(status_is_retryable(
            SubmitTransactionStatus::TooCloseToEndOfSlot,
            None
        ));
        assert!(status_is_retryable(
            SubmitTransactionStatus::RecordFailed,
            None
        ));
        assert!(!status_is_retryable(
            SubmitTransactionStatus::CommitFailed,
            None
        ));
        assert!(!status_is_retryable(SubmitTransactionStatus::Success, None));
        // The early sources are what the banking and bundle consumers actually send for a
        // recorded transaction; the committer sources are kept for the case where the early
        // batch was skipped.
        assert!(source_is_leader_bank_write(
            TxWithAccountsProducerSource::LeaderBankingEarly
        ));
        assert!(source_is_leader_bank_write(
            TxWithAccountsProducerSource::LeaderBundleEarly
        ));
        assert!(source_is_leader_bank_write(
            TxWithAccountsProducerSource::LeaderBankingCommitter
        ));
        assert!(source_is_leader_bank_write(
            TxWithAccountsProducerSource::LeaderBundleCommitter
        ));
        assert!(source_is_leader_bank_write(
            TxWithAccountsProducerSource::TxSubmitApi
        ));
        assert!(!source_is_leader_bank_write(
            TxWithAccountsProducerSource::ReplayBlockstore
        ));
    }

    fn lock_timeout() -> LeaderSubmitTransactionResult {
        result(
            SubmitTransactionStatus::AccountInUse,
            Some("account in use for the whole retry window"),
        )
    }

    fn executions_in_slot(registry: &StandingRegistry) -> (Slot, u32) {
        let state = registry.state.lock().unwrap();
        (state.executions_slot, state.executions_in_slot)
    }

    #[test]
    fn a_lock_timeout_spends_no_attempt_and_requeues_after_the_delay() {
        let registry = StandingRegistry::default().with_lock_retry(true);
        register(&registry, 1, policy(14, 1, &[7]));
        let t0 = Instant::now();
        assert_eq!(registry.touch(10, &[Pubkey::new_from_array([7; 32])]), 1);
        let job = registry.take_job(10).unwrap();
        let completion = registry.complete_job(&job, &lock_timeout(), 10, t0);
        // Still standing, and its only attempt is intact.
        assert_eq!(
            completion,
            StandingCompletion {
                attempt: 1,
                standing: true,
                removal: None,
                followup_touch: None,
                cost_retry_scheduled: false,
            }
        );
        // Not runnable before the delay; the executor learns when to wake.
        assert!(registry.take_job(10).is_none());
        assert_eq!(registry.requeue_lock_retries(t0), 0);
        assert_eq!(
            registry.next_lock_retry_in(t0),
            Some(STANDING_LOCK_RETRY_DELAY)
        );
        assert_eq!(
            registry.requeue_lock_retries(t0 + STANDING_LOCK_RETRY_DELAY),
            1
        );
        assert_eq!(registry.next_lock_retry_in(t0), None);
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.attempt, 2);
        let completion = registry.complete_job(
            &job,
            &result(SubmitTransactionStatus::Success, None),
            10,
            t0 + STANDING_LOCK_RETRY_DELAY,
        );
        assert_eq!(completion.removal, Some(StandingRemoval::Landed));
    }

    #[test]
    fn a_touch_during_a_lock_backoff_queues_the_entry_at_once() {
        let registry = StandingRegistry::default().with_lock_retry(true);
        register(&registry, 1, policy(14, 3, &[7]));
        let t0 = Instant::now();
        let watched = [Pubkey::new_from_array([7; 32])];
        assert_eq!(registry.touch(10, &watched), 1);
        let job = registry.take_job(10).unwrap();
        registry.complete_job(&job, &lock_timeout(), 10, t0);
        // The lock holder's commit touches the pool before the delay runs out.
        assert_eq!(registry.touch(10, &watched), 1);
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.attempt, 2);
        // The touch consumed the scheduled retry: nothing is left to requeue.
        assert_eq!(registry.next_lock_retry_in(t0), None);
        assert_eq!(
            registry.requeue_lock_retries(t0 + STANDING_LOCK_RETRY_DELAY),
            0
        );
    }

    #[test]
    fn lock_timeouts_count_against_attempts_once_their_budget_is_spent() {
        let registry = StandingRegistry::default().with_lock_retry(true);
        register(&registry, 1, policy(14, 1, &[7]));
        let mut now = Instant::now();
        assert_eq!(registry.touch(10, &[Pubkey::new_from_array([7; 32])]), 1);
        for _ in 0..STANDING_MAX_LOCK_RETRIES {
            let job = registry.take_job(10).unwrap();
            let completion = registry.complete_job(&job, &lock_timeout(), 10, now);
            assert!(completion.standing);
            now += STANDING_LOCK_RETRY_DELAY;
            assert_eq!(registry.requeue_lock_retries(now), 1);
        }
        // Budget spent: the next timeout is an ordinary attempt, and this entry had one.
        let job = registry.take_job(10).unwrap();
        let completion = registry.complete_job(&job, &lock_timeout(), 10, now);
        assert_eq!(completion.removal, Some(StandingRemoval::AttemptsExhausted));
        assert!(registry.is_empty());
    }

    fn cost_limit_refusal(slot: Slot) -> LeaderSubmitTransactionResult {
        LeaderSubmitTransactionResult {
            slot,
            ..result(
                SubmitTransactionStatus::ExecutionFailed,
                Some("WouldExceedMaxBlockCostLimit"),
            )
        }
    }

    #[test]
    fn only_the_cost_tracker_s_refusals_are_cost_limit_refusals() {
        use SubmitTransactionStatus::*;
        assert!(is_cost_limit_refusal(
            ExecutionFailed,
            Some("WouldExceedMaxBlockCostLimit")
        ));
        assert!(is_cost_limit_refusal(
            ExecutionFailed,
            Some("WouldExceedMaxAccountCostLimit")
        ));
        assert!(!is_cost_limit_refusal(
            ExecutionFailed,
            Some("InstructionError(8, Custom(6026))")
        ));
        assert!(!is_cost_limit_refusal(ExecutionFailed, None));
        assert!(!is_cost_limit_refusal(
            AccountInUse,
            Some("WouldExceedMaxBlockCostLimit")
        ));
    }

    #[test]
    fn a_cost_limit_refusal_is_retried_on_a_timer_without_spending_an_attempt() {
        // With lock retries disabled, only the cost limit schedules a timed retry.
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(14, 1, &[7]));
        let t0 = Instant::now();
        assert_eq!(registry.touch(10, &[Pubkey::new_from_array([7; 32])]), 1);
        let job = registry.take_job(10).unwrap();
        assert_eq!(executions_in_slot(&registry), (10, 1));
        let completion = registry.complete_job(&job, &cost_limit_refusal(10), 10, t0);
        // Still standing on its single attempt, and the slot got its execution back.
        assert!(completion.standing);
        assert!(completion.cost_retry_scheduled);
        assert_eq!(executions_in_slot(&registry), (10, 0));
        assert!(registry.take_job(10).is_none());
        assert_eq!(
            registry.next_lock_retry_in(t0),
            Some(STANDING_COST_LIMIT_RETRY_DELAY)
        );
        assert_eq!(registry.requeue_lock_retries(t0), 0);
        assert_eq!(
            registry.requeue_lock_retries(t0 + STANDING_COST_LIMIT_RETRY_DELAY),
            1
        );
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.queued_by, QueuedBy::CostLimitRetry);
        let completion = registry.complete_job(
            &job,
            &result(SubmitTransactionStatus::Success, None),
            10,
            t0 + STANDING_COST_LIMIT_RETRY_DELAY,
        );
        assert_eq!(completion.removal, Some(StandingRemoval::Landed));
        assert!(!completion.cost_retry_scheduled);
    }

    #[test]
    fn cost_limit_retries_slow_down_within_a_slot_and_reset_in_the_next() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(14, 1, &[7]));
        let mut now = Instant::now();
        assert_eq!(registry.touch(10, &[Pubkey::new_from_array([7; 32])]), 1);
        let refuse = |slot: Slot, now: Instant| -> Duration {
            let job = registry.take_job(slot).unwrap();
            assert!(
                registry
                    .complete_job(&job, &cost_limit_refusal(slot), slot, now)
                    .standing
            );
            let delay = registry.next_lock_retry_in(now).unwrap();
            assert_eq!(registry.requeue_lock_retries(now + delay), 1);
            delay
        };
        for _ in 0..STANDING_COST_LIMIT_FAST_RETRIES_PER_SLOT {
            assert_eq!(refuse(10, now), STANDING_COST_LIMIT_RETRY_DELAY);
            now += STANDING_COST_LIMIT_RETRY_DELAY;
        }
        assert_eq!(refuse(10, now), STANDING_COST_LIMIT_SLOW_RETRY_DELAY);
        now += STANDING_COST_LIMIT_SLOW_RETRY_DELAY;
        // The next slot's block has room again: fast retries from the start.
        assert_eq!(refuse(11, now), STANDING_COST_LIMIT_RETRY_DELAY);
    }

    #[test]
    fn cost_limit_refusals_count_against_attempts_once_their_budget_is_spent() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(14, 1, &[7]));
        let mut now = Instant::now();
        assert_eq!(registry.touch(10, &[Pubkey::new_from_array([7; 32])]), 1);
        for _ in 0..STANDING_MAX_COST_LIMIT_RETRIES {
            let job = registry.take_job(10).unwrap();
            assert!(
                registry
                    .complete_job(&job, &cost_limit_refusal(10), 10, now)
                    .standing
            );
            now += STANDING_COST_LIMIT_SLOW_RETRY_DELAY;
            assert_eq!(registry.requeue_lock_retries(now), 1);
        }
        let job = registry.take_job(10).unwrap();
        let completion = registry.complete_job(&job, &cost_limit_refusal(10), 10, now);
        assert_eq!(completion.removal, Some(StandingRemoval::AttemptsExhausted));
        assert!(registry.is_empty());
    }

    #[test]
    fn cost_limit_refusals_queued_again_by_touches_spend_the_same_budget() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(14, 1, &[7]));
        let now = Instant::now();
        let watched = [Pubkey::new_from_array([7; 32])];
        assert_eq!(registry.touch(10, &watched), 1);
        for _ in 0..STANDING_MAX_COST_LIMIT_RETRIES {
            let job = registry.take_job(10).unwrap();
            // A commit writes the pool while the refused execution runs: queued again at once.
            registry.touch(10, &watched);
            let completion = registry.complete_job(&job, &cost_limit_refusal(10), 10, now);
            assert!(completion.standing);
            assert!(completion.cost_retry_scheduled);
            assert_eq!(registry.pending_hint(), 1);
        }
        let job = registry.take_job(10).unwrap();
        registry.touch(10, &watched);
        let completion = registry.complete_job(&job, &cost_limit_refusal(10), 10, now);
        assert_eq!(completion.removal, Some(StandingRemoval::AttemptsExhausted));
        assert!(!completion.cost_retry_scheduled);
        assert!(registry.is_empty());
    }

    #[test]
    fn an_initial_submission_the_cost_limit_refused_is_scheduled_for_a_retry() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(14, 3, &[7]));
        let t0 = Instant::now();
        assert!(registry.schedule_cost_limit_retry(1, t0, 10, None));
        assert!(!registry.schedule_cost_limit_retry(2, t0, 10, None));
        assert_eq!(
            registry.requeue_lock_retries(t0 + STANDING_COST_LIMIT_RETRY_DELAY),
            1
        );
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.attempt, 1);
        assert_eq!(job.queued_by, QueuedBy::CostLimitRetry);
    }

    fn watched_cost_refusal(
        slot: Slot,
        generation: &Arc<AtomicU64>,
    ) -> LeaderSubmitTransactionResult {
        let mut result = cost_limit_refusal(slot);
        result.cost_refund_watch = Some(CostRefundWatch::for_tests(77, slot, generation.clone()));
        result
    }

    #[test]
    fn refund_initial_wait_is_atomic_with_registration_and_scheduling_is_idempotent() {
        let registry = StandingRegistry::default();
        let generation = Arc::new(AtomicU64::new(0));
        let watch = CostRefundWatch::for_tests(77, 10, generation.clone());
        registry
            .register_with_priority(
                [1; 16],
                1,
                Arc::new(vec![1]),
                0,
                policy(14, 2, &[7]),
                None,
                10,
                100,
                Some(watch.clone()),
            )
            .unwrap();
        assert_eq!(registry.touch(10, &[Pubkey::new_from_array([7; 32])]), 0);
        assert!(registry.take_job(10).is_none());
        let before = registry.state.lock().unwrap().entries[&1].cost_retries_left;
        assert_eq!(before, STANDING_MAX_COST_LIMIT_RETRIES - 1);
        assert!(registry.schedule_cost_limit_retry(1, Instant::now(), 10, Some(watch)));
        assert_eq!(
            registry.state.lock().unwrap().entries[&1].cost_retries_left,
            before
        );
        generation.fetch_add(1, Ordering::Release);
        assert_eq!(
            registry
                .requeue_cost_refunds(Instant::now(), 10, |_, threshold, until| {
                    assert_eq!(threshold, 0);
                    assert_eq!(until, 14);
                    CostRefundStatus::Ready
                })
                .queued,
            1
        );
        let job = registry.take_job(10).unwrap();
        assert_eq!((job.priority, job.until_slot), (100, 14));
    }

    #[test]
    fn blocked_high_priority_probes_do_not_starve_other_waiters_or_lose_a_racing_refund() {
        let registry = StandingRegistry::default();
        let generation = Arc::new(AtomicU64::new(0));
        let now = Instant::now();
        for id in 1..=20 {
            register(&registry, id, policy(14, 2, &[7]));
            registry.schedule_cost_limit_retry(
                id,
                now,
                10,
                Some(CostRefundWatch::for_tests(id, 10, generation.clone())),
            );
            registry
                .state
                .lock()
                .unwrap()
                .entries
                .get_mut(&id)
                .unwrap()
                .priority = id;
        }
        generation.fetch_add(1, Ordering::Release);
        let first = registry.requeue_cost_refunds(now, 10, |_, _, _| CostRefundStatus::Waiting);
        assert_eq!(first.checked, COST_REFUND_PROBES_PER_PASS);
        let second = registry.requeue_cost_refunds(now, 10, |_, _, _| CostRefundStatus::Ready);
        assert_eq!(second.queued, 4);
        // The first pass acknowledged before its probe. A release during the next probe is
        // still visible after the optimistic registry update (never acknowledged afterwards).
        generation.fetch_add(1, Ordering::Release);
        let raced = registry.requeue_cost_refunds(now, 10, |_, _, _| {
            generation.fetch_add(1, Ordering::Release);
            CostRefundStatus::Waiting
        });
        assert_eq!(raced.checked, COST_REFUND_PROBES_PER_PASS);
        assert!(
            registry
                .requeue_cost_refunds(now, 10, |_, _, _| CostRefundStatus::Ready)
                .queued
                > 0
        );
        for entry in registry.state.lock().unwrap().entries.values() {
            assert_eq!(entry.cost_retries_left, STANDING_MAX_COST_LIMIT_RETRIES - 1);
            assert_eq!(entry.attempts_left, 2);
        }
    }

    #[test]
    fn refund_audit_initial_wait_removes_a_touch_already_queued() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(14, 2, &[7]));
        registry.touch(10, &[Pubkey::new_from_array([7; 32])]);
        let generation = Arc::new(AtomicU64::new(0));
        assert!(registry.schedule_cost_limit_retry(
            1,
            Instant::now(),
            10,
            Some(CostRefundWatch::for_tests(77, 10, generation))
        ));
        assert!(registry.take_job(10).is_none());
        assert_eq!(registry.pending_hint(), 0);
    }

    #[test]
    fn refund_audit_probe_cap_respects_priority_before_hash_iteration() {
        let registry = StandingRegistry::default();
        let generation = Arc::new(AtomicU64::new(0));
        let now = Instant::now();
        for id in 1..=20 {
            register(&registry, id, policy(14, 2, &[7]));
            registry.schedule_cost_limit_retry(
                id,
                now,
                10,
                Some(CostRefundWatch::for_tests(id, 10, generation.clone())),
            );
        }
        let expected = {
            let mut state = registry.state.lock().unwrap();
            let hash_order: Vec<_> = state.entries.keys().copied().collect();
            for (rank, id) in hash_order.iter().enumerate() {
                state.entries.get_mut(id).unwrap().priority = rank as u64;
            }
            hash_order
                .into_iter()
                .rev()
                .take(COST_REFUND_PROBES_PER_PASS)
                .collect::<Vec<_>>()
        };
        generation.fetch_add(1, Ordering::Release);
        let mut checked = Vec::new();
        registry.requeue_cost_refunds(now, 10, |watch, _, _| {
            checked.push(watch.bank_id);
            CostRefundStatus::Ready
        });
        assert_eq!(checked, expected);
        assert_eq!(registry.take_job(10).unwrap().request_id, expected[0]);
    }

    #[test]
    fn refund_audit_refusal_preserves_disfavoured_direction() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(14, 2, &[7]));
        registry.touch(10, &[Pubkey::new_from_array([7; 32])]);
        registry
            .state
            .lock()
            .unwrap()
            .entries
            .get_mut(&1)
            .unwrap()
            .queued_direction = TouchDirection::Disfavored;
        let job = registry.take_job(10).unwrap();
        let generation = Arc::new(AtomicU64::new(0));
        let now = Instant::now();
        registry.complete_job(&job, &watched_cost_refusal(10, &generation), 10, now);
        generation.fetch_add(1, Ordering::Release);
        registry.requeue_cost_refunds(now, 10, |_, _, _| CostRefundStatus::Ready);
        assert_eq!(
            registry.take_job(10).unwrap().direction,
            TouchDirection::Disfavored
        );
    }

    #[test]
    fn full_bank_timers_and_touches_do_not_bypass_refund_wait_or_spend_retries() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(14, 2, &[7]));
        let generation = Arc::new(AtomicU64::new(0));
        let t0 = Instant::now();
        let watched = [Pubkey::new_from_array([7; 32])];
        registry.touch(10, &watched);
        let job = registry.take_job(10).unwrap();
        registry.touch(10, &watched); // retouch during the refused submission
        let completion =
            registry.complete_job(&job, &watched_cost_refusal(10, &generation), 10, t0);
        assert!(completion.cost_retry_scheduled);
        assert_eq!(registry.pending_hint(), 0);
        let budget = registry.state.lock().unwrap().entries[&1].cost_retries_left;
        for n in 1..=4 {
            let now = t0 + STANDING_COST_LIMIT_SLOW_RETRY_DELAY * n;
            assert_eq!(registry.touch(10, &watched), 0);
            assert_eq!(registry.requeue_lock_retries(now), 0);
            assert_eq!(
                registry
                    .requeue_cost_refunds(now, 10, |_, _, _| CostRefundStatus::Waiting)
                    .queued,
                0
            );
            assert!(registry.take_job(10).is_none());
            assert_eq!(
                registry.state.lock().unwrap().entries[&1].cost_retries_left,
                budget
            );
        }
        generation.fetch_add(1, Ordering::Release);
        let now = t0 + STANDING_COST_LIMIT_SLOW_RETRY_DELAY * 4 + Duration::from_micros(1);
        assert_eq!(
            registry
                .requeue_cost_refunds(now, 10, |_, _, _| CostRefundStatus::Ready)
                .queued,
            1
        );
        assert_eq!(
            registry
                .requeue_cost_refunds(now, 10, |_, _, _| panic!("already queued"))
                .checked,
            0
        );
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.queued_by, QueuedBy::CostRefund);
        assert!(job.cost_refund_stamp.is_some());
        assert_eq!(registry.state.lock().unwrap().entries[&1].attempts_left, 2);
        assert_eq!(
            registry.state.lock().unwrap().entries[&1].cost_retries_left,
            budget
        );
    }

    #[test]
    fn initial_refund_wait_wakes_before_timer_and_preserves_next_bank_fallback() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(14, 2, &[7]));
        let generation = Arc::new(AtomicU64::new(0));
        let now = Instant::now();
        let watch = CostRefundWatch::for_tests(77, 10, generation.clone());
        assert!(registry.schedule_cost_limit_retry(1, now, 10, Some(watch)));
        assert_eq!(
            registry
                .requeue_cost_refunds(now, 10, |_, _, _| panic!("unchanged"))
                .checked,
            0
        );
        generation.fetch_add(1, Ordering::Release);
        assert_eq!(
            registry
                .requeue_cost_refunds(now, 10, |_, _, _| CostRefundStatus::Ready)
                .queued,
            1
        );
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.queued_by, QueuedBy::CostRefund);
        registry.complete_job(&job, &watched_cost_refusal(10, &generation), 10, now);
        generation.fetch_add(1, Ordering::Release);
        assert_eq!(
            registry
                .requeue_cost_refunds(now, 11, |_, _, _| CostRefundStatus::NewBank)
                .next_bank,
            0
        );
        assert_eq!(
            registry
                .requeue_cost_refunds(now + STANDING_COST_LIMIT_RETRY_DELAY, 11, |_, _, _| {
                    CostRefundStatus::NewBank
                })
                .next_bank,
            1
        );
        assert_eq!(
            registry.take_job(11).unwrap().queued_by,
            QueuedBy::CostLimitRetry
        );
    }

    #[test]
    fn refund_probes_are_bounded_and_other_jobs_keep_their_priority() {
        let registry = StandingRegistry::default();
        let generation = Arc::new(AtomicU64::new(0));
        let now = Instant::now();
        for id in 1..=20 {
            register(&registry, id, policy(14, 2, &[7]));
            assert!(registry.schedule_cost_limit_retry(
                id,
                now,
                10,
                Some(CostRefundWatch::for_tests(77, 10, generation.clone()))
            ));
        }
        register(&registry, 100, policy(14, 2, &[8]));
        registry.touch(10, &[Pubkey::new_from_array([8; 32])]);
        generation.fetch_add(1, Ordering::Release);
        let outcome = registry.requeue_cost_refunds(now, 10, |_, _, _| CostRefundStatus::Ready);
        assert_eq!(outcome.checked, COST_REFUND_PROBES_PER_PASS);
        assert_eq!(outcome.queued, COST_REFUND_PROBES_PER_PASS);
        assert_eq!(registry.take_job(10).unwrap().request_id, 100); // earlier equal priority work
        assert_eq!(
            registry
                .requeue_cost_refunds(now, 10, |_, _, _| CostRefundStatus::Ready)
                .queued,
            4
        );
    }

    #[test]
    fn repeated_refund_wakes_share_the_existing_cost_retry_budget() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(14, 1, &[7]));
        let generation = Arc::new(AtomicU64::new(0));
        let now = Instant::now();
        registry.touch(10, &[Pubkey::new_from_array([7; 32])]);
        for remaining in (0..STANDING_MAX_COST_LIMIT_RETRIES).rev() {
            let job = registry.take_job(10).unwrap();
            let completion =
                registry.complete_job(&job, &watched_cost_refusal(10, &generation), 10, now);
            assert!(completion.cost_retry_scheduled);
            assert_eq!(
                registry.state.lock().unwrap().entries[&1].cost_retries_left,
                remaining
            );
            generation.fetch_add(1, Ordering::Release);
            assert_eq!(
                registry
                    .requeue_cost_refunds(now, 10, |_, _, _| CostRefundStatus::Ready)
                    .queued,
                1
            );
        }
        let job = registry.take_job(10).unwrap();
        assert_eq!(
            registry
                .complete_job(&job, &watched_cost_refusal(10, &generation), 10, now)
                .removal,
            Some(StandingRemoval::AttemptsExhausted)
        );
        assert!(registry.is_empty());
    }

    #[test]
    fn bam_takeover_restores_parked_refund_to_its_original_timer_without_recharging() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(14, 2, &[7]));
        let generation = Arc::new(AtomicU64::new(0));
        let now = Instant::now();
        registry.schedule_cost_limit_retry(
            1,
            now,
            10,
            Some(CostRefundWatch::for_tests(77, 10, generation)),
        );
        assert_eq!(registry.disable_cost_refund_wakes(now, 10).bam_disabled, 1);
        assert_eq!(
            registry.next_lock_retry_in(now),
            Some(STANDING_COST_LIMIT_RETRY_DELAY)
        );
        assert_eq!(
            registry
                .requeue_cost_refunds(now, 10, |_, _, _| panic!("BAM converted all watches"))
                .checked,
            0
        );
        assert_eq!(
            registry.requeue_lock_retries(now + STANDING_COST_LIMIT_RETRY_DELAY),
            1
        );
        let job = registry.take_job_with_refund_policy(10, false).unwrap();
        assert_eq!(job.queued_by, QueuedBy::CostLimitRetry);
        assert_eq!(
            registry.state.lock().unwrap().entries[&1].cost_retries_left,
            STANDING_MAX_COST_LIMIT_RETRIES - 1
        );
        assert_eq!(registry.state.lock().unwrap().entries[&1].attempts_left, 2);
    }

    #[test]
    fn bam_takeover_after_refund_queue_is_rechecked_at_dispatch() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(14, 2, &[7]));
        let generation = Arc::new(AtomicU64::new(0));
        // A future test clock makes the dispatch check independent of CPU scheduling delays.
        let now = Instant::now() + Duration::from_secs(60);
        registry.schedule_cost_limit_retry(
            1,
            now,
            10,
            Some(CostRefundWatch::for_tests(77, 10, generation.clone())),
        );
        generation.fetch_add(1, Ordering::Release);
        assert_eq!(
            registry
                .requeue_cost_refunds(now, 10, |_, _, _| CostRefundStatus::Ready)
                .queued,
            1
        );
        assert!(registry.take_job_with_refund_policy(10, false).is_none());
        assert_eq!(registry.pending_hint(), 0);
        assert_eq!(
            registry.next_lock_retry_in(now),
            Some(STANDING_COST_LIMIT_RETRY_DELAY)
        );
        assert_eq!(
            registry.requeue_lock_retries(now + STANDING_COST_LIMIT_RETRY_DELAY),
            1
        );
        assert_eq!(
            registry
                .take_job_with_refund_policy(10, false)
                .unwrap()
                .queued_by,
            QueuedBy::CostLimitRetry
        );
        assert_eq!(
            registry.state.lock().unwrap().entries[&1].cost_retries_left,
            STANDING_MAX_COST_LIMIT_RETRIES - 1
        );
    }

    #[test]
    fn bam_takeover_during_probe_converts_earlier_queued_wakes_and_preserves_priority() {
        let registry = StandingRegistry::default();
        let generation = Arc::new(AtomicU64::new(0));
        let now = Instant::now() + Duration::from_secs(60);
        for id in 1..=2 {
            register(&registry, id, policy(14, 2, &[7]));
            registry
                .state
                .lock()
                .unwrap()
                .entries
                .get_mut(&id)
                .unwrap()
                .priority = id;
            registry.schedule_cost_limit_retry(
                id,
                now,
                10,
                Some(CostRefundWatch::for_tests(id, 10, generation.clone())),
            );
        }
        generation.fetch_add(1, Ordering::Release);
        let mut checked = 0;
        let result = registry.requeue_cost_refunds(now, 10, |_, _, _| {
            checked += 1;
            if checked == 1 {
                CostRefundStatus::Ready
            } else {
                CostRefundStatus::Disabled
            }
        });
        assert_eq!(result.bam_disabled, 2);
        assert_eq!(registry.pending_hint(), 0);
        assert_eq!(
            registry.requeue_lock_retries(now + STANDING_COST_LIMIT_RETRY_DELAY),
            2
        );
        let job = registry.take_job_with_refund_policy(10, false).unwrap();
        assert_eq!(
            (job.request_id, job.priority, job.queued_by),
            (2, 2, QueuedBy::CostLimitRetry)
        );
        for entry in registry.state.lock().unwrap().entries.values() {
            assert_eq!(entry.cost_retries_left, STANDING_MAX_COST_LIMIT_RETRIES - 1);
            assert_eq!(entry.attempts_left, 2);
        }
    }

    #[test]
    fn bam_takeover_keeps_existing_direct_jobs_and_already_running_work() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(14, 2, &[7]));
        registry.touch(10, &[Pubkey::new_from_array([7; 32])]);
        let direct = registry.take_job_with_refund_policy(10, false).unwrap();
        assert_eq!(direct.queued_by, QueuedBy::Touch);
        assert_eq!(
            registry
                .disable_cost_refund_wakes(Instant::now(), 10)
                .bam_disabled,
            0
        );
        assert_eq!(
            registry
                .complete_job(
                    &direct,
                    &result(SubmitTransactionStatus::Success, None),
                    10,
                    Instant::now()
                )
                .removal,
            Some(StandingRemoval::Landed)
        );
        register(&registry, 2, policy(14, 2, &[7]));
        let generation = Arc::new(AtomicU64::new(0));
        let now = Instant::now();
        registry.schedule_cost_limit_retry(
            2,
            now,
            10,
            Some(CostRefundWatch::for_tests(77, 10, generation.clone())),
        );
        generation.fetch_add(1, Ordering::Release);
        registry.requeue_cost_refunds(now, 10, |_, _, _| CostRefundStatus::Ready);
        let running = registry.take_job_with_refund_policy(10, true).unwrap();
        assert_eq!(running.queued_by, QueuedBy::CostRefund);
        assert_eq!(registry.disable_cost_refund_wakes(now, 10).bam_disabled, 0);
        assert_eq!(
            registry
                .complete_job(
                    &running,
                    &result(SubmitTransactionStatus::Success, None),
                    10,
                    now
                )
                .removal,
            Some(StandingRemoval::Landed)
        );
    }

    #[test]
    fn busy_tracker_keeps_the_refund_pending_without_charging_another_retry() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(14, 2, &[7]));
        let generation = Arc::new(AtomicU64::new(0));
        let now = Instant::now();
        registry.schedule_cost_limit_retry(
            1,
            now,
            10,
            Some(CostRefundWatch::for_tests(77, 10, generation.clone())),
        );
        generation.fetch_add(1, Ordering::Release);
        let before = registry.next_lock_retry_in(now);
        assert_eq!(
            registry
                .requeue_cost_refunds(now, 10, |_, _, _| CostRefundStatus::Busy)
                .queued,
            0
        );
        assert_eq!(registry.next_lock_retry_in(now), before);
        assert_eq!(
            registry
                .requeue_cost_refunds(now, 10, |_, _, _| CostRefundStatus::Ready)
                .queued,
            1
        );
        assert_eq!(
            registry.state.lock().unwrap().entries[&1].cost_retries_left,
            STANDING_MAX_COST_LIMIT_RETRIES - 1
        );
    }

    #[test]
    fn cancelled_request_id_reuse_cannot_accept_an_old_refund_probe() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(14, 2, &[7]));
        let generation = Arc::new(AtomicU64::new(0));
        let now = Instant::now();
        registry.schedule_cost_limit_retry(
            1,
            now,
            10,
            Some(CostRefundWatch::for_tests(77, 10, generation.clone())),
        );
        generation.fetch_add(1, Ordering::Release);
        let outcome = registry.requeue_cost_refunds(now, 10, |watch, _, _| {
            registry.cancel([1; 16], 1);
            registry
                .register_with_priority(
                    [1; 16],
                    1,
                    Arc::new(vec![9]),
                    9000,
                    policy(14, 1, &[7]),
                    None,
                    10,
                    999,
                    Some(watch.clone()),
                )
                .unwrap();
            CostRefundStatus::Ready
        });
        assert_eq!(outcome.queued, 0);
        assert!(registry.take_job(10).is_none());
        assert_eq!(registry.state.lock().unwrap().entries[&1].priority, 999);
    }

    #[test]
    fn refund_probe_cannot_resurrect_cancelled_expired_or_replaced_entries() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(10, 2, &[7]));
        let generation = Arc::new(AtomicU64::new(0));
        let now = Instant::now();
        registry.schedule_cost_limit_retry(
            1,
            now,
            10,
            Some(CostRefundWatch::for_tests(77, 10, generation.clone())),
        );
        generation.fetch_add(1, Ordering::Release);
        assert_eq!(
            registry
                .requeue_cost_refunds(now, 11, |_, _, _| panic!("expired"))
                .checked,
            0
        );
        // Clear and re-register the same request while the probe runs outside the lock.
        let outcome = registry.requeue_cost_refunds(now, 10, |watch, _, _| {
            registry.clear();
            register(&registry, 1, policy(14, 2, &[7]));
            registry.schedule_cost_limit_retry(1, now, 10, Some(watch.clone()));
            CostRefundStatus::Ready
        });
        assert_eq!(outcome.queued, 0);
        assert!(registry.take_job(10).is_none());
        registry.schedule_cost_limit_retry(
            1,
            now,
            10,
            Some(CostRefundWatch::for_tests(77, 10, generation.clone())),
        );
        generation.fetch_add(1, Ordering::Release);
        registry.cancel([1; 16], 1);
        assert_eq!(
            registry
                .requeue_cost_refunds(now, 10, |_, _, _| panic!("cancelled"))
                .checked,
            0
        );
    }

    #[test]
    fn a_lock_timeout_gives_its_slot_the_execution_back() {
        let registry = StandingRegistry::default();
        register(&registry, 1, policy(14, 3, &[7]));
        register(&registry, 2, policy(14, 3, &[8]));
        let now = Instant::now();
        let both = [
            Pubkey::new_from_array([7; 32]),
            Pubkey::new_from_array([8; 32]),
        ];
        assert_eq!(registry.touch(10, &both), 2);

        let locked = registry.take_job(10).unwrap();
        let reverted = registry.take_job(10).unwrap();
        assert_eq!(executions_in_slot(&registry), (10, 2));
        registry.complete_job(&locked, &lock_timeout(), 10, now);
        assert_eq!(executions_in_slot(&registry), (10, 1));
        registry.complete_job(
            &reverted,
            &result(
                SubmitTransactionStatus::ExecutionFailed,
                Some("Custom(6000)"),
            ),
            10,
            now,
        );
        assert_eq!(executions_in_slot(&registry), (10, 1));

        // A timeout that completes after the budget moved to a later slot refunds nothing.
        assert_eq!(registry.touch(10, &both), 2);
        let from_slot_10 = registry.take_job(10).unwrap();
        let from_slot_11 = registry.take_job(11).unwrap();
        assert_eq!(executions_in_slot(&registry), (11, 1));
        registry.complete_job(&from_slot_10, &lock_timeout(), 11, now);
        assert_eq!(executions_in_slot(&registry), (11, 1));
        registry.complete_job(&from_slot_11, &lock_timeout(), 11, now);
        assert_eq!(executions_in_slot(&registry), (11, 0));
    }

    #[test]
    fn a_locked_initial_submission_is_retried_without_a_touch() {
        let registry = StandingRegistry::default().with_lock_retry(true);
        register(&registry, 1, policy(14, 3, &[7]));
        let t0 = Instant::now();
        assert!(registry.schedule_lock_retry(1, t0, false));
        assert!(
            !registry.schedule_lock_retry(2, t0, false),
            "unknown request id"
        );
        assert_eq!(
            registry.next_lock_retry_in(t0),
            Some(STANDING_LOCK_RETRY_DELAY)
        );
        assert_eq!(
            registry.requeue_lock_retries(t0 + STANDING_LOCK_RETRY_DELAY),
            1
        );
        assert_eq!(registry.take_job(10).unwrap().attempt, 1);
    }

    #[test]
    fn would_accept_matches_what_registration_refuses() {
        let registry = StandingRegistry::default();
        assert!(registry.would_accept(&policy(14, 3, &[7]), 10));
        assert!(!registry.would_accept(&policy(14, 3, &[]), 10));
        assert!(!registry.would_accept(&policy(14, 0, &[7]), 10));
        assert!(!registry.would_accept(&policy(9, 3, &[7]), 10));
        for id in 0..STANDING_MAX_ENTRIES as u64 {
            register(&registry, id, policy(14, 3, &[7]));
        }
        assert!(!registry.would_accept(&policy(14, 3, &[7]), 10));
    }

    fn token_account(
        pubkey: Pubkey,
        owner: Pubkey,
        amount: u64,
        len: usize,
    ) -> TransactionAccountInfo {
        let mut data = vec![0u8; len];
        if len >= 72 {
            data[64..72].copy_from_slice(&amount.to_le_bytes());
        }
        let mut account = AccountSharedData::new(1, len, &owner);
        account.set_data_from_slice(&data);
        TransactionAccountInfo { pubkey, account }
    }

    fn leader_batch(
        slot: Slot,
        writes: Vec<Vec<TransactionAccountInfo>>,
    ) -> TransactionWithAccountsBatch {
        // Block indices 100, 101, ... for the batch's transactions.
        let transaction_index = (0..writes.len()).map(|i| Some(100 + i)).collect();
        TransactionWithAccountsBatch {
            bank: None,
            slot,
            unix_timestamp: 0,
            transactions: Vec::new(),
            commit_results: Vec::new(),
            writable_accounts: writes,
            account_filter_version: 1,
            transaction_index,
            is_leader: TransactionLeaderStatus::LeaderBanking,
            bundle_id: None,
            is_last_in_bundle: false,
            source_batch_seq: slot,
            producer_source: TxWithAccountsProducerSource::LeaderBankingEarly,
            producer_recorded_at_ms: 1,
            producer_sent_at_ms: 2,
            replay_commit_to_cost_gate_us: None,
            replay_cost_gate_to_notifier_us: None,
            replay_entry_index: None,
            unified_scheduler_task_id: None,
            unified_scheduler_thread_id: None,
        }
    }

    fn key(byte: u8) -> Pubkey {
        Pubkey::new_from_array([byte; 32])
    }

    #[test]
    fn token_balance_is_read_only_from_token_accounts() {
        let vault = token_account(key(7), spl_token_interface::ID, 1_234, 165);
        assert_eq!(token_account_balance(&vault.account), Some(1_234));
        let vault_2022 = token_account(key(7), spl_token_2022_interface::ID, 99, 300);
        assert_eq!(token_account_balance(&vault_2022.account), Some(99));
        let short = token_account(key(7), spl_token_interface::ID, 5, 100);
        assert_eq!(token_account_balance(&short.account), None);
        let pool_state = token_account(key(7), key(200), 5, 165);
        assert_eq!(token_account_balance(&pool_state.account), None);
    }

    /// A second write while queued must preserve the initial trigger.
    #[test]
    fn touch_stamps_name_the_queuing_touch_and_the_first_write_after_it() {
        let registry = StandingRegistry::with_min_move_bps(0);
        register(&registry, 1, policy(14, 8, &[7, 8]));
        let write = |byte: u8, index: usize| TouchedAccount {
            pubkey: key(byte),
            token_balance: None,
            tx_index: Some(index),
        };
        let t0 = Instant::now();
        assert_eq!(registry.pending_hint(), 0);
        assert_eq!(
            registry
                .touch_observed(10, &[write(8, 225), write(7, 224)], t0)
                .queued,
            1
        );
        assert_eq!(registry.pending_hint(), 1);
        let t1 = t0 + Duration::from_micros(400);
        assert_eq!(registry.touch_observed(10, &[write(7, 230)], t1).queued, 0);
        assert_eq!(
            registry
                .touch_observed(10, &[write(7, 240)], t1 + Duration::from_micros(100))
                .queued,
            0
        );
        let job = registry.take_job(10).unwrap();
        assert_eq!(registry.pending_hint(), 0);
        assert_eq!(
            job.queued_touch,
            Some(TouchStamp {
                at: t0,
                slot: 10,
                tx_index: Some(224)
            })
        );
        assert!(job.prepared.is_none());
        let completion = registry.complete_job(
            &job,
            &result(
                SubmitTransactionStatus::ExecutionFailed,
                Some("Custom(6000)"),
            ),
            10,
            Instant::now(),
        );
        assert_eq!(
            completion.followup_touch,
            Some(TouchStamp {
                at: t1,
                slot: 10,
                tx_index: Some(230)
            })
        );
        // Writes while queued do not replay it (only a touch in flight does).
        assert!(registry.take_job(10).is_none());
        assert_eq!(registry.pending_hint(), 0);
    }

    #[test]
    fn touched_accounts_carry_the_last_written_balance() {
        let registry = StandingRegistry::with_min_move_bps(0);
        register(&registry, 1, policy(14, 3, &[7, 8]));
        let batch = leader_batch(
            10,
            vec![
                vec![
                    token_account(key(7), spl_token_interface::ID, 100, 165),
                    token_account(key(9), spl_token_interface::ID, 1, 165),
                ],
                vec![
                    token_account(key(7), spl_token_interface::ID, 150, 165),
                    token_account(key(8), key(200), 0, 165),
                ],
            ],
        );
        let touched = registry.touched_accounts(&batch);
        assert_eq!(
            touched,
            vec![
                TouchedAccount {
                    pubkey: key(7),
                    token_balance: Some(150),
                    tx_index: Some(101),
                },
                TouchedAccount {
                    pubkey: key(8),
                    token_balance: None,
                    tx_index: Some(101),
                },
            ]
        );
        assert_eq!(
            registry.touch_observed(10, &touched, Instant::now()).queued,
            1
        );
    }

    #[test]
    fn small_balance_moves_do_not_queue_under_a_threshold() {
        let registry = StandingRegistry::with_min_move_bps(50);
        // Entry 1 watches a vault (7) and its pool state (8); entry 2 shares the pool state.
        register(&registry, 1, policy(14, 8, &[7, 8]));
        register(&registry, 2, policy(14, 8, &[8, 9]));
        let vault = |balance: u64| TouchedAccount {
            pubkey: key(7),
            token_balance: Some(balance),
            tx_index: None,
        };
        let pool_state = TouchedAccount {
            pubkey: key(8),
            token_balance: None,
            tx_index: None,
        };
        let drain = |registry: &StandingRegistry| {
            while let Some(job) = registry.take_job(10) {
                registry.complete_job(
                    &job,
                    &result(
                        SubmitTransactionStatus::ExecutionFailed,
                        Some("Custom(6001)"),
                    ),
                    10,
                    Instant::now(),
                );
            }
        };

        // A balance-less write queues both entries once, and never again on its own.
        assert_eq!(
            registry.touch_observed(10, &[pool_state], Instant::now()),
            TouchOutcome {
                queued: 2,
                filtered: 0
            }
        );
        drain(&registry);
        assert_eq!(
            registry.touch_observed(10, &[pool_state], Instant::now()),
            TouchOutcome {
                queued: 0,
                filtered: 2
            }
        );

        // The first balance seen for a vault queues its watcher and becomes the baseline.
        assert_eq!(
            registry.touch_observed(10, &[vault(1_000_000), pool_state], Instant::now()),
            TouchOutcome {
                queued: 1,
                filtered: 1
            }
        );
        drain(&registry);
        // 1 bps and 49 bps away from the baseline are not touches; the baseline stays put,
        // so the drift accumulates ...
        assert_eq!(
            registry
                .touch_observed(10, &[vault(1_000_100)], Instant::now())
                .queued,
            0
        );
        assert_eq!(
            registry
                .touch_observed(10, &[vault(1_004_900)], Instant::now())
                .queued,
            0
        );
        // ... and 50 bps from the baseline is a touch, in either direction.
        assert_eq!(
            registry
                .touch_observed(10, &[vault(1_005_000)], Instant::now())
                .queued,
            1
        );
        drain(&registry);
        assert_eq!(
            registry
                .touch_observed(10, &[vault(1_005_000)], Instant::now())
                .queued,
            0
        );
        assert_eq!(
            registry
                .touch_observed(10, &[vault(999_900)], Instant::now())
                .queued,
            1
        );
        drain(&registry);

        // A touch while in flight is still subject to the threshold.
        assert_eq!(
            registry
                .touch_observed(10, &[vault(900_000)], Instant::now())
                .queued,
            1
        );
        let job = registry.take_job(10).unwrap();
        assert_eq!(
            registry
                .touch_observed(10, &[vault(900_100)], Instant::now())
                .filtered,
            1
        );
        assert_eq!(
            registry
                .touch_observed(10, &[vault(800_000)], Instant::now())
                .filtered,
            0
        );
        registry.complete_job(
            &job,
            &result(
                SubmitTransactionStatus::ExecutionFailed,
                Some("Custom(6001)"),
            ),
            10,
            Instant::now(),
        );
        assert!(registry.take_job(10).is_some());

        // With the filter off every write is a touch.
        let plain = StandingRegistry::with_min_move_bps(0);
        register(&plain, 3, policy(14, 8, &[7]));
        assert_eq!(
            plain.touch_observed(10, &[vault(1)], Instant::now()).queued,
            1
        );
        drain(&plain);
        assert_eq!(
            plain.touch_observed(10, &[vault(1)], Instant::now()).queued,
            1
        );
    }

    #[test]
    fn standing_min_move_bps_defaults_to_off() {
        assert_eq!(STANDING_MIN_MOVE_BPS_DEFAULT, 0);
        assert!(!balance_moved(100, 100, 1));
        assert!(balance_moved(0, 1, 10_000));
        assert!(balance_moved(10_000, 10_050, 50));
        assert!(!balance_moved(10_000, 10_049, 50));
        assert!(balance_moved(10_000, 9_950, 50));
    }

    #[test]
    fn a_lock_timeout_waits_for_a_touch_by_default() {
        let registry = StandingRegistry::with_min_move_bps(0);
        register(&registry, 1, policy(14, 1, &[7]));
        let t0 = Instant::now();
        let watched = [key(7)];
        assert!(
            !registry.schedule_lock_retry(1, t0, false),
            "no timed retry for an initial timeout"
        );
        assert_eq!(registry.touch(10, &watched), 1);
        let job = registry.take_job(10).unwrap();
        let completion = registry.complete_job(&job, &lock_timeout(), 10, t0);
        // Still standing with its only attempt intact, but nothing runs until a touch.
        assert!(completion.standing);
        assert_eq!(registry.next_lock_retry_in(t0), None);
        assert_eq!(
            registry.requeue_lock_retries(t0 + STANDING_LOCK_RETRY_DELAY),
            0
        );
        assert!(registry.take_job(10).is_none());
        // The lock holder's commit touches the pool.
        assert_eq!(registry.touch(10, &watched), 1);
        assert_eq!(registry.take_job(10).unwrap().attempt, 2);
    }

    /// A queued bundle can release its lock without committing.
    #[test]
    fn an_untouched_lock_timeout_takes_a_few_doubling_timed_retries() {
        let registry = StandingRegistry::with_min_move_bps(0);
        register(&registry, 1, policy(14, 8, &[7]));
        let t0 = Instant::now();
        // An initial timeout on a read-only lock is retried after 1 ms, timed retries off.
        assert!(registry.schedule_lock_retry(1, t0, true));
        assert_eq!(
            registry.next_lock_retry_in(t0),
            Some(holder_lock_retry_delay(0))
        );
        let untouched_timeout = LeaderSubmitTransactionResult {
            untouched_lock_conflict: true,
            ..lock_timeout()
        };
        let mut now = t0 + holder_lock_retry_delay(0);
        assert_eq!(registry.requeue_lock_retries(now), 1);
        // Each re-execution that times out the same way waits twice as long, three more times.
        for used in 1..STANDING_HOLDER_LOCK_RETRIES {
            let job = registry.take_job(10).unwrap();
            let completion = registry.complete_job(&job, &untouched_timeout, 10, now);
            assert!(completion.standing);
            assert_eq!(
                registry.next_lock_retry_in(now),
                Some(holder_lock_retry_delay(used))
            );
            now += holder_lock_retry_delay(used);
            assert_eq!(registry.requeue_lock_retries(now), 1);
        }
        assert_eq!(holder_lock_retry_delay(3), Duration::from_millis(8));
        // Spent: the next one waits for a touch like any lock timeout.
        let job = registry.take_job(10).unwrap();
        registry.complete_job(&job, &untouched_timeout, 10, now);
        assert_eq!(registry.next_lock_retry_in(now), None);
        // A timeout on a lock of an account the entry writes never takes a timed retry.
        register(&registry, 2, policy(14, 8, &[9]));
        assert!(!registry.schedule_lock_retry(2, now, false));
    }

    /// A re-execution refused because queued bundles hold `accounts` (all write-locked by us).
    fn bundle_refusal(accounts: &[u8]) -> LeaderSubmitTransactionResult {
        LeaderSubmitTransactionResult {
            untouched_lock_conflict: true,
            bundle_lock_blockers: accounts
                .iter()
                .map(|byte| BundleLockBlocker {
                    pubkey: key(*byte),
                    writable: true,
                })
                .collect(),
            ..result(
                SubmitTransactionStatus::AccountInUse,
                Some("account held by a queued bundle"),
            )
        }
    }

    /// The bundle locker as a set of held accounts.
    fn held_by(locked: &[Pubkey]) -> impl FnOnce(&[BundleLockBlocker]) -> Vec<bool> + '_ {
        move |blockers| {
            blockers
                .iter()
                .map(|blocker| locked.contains(&blocker.pubkey))
                .collect()
        }
    }

    /// A release wakes a blocked entry without waiting for another touch.
    #[test]
    fn a_bundle_lock_refusal_waits_for_the_release_of_its_accounts() {
        let registry = StandingRegistry::with_min_move_bps(0);
        register(&registry, 1, policy(14, 3, &[7]));
        let t0 = Instant::now();
        assert_eq!(registry.touch(10, &[key(7)]), 1);
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.queued_by, QueuedBy::Touch);
        assert!(job.bundle_blockers.is_none());
        let epoch = registry.bundle_wait_epoch();
        let completion = registry.complete_job(&job, &bundle_refusal(&[7, 8]), 10, t0);
        assert!(completion.standing);
        assert_eq!(registry.bundle_waiting_hint(), 1);
        assert!(
            registry.bundle_wait_epoch() > epoch,
            "the executor checks once"
        );
        // The release is the wake: no timed holder retry.
        assert_eq!(registry.next_lock_retry_in(t0), None);
        assert_eq!(executions_in_slot(&registry), (10, 0), "nothing ran");

        // Still held, or the bundle stage released an unrelated account (9): nothing queued.
        let t1 = t0 + Duration::from_micros(100);
        assert_eq!(
            registry.requeue_bundle_releases(t1, 10, held_by(&[key(7), key(8), key(9)])),
            BundleReleaseRequeue {
                checked: 1,
                queued: 0,
            }
        );
        assert_eq!(
            registry.requeue_bundle_releases(t1, 10, held_by(&[key(7), key(8)])),
            BundleReleaseRequeue {
                checked: 1,
                queued: 0,
            }
        );
        // One of the two released is not enough.
        assert_eq!(
            registry
                .requeue_bundle_releases(t1, 10, held_by(&[key(8)]))
                .queued,
            0
        );
        assert!(registry.take_job(10).is_none());

        // Both released: queued once.
        let t2 = t0 + Duration::from_micros(300);
        assert_eq!(
            registry.requeue_bundle_releases(t2, 10, held_by(&[])),
            BundleReleaseRequeue {
                checked: 1,
                queued: 1,
            }
        );
        assert_eq!(
            registry.requeue_bundle_releases(t2, 10, held_by(&[])),
            BundleReleaseRequeue::default(),
            "already queued"
        );
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.attempt, 2);
        assert_eq!(job.queued_by, QueuedBy::BundleRelease);
        assert_eq!(
            job.bundle_release,
            Some(BundleReleaseStamp {
                refused_at: t0,
                queued_at: t2,
            })
        );
        assert_eq!(
            job.bundle_blockers
                .as_deref()
                .map(<[BundleLockBlocker]>::len),
            Some(2),
            "checked again at take time"
        );
        assert_eq!(
            registry.requeue_bundle_releases(t2, 10, held_by(&[])),
            BundleReleaseRequeue::default(),
            "in flight"
        );
        // It ran and reverted: the wait is over, and the next run needs a touch.
        let completion = registry.complete_job(
            &job,
            &result(
                SubmitTransactionStatus::ExecutionFailed,
                Some("Custom(6001)"),
            ),
            10,
            t2,
        );
        assert!(completion.standing);
        assert_eq!(registry.bundle_waiting_hint(), 0);
        assert_eq!(
            registry.requeue_bundle_releases(t2, 10, held_by(&[])),
            BundleReleaseRequeue::default()
        );
        assert_eq!(registry.touch(10, &[key(7)]), 1);
        assert_eq!(registry.take_job(10).unwrap().queued_by, QueuedBy::Touch);
    }

    /// A touch while the bundle still holds the accounts queues the entry, but the executor
    /// parks it at take time: nothing runs, nothing is charged, and the release that follows
    /// runs it with the touch that queued it.
    #[test]
    fn a_job_taken_while_its_bundle_lock_is_held_is_parked_for_the_release() {
        let registry = StandingRegistry::with_min_move_bps(0);
        register(&registry, 1, policy(14, 2, &[7]));
        let t0 = Instant::now();
        assert_eq!(registry.touch(10, &[key(7)]), 1);
        let job = registry.take_job(10).unwrap();
        registry.complete_job(&job, &bundle_refusal(&[7]), 10, t0);
        let lock_retries = registry.state.lock().unwrap().entries[&1].lock_retries_left;

        assert_eq!(registry.touch(10, &[key(7)]), 1);
        let touched = registry.take_job(10).unwrap();
        assert_eq!(touched.queued_by, QueuedBy::Touch);
        assert!(touched.bundle_blockers.is_some());
        assert_eq!(executions_in_slot(&registry), (10, 1));
        // Waiting entries in flight are not the release's to queue.
        assert_eq!(
            registry
                .requeue_bundle_releases(t0, 10, held_by(&[]))
                .checked,
            0
        );
        assert_eq!(
            registry.park_bundle_blocked(&touched),
            BundleParkOutcome::Parked
        );
        assert_eq!(
            executions_in_slot(&registry),
            (10, 0),
            "the slot gets it back"
        );
        {
            let state = registry.state.lock().unwrap();
            let entry = &state.entries[&1];
            assert_eq!(entry.lock_retries_left, lock_retries);
            assert_eq!(entry.attempts_left, 2);
            assert!(!entry.in_flight);
        }
        assert!(registry.take_job(10).is_none());

        let t1 = t0 + Duration::from_millis(1);
        assert_eq!(
            registry
                .requeue_bundle_releases(t1, 10, held_by(&[]))
                .queued,
            1
        );
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.attempt, 2, "the parked take spent no attempt");
        assert_eq!(job.queued_by, QueuedBy::BundleRelease);
        assert_eq!(job.queued_touch, touched.queued_touch);
        let completion = registry.complete_job(
            &job,
            &result(SubmitTransactionStatus::Success, None),
            10,
            t1,
        );
        assert_eq!(completion.removal, Some(StandingRemoval::Landed));
        assert_eq!(registry.bundle_waiting_hint(), 0);
    }

    /// A touch during the refused execution replays it at once (the retouch); the replay is
    /// parked while the bundle still holds the accounts.
    #[test]
    fn a_retouch_replay_of_a_bundle_lock_refusal_carries_its_blockers() {
        let registry = StandingRegistry::with_min_move_bps(0);
        register(&registry, 1, policy(14, 3, &[7]));
        let t0 = Instant::now();
        assert_eq!(registry.touch(10, &[key(7)]), 1);
        let job = registry.take_job(10).unwrap();
        assert_eq!(registry.touch(10, &[key(7)]), 0, "in flight: a retouch");
        registry.complete_job(&job, &bundle_refusal(&[7]), 10, t0);
        let replay = registry.take_job(10).unwrap();
        assert_eq!(replay.queued_by, QueuedBy::Touch);
        assert_eq!(
            replay.bundle_blockers.as_deref(),
            Some(
                &[BundleLockBlocker {
                    pubkey: key(7),
                    writable: true,
                }][..]
            )
        );
        assert_eq!(
            registry.park_bundle_blocked(&replay),
            BundleParkOutcome::Parked
        );
        assert_eq!(registry.bundle_waiting_hint(), 1);
    }

    #[test]
    fn bundle_release_wakes_respect_cancel_expiry_and_the_lock_budget() {
        let registry = StandingRegistry::with_min_move_bps(0);
        let t0 = Instant::now();
        for id in 1..=3 {
            register(&registry, id, policy(14, 3, &[7]));
        }
        assert_eq!(registry.touch(10, &[key(7)]), 3);
        for _ in 1..=3 {
            let job = registry.take_job(10).unwrap();
            registry.complete_job(&job, &bundle_refusal(&[7]), 10, t0);
        }
        assert_eq!(registry.bundle_waiting_hint(), 3);
        // An idle waiting entry cancels at once and stops waiting.
        assert!(registry.cancel([1; 16], 1).is_some());
        assert_eq!(registry.bundle_waiting_hint(), 2);
        // One cancelled while taken: parking it removes it with its final notice.
        assert_eq!(registry.touch(10, &[key(7)]), 2);
        let taken = registry.take_job(10).unwrap();
        assert!(registry.cancel([1; 16], taken.request_id).is_none());
        match registry.park_bundle_blocked(&taken) {
            BundleParkOutcome::Cancelled(notice) => {
                assert_eq!(notice.request_id, taken.request_id);
                assert_eq!(notice.removal, StandingRemoval::Cancelled);
            }
            other => panic!("expected a cancellation, got {other:?}"),
        }
        assert_eq!(registry.bundle_waiting_hint(), 1);
        assert_eq!(registry.len(), 1);
        let left = registry.take_job(10).unwrap();
        assert_eq!(
            registry.park_bundle_blocked(&left),
            BundleParkOutcome::Parked
        );
        // Past its window it is not queued; expiry removes it.
        assert_eq!(
            registry
                .requeue_bundle_releases(t0, 15, held_by(&[]))
                .checked,
            0
        );
        assert_eq!(registry.expire(15).len(), 1);
        assert_eq!(registry.bundle_waiting_hint(), 0);

        // The refusal that spends the last lock retry does not wait: the entry waits for
        // touches like any lock timeout once its lock budget is gone.
        register(&registry, 4, policy(14, 3, &[7]));
        registry
            .state
            .lock()
            .unwrap()
            .entries
            .get_mut(&4)
            .unwrap()
            .lock_retries_left = 1;
        assert_eq!(registry.touch(10, &[key(7)]), 1);
        let job = registry.take_job(10).unwrap();
        assert!(
            registry
                .complete_job(&job, &bundle_refusal(&[7]), 10, t0)
                .standing
        );
        assert_eq!(registry.bundle_waiting_hint(), 0);

        // A registry reset drops every wait.
        register(&registry, 5, policy(14, 3, &[8]));
        assert_eq!(registry.touch(10, &[key(8)]), 1);
        let job = registry.take_job(10).unwrap();
        registry.complete_job(&job, &bundle_refusal(&[8]), 10, t0);
        assert_eq!(registry.bundle_waiting_hint(), 1);
        registry.clear();
        assert_eq!(registry.bundle_waiting_hint(), 0);
        assert_eq!(registry.park_bundle_blocked(&job), BundleParkOutcome::Gone);
    }

    /// With the wake off, a bundle conflict takes the doubling holder retries as before.
    #[test]
    fn without_the_wake_a_bundle_lock_refusal_takes_the_holder_retries() {
        let registry = StandingRegistry::with_min_move_bps(0).with_bundle_release_wake(false);
        register(&registry, 1, policy(14, 3, &[7]));
        let t0 = Instant::now();
        assert_eq!(registry.touch(10, &[key(7)]), 1);
        let job = registry.take_job(10).unwrap();
        registry.complete_job(&job, &bundle_refusal(&[7]), 10, t0);
        assert_eq!(registry.bundle_waiting_hint(), 0);
        assert_eq!(
            registry.next_lock_retry_in(t0),
            Some(holder_lock_retry_delay(0))
        );
        assert!(!registry.wait_for_bundle_release(
            1,
            &[BundleLockBlocker {
                pubkey: key(7),
                writable: true,
            }],
            t0
        ));
        let job = {
            assert_eq!(
                registry.requeue_lock_retries(t0 + holder_lock_retry_delay(0)),
                1
            );
            registry.take_job(10).unwrap()
        };
        assert_eq!(job.queued_by, QueuedBy::LockRetry);
        assert!(job.bundle_blockers.is_none());
    }

    /// Apply the release policy to initial submissions too.
    #[test]
    fn an_initial_submission_refused_on_bundle_locks_waits_for_their_release() {
        let registry = StandingRegistry::with_min_move_bps(0);
        register(&registry, 1, policy(14, 3, &[7]));
        let t0 = Instant::now();
        let blockers = [BundleLockBlocker {
            pubkey: key(9),
            writable: false,
        }];
        assert!(!registry.wait_for_bundle_release(1, &[], t0), "no blockers");
        assert!(
            !registry.wait_for_bundle_release(2, &blockers, t0),
            "unknown id"
        );
        let epoch = registry.bundle_wait_epoch();
        assert!(registry.wait_for_bundle_release(1, &blockers, t0));
        assert!(registry.bundle_wait_epoch() > epoch);
        assert_eq!(registry.next_lock_retry_in(t0), None);
        assert_eq!(
            registry.state.lock().unwrap().entries[&1].lock_retries_left,
            STANDING_MAX_LOCK_RETRIES - 1
        );
        assert_eq!(
            registry
                .requeue_bundle_releases(t0, 10, held_by(&[key(9)]))
                .queued,
            0
        );
        let t1 = t0 + Duration::from_micros(50);
        assert_eq!(
            registry
                .requeue_bundle_releases(t1, 10, held_by(&[]))
                .queued,
            1
        );
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.attempt, 1);
        assert_eq!(job.queued_by, QueuedBy::BundleRelease);
        assert_eq!(
            job.bundle_release,
            Some(BundleReleaseStamp {
                refused_at: t0,
                queued_at: t1,
            })
        );
    }

    #[test]
    fn standing_execution_lock_wait_defaults_to_the_spin() {
        if std::env::var_os("VAULT_MEV_STANDING_EXECUTION_LOCK_WAIT_US").is_none() {
            assert_eq!(standing_execution_lock_wait(), STANDING_LOCK_SPIN_DEFAULT);
        }
        if std::env::var_os("VAULT_MEV_STANDING_LOCK_RETRY").is_none() {
            assert!(!standing_lock_retry());
        }
        if std::env::var_os("VAULT_MEV_STANDING_BUNDLE_LOCK_SPIN").is_none() {
            assert!(bundle_conflict_fails_fast());
        }
        if std::env::var_os("VAULT_MEV_STANDING_BUNDLE_RELEASE_WAKE").is_none() {
            assert!(standing_bundle_release_wake());
            assert!(StandingRegistry::default().bundle_release_wake());
        }
        if std::env::var_os("VAULT_MEV_STANDING_BANK_RELEASE_WAKE").is_none() {
            assert!(standing_bank_release_wake());
            assert!(StandingRegistry::default().bank_release_wake());
        }
        if std::env::var_os("VAULT_MEV_STANDING_BANK_RELEASE_LOCK_WAIT_US").is_none() {
            assert_eq!(standing_bank_release_lock_wait(), Duration::ZERO);
        }
    }

    /// A re-execution refused on bank `bank_id`'s own account locks, which held `accounts` (all
    /// written by us): another banking-stage batch had them.
    fn bank_refusal(bank_id: u64, accounts: &[u8]) -> LeaderSubmitTransactionResult {
        LeaderSubmitTransactionResult {
            bank_id: Some(bank_id),
            bank_lock_blockers: Some(
                accounts
                    .iter()
                    .map(|byte| BundleLockBlocker {
                        pubkey: key(*byte),
                        writable: true,
                    })
                    .collect(),
            ),
            ..lock_timeout()
        }
    }

    /// The leader bank's locks as a set of held accounts, readable for every refusing bank.
    fn bank_held_by(
        locked: &[Pubkey],
    ) -> impl FnMut(u64, &[BundleLockBlocker]) -> Option<Vec<bool>> + '_ {
        move |_, blockers| {
            Some(
                blockers
                    .iter()
                    .map(|blocker| locked.contains(&blocker.pubkey))
                    .collect(),
            )
        }
    }

    /// Test release of an account held by an uncommitted batch.
    #[test]
    fn a_bank_lock_refusal_waits_for_the_release_of_its_accounts() {
        let registry = StandingRegistry::with_min_move_bps(0);
        register(&registry, 1, policy(14, 3, &[7]));
        let t0 = Instant::now();
        assert_eq!(registry.touch(10, &[key(7)]), 1);
        let job = registry.take_job(10).unwrap();
        assert!(job.bank_blockers.is_none());
        let epoch = registry.bank_wait_epoch();
        let completion = registry.complete_job(&job, &bank_refusal(5, &[7, 8]), 10, t0);
        assert!(completion.standing);
        assert_eq!(registry.bank_waiting_hint(), 1);
        assert_eq!(registry.bundle_waiting_hint(), 0);
        assert!(
            registry.bank_wait_epoch() > epoch,
            "the executor checks once"
        );
        assert_eq!(registry.next_lock_retry_in(t0), None, "no timer");
        assert_eq!(executions_in_slot(&registry), (10, 0), "nothing ran");

        let t1 = t0 + Duration::from_micros(40);
        assert_eq!(
            registry.requeue_bank_releases(t1, 10, bank_held_by(&[key(7), key(8)])),
            BankReleaseRequeue {
                checked: 1,
                queued: 0,
                unknown: 0,
                deferred: 0,
            }
        );
        assert_eq!(
            registry
                .requeue_bank_releases(t1, 10, bank_held_by(&[key(8)]))
                .queued,
            0,
            "one of the two is not enough"
        );
        assert!(registry.take_job(10).is_none());

        let t2 = t0 + Duration::from_micros(120);
        assert_eq!(
            registry.requeue_bank_releases(t2, 10, bank_held_by(&[])),
            BankReleaseRequeue {
                checked: 1,
                queued: 1,
                unknown: 0,
                deferred: 0,
            }
        );
        assert_eq!(
            registry.requeue_bank_releases(t2, 10, bank_held_by(&[])),
            BankReleaseRequeue::default(),
            "already queued"
        );
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.attempt, 2);
        assert_eq!(job.queued_by, QueuedBy::BankRelease);
        assert_eq!(
            job.bank_release,
            Some(BundleReleaseStamp {
                refused_at: t0,
                queued_at: t2,
            })
        );
        assert!(job.bundle_release.is_none());
        let (bank_id, blockers) = job.bank_blockers.clone().unwrap();
        assert_eq!(
            (bank_id, blockers.len()),
            (5, 2),
            "checked again at take time"
        );
        // Another batch took the vault again first: refused, and waiting for the next release.
        registry.complete_job(&job, &bank_refusal(5, &[7]), 10, t2);
        assert_eq!(registry.bank_waiting_hint(), 1);
        assert_eq!(registry.next_lock_retry_in(t2), None);
        assert_eq!(
            registry
                .requeue_bank_releases(t2, 10, bank_held_by(&[key(8)]))
                .queued,
            1,
            "only the vault blocks it now"
        );
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.attempt, 3, "lock refusals spend no attempt");
        // It ran and reverted: the wait is over, and the next run needs a touch.
        let completion = registry.complete_job(
            &job,
            &result(
                SubmitTransactionStatus::ExecutionFailed,
                Some("Custom(6001)"),
            ),
            10,
            t2,
        );
        assert!(completion.standing);
        assert_eq!(registry.bank_waiting_hint(), 0);
        assert_eq!(
            registry.requeue_bank_releases(t2, 10, bank_held_by(&[])),
            BankReleaseRequeue::default()
        );
        assert_eq!(registry.touch(10, &[key(7)]), 1);
        assert_eq!(registry.take_job(10).unwrap().queued_by, QueuedBy::Touch);
    }

    /// A touch while the bank's locks still hold the accounts queues the entry, but the executor
    /// parks it at take time: nothing runs, nothing is charged, and the release that follows
    /// runs it.
    #[test]
    fn a_job_taken_while_its_bank_lock_is_held_is_parked_for_the_release() {
        let registry = StandingRegistry::with_min_move_bps(0);
        register(&registry, 1, policy(14, 2, &[7]));
        let t0 = Instant::now();
        assert_eq!(registry.touch(10, &[key(7)]), 1);
        let job = registry.take_job(10).unwrap();
        registry.complete_job(&job, &bank_refusal(5, &[7]), 10, t0);
        let lock_retries = registry.state.lock().unwrap().entries[&1].lock_retries_left;

        assert_eq!(registry.touch(10, &[key(7)]), 1);
        let touched = registry.take_job(10).unwrap();
        assert_eq!(touched.queued_by, QueuedBy::Touch);
        assert!(touched.bank_blockers.is_some());
        assert!(touched.bundle_blockers.is_none());
        assert_eq!(
            registry
                .requeue_bank_releases(t0, 10, bank_held_by(&[]))
                .checked,
            0,
            "in flight: left to the check at take time"
        );
        assert_eq!(
            registry.park_bundle_blocked(&touched),
            BundleParkOutcome::Parked
        );
        assert_eq!(executions_in_slot(&registry), (10, 0));
        {
            let state = registry.state.lock().unwrap();
            let entry = &state.entries[&1];
            assert_eq!(entry.lock_retries_left, lock_retries);
            assert_eq!(entry.attempts_left, 2);
            assert!(!entry.in_flight);
        }
        let t1 = t0 + Duration::from_micros(200);
        assert_eq!(
            registry
                .requeue_bank_releases(t1, 10, bank_held_by(&[]))
                .queued,
            1
        );
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.attempt, 2, "the parked take spent no attempt");
        assert_eq!(job.queued_by, QueuedBy::BankRelease);
        assert_eq!(job.queued_touch, touched.queued_touch);
        let completion = registry.complete_job(
            &job,
            &result(SubmitTransactionStatus::Success, None),
            10,
            t1,
        );
        assert_eq!(completion.removal, Some(StandingRemoval::Landed));
        assert_eq!(registry.bank_waiting_hint(), 0);
    }

    /// The holder released between the refusal and tx-submit's read of the locks: no accounts
    /// named, and the entry goes again at the next check instead of waiting for a touch.
    #[test]
    fn a_bank_refusal_whose_holder_already_released_goes_again_at_once() {
        let registry = StandingRegistry::with_min_move_bps(0);
        register(&registry, 1, policy(14, 3, &[7]));
        let t0 = Instant::now();
        assert_eq!(registry.touch(10, &[key(7)]), 1);
        let job = registry.take_job(10).unwrap();
        registry.complete_job(&job, &bank_refusal(5, &[]), 10, t0);
        assert_eq!(registry.bank_waiting_hint(), 1);
        assert_eq!(
            registry
                .requeue_bank_releases(t0, 10, bank_held_by(&[key(7)]))
                .queued,
            1
        );
        assert_eq!(
            registry.take_job(10).unwrap().queued_by,
            QueuedBy::BankRelease
        );
    }

    /// Locks that cannot be read (no leader bank, or the mutex was busy) leave the entry waiting
    /// and say so, so the executor reads them again; each refusing bank is read once, and a
    /// later bank answers for the refusal of an earlier one.
    #[test]
    fn bank_releases_are_read_once_per_refusing_bank_and_unknown_answers_keep_waiting() {
        let registry = StandingRegistry::with_min_move_bps(0);
        register(&registry, 1, policy(14, 3, &[7]));
        register(&registry, 2, policy(14, 3, &[8]));
        register(&registry, 3, policy(14, 3, &[9]));
        let t0 = Instant::now();
        assert_eq!(registry.touch(10, &[key(7), key(8), key(9)]), 3);
        for _ in 0..3 {
            let job = registry.take_job(10).unwrap();
            let bank = if job.request_id == 3 { 6 } else { 5 };
            registry.complete_job(
                &job,
                &bank_refusal(bank, &[job.request_id as u8 + 6]),
                10,
                t0,
            );
        }
        assert_eq!(registry.bank_waiting_hint(), 3);
        let mut reads = Vec::new();
        let outcome = registry.requeue_bank_releases(t0, 10, |bank_id, blockers| {
            reads.push((bank_id, blockers.len()));
            (bank_id == 6).then(|| vec![false; blockers.len()])
        });
        assert_eq!(reads, vec![(5, 2), (6, 1)]);
        assert_eq!(
            outcome,
            BankReleaseRequeue {
                checked: 3,
                queued: 1,
                unknown: 2,
                deferred: 0,
            }
        );
        assert_eq!(registry.take_job(10).unwrap().request_id, 3);
        assert!(registry.take_job(10).is_none());
        assert_eq!(
            registry
                .requeue_bank_releases(t0, 10, bank_held_by(&[]))
                .queued,
            2
        );
    }

    /// The kill switch: with the wake off a bank-lock refusal takes the timed holder retries
    /// (its holder may release without touching the entry), the interim rule.
    #[test]
    fn without_the_bank_wake_a_bank_lock_refusal_takes_the_holder_retries() {
        let registry = StandingRegistry::with_min_move_bps(0).with_bank_release_wake(false);
        register(&registry, 1, policy(14, 3, &[7]));
        let t0 = Instant::now();
        assert_eq!(registry.touch(10, &[key(7)]), 1);
        let job = registry.take_job(10).unwrap();
        registry.complete_job(&job, &bank_refusal(5, &[7]), 10, t0);
        assert_eq!(registry.bank_waiting_hint(), 0);
        assert_eq!(
            registry.next_lock_retry_in(t0),
            Some(STANDING_LOCK_RETRY_DELAY)
        );
        assert!(!registry.wait_for_bank_release(1, 5, &[], t0));
        let job = registry.take_job(10);
        assert!(job.is_none(), "not due yet");
        assert_eq!(
            registry.requeue_lock_retries(t0 + STANDING_LOCK_RETRY_DELAY),
            1
        );
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.queued_by, QueuedBy::LockRetry);
        assert!(job.bank_blockers.is_none());
    }

    #[test]
    fn an_initial_submission_refused_on_bank_locks_waits_for_their_release() {
        let registry = StandingRegistry::with_min_move_bps(0);
        register(&registry, 1, policy(14, 3, &[7]));
        let t0 = Instant::now();
        let blockers = [BundleLockBlocker {
            pubkey: key(7),
            writable: true,
        }];
        assert!(
            !registry.wait_for_bank_release(2, 5, &blockers, t0),
            "unknown id"
        );
        let epoch = registry.bank_wait_epoch();
        assert!(registry.wait_for_bank_release(1, 5, &blockers, t0));
        assert!(registry.bank_wait_epoch() > epoch);
        assert_eq!(registry.next_lock_retry_in(t0), None);
        assert_eq!(
            registry.state.lock().unwrap().entries[&1].lock_retries_left,
            STANDING_MAX_LOCK_RETRIES - 1
        );
        assert_eq!(
            registry
                .requeue_bank_releases(t0, 10, bank_held_by(&[key(7)]))
                .queued,
            0
        );
        let t1 = t0 + Duration::from_micros(30);
        assert_eq!(
            registry
                .requeue_bank_releases(t1, 10, bank_held_by(&[]))
                .queued,
            1
        );
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.attempt, 1);
        assert_eq!(job.queued_by, QueuedBy::BankRelease);
        assert_eq!(
            job.bank_release,
            Some(BundleReleaseStamp {
                refused_at: t0,
                queued_at: t1,
            })
        );
    }

    /// A refusal switches the wait to its own kind: a bank-lock wait followed by a queued
    /// bundle's refusal waits for the bundle only, and the other way round; the waiter counts
    /// stay exact, and cancelling a waiting entry clears them.
    #[test]
    fn a_refusal_of_the_other_kind_switches_the_wait() {
        let registry = StandingRegistry::with_min_move_bps(0);
        register(&registry, 1, policy(14, 4, &[7]));
        let t0 = Instant::now();
        assert_eq!(registry.touch(10, &[key(7)]), 1);
        let job = registry.take_job(10).unwrap();
        registry.complete_job(&job, &bank_refusal(5, &[7]), 10, t0);
        assert_eq!(
            (registry.bank_waiting_hint(), registry.bundle_waiting_hint()),
            (1, 0)
        );

        assert_eq!(
            registry
                .requeue_bank_releases(t0, 10, bank_held_by(&[]))
                .queued,
            1
        );
        let job = registry.take_job(10).unwrap();
        registry.complete_job(&job, &bundle_refusal(&[8]), 10, t0);
        assert_eq!(
            (registry.bank_waiting_hint(), registry.bundle_waiting_hint()),
            (0, 1)
        );
        assert_eq!(
            registry
                .requeue_bank_releases(t0, 10, bank_held_by(&[]))
                .checked,
            0,
            "no longer a bank wait"
        );

        assert_eq!(
            registry
                .requeue_bundle_releases(t0, 10, held_by(&[]))
                .queued,
            1
        );
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.queued_by, QueuedBy::BundleRelease);
        assert!(job.bank_blockers.is_none());
        registry.complete_job(&job, &bank_refusal(6, &[7]), 10, t0);
        assert_eq!(
            (registry.bank_waiting_hint(), registry.bundle_waiting_hint()),
            (1, 0)
        );

        assert!(registry.cancel([1; 16], 1).is_some());
        assert_eq!(registry.state.lock().unwrap().bank_waiters, 0);
        assert_eq!(registry.state.lock().unwrap().bundle_waiters, 0);
    }

    #[test]
    fn disabling_bank_release_wakes_fences_waits_queued_jobs_and_completion() {
        let registry = StandingRegistry::with_min_move_bps(0);
        register(&registry, 1, policy(14, 4, &[7]));
        register(&registry, 2, policy(14, 4, &[8]));
        register(&registry, 3, policy(14, 4, &[9]));
        let t0 = Instant::now();
        assert_eq!(registry.touch(10, &[key(7), key(8), key(9)]), 3);

        // Entry 1: already queued by a bank-lock release before BAM takeover.
        // Entry 2: waiting on bank locks, also queued by a regular touch (must still run).
        // Entry 3: still in flight when BAM takes over (completion must not arm bank_wait).
        let j1 = registry.take_job(10).unwrap();
        let j2 = registry.take_job(10).unwrap();
        let j3 = registry.take_job(10).unwrap();
        registry.complete_job(&j1, &bank_refusal(5, &[7]), 10, t0);
        registry.complete_job(&j2, &bank_refusal(5, &[8]), 10, t0);
        assert_eq!(
            registry
                .requeue_bank_releases(t0, 10, bank_held_by(&[key(8)]))
                .queued,
            1
        );
        assert_eq!(registry.touch(10, &[key(8)]), 1);
        assert_eq!(registry.bank_waiting_hint(), 2);

        // Dispatch under BAM ownership drops entry 1's queued BankRelease and strips entry 2's
        // bank_wait while preserving entry 2's normal touch execution.
        let taken = registry.take_job_with_refund_policy(10, false).unwrap();
        assert_eq!(taken.request_id, j2.request_id);
        assert_eq!(taken.queued_by, QueuedBy::Touch);
        assert!(taken.bank_blockers.is_none());
        assert!(registry.take_job_with_refund_policy(10, false).is_none());
        assert_eq!(registry.bank_waiting_hint(), 0);

        // Entry 3 completes under BAM ownership with a bank-lock refusal: no bank_wait armed
        // and no new timed holder retry injected for a writable conflict.
        registry.complete_job_with_wake_policy(&j3, &bank_refusal(5, &[9]), 10, t0, false);
        assert_eq!(registry.bank_waiting_hint(), 0);
        assert_eq!(registry.next_lock_retry_in(t0), None);
        assert_eq!(
            registry
                .requeue_bank_releases(t0, 10, bank_held_by(&[]))
                .checked,
            0
        );
    }

    #[test]
    fn parking_a_bank_open_job_preserves_target_slot_across_release_requeues() {
        let registry = StandingRegistry::with_min_move_bps(0);
        let t0 = Instant::now();
        // Entry 1: refused on bank N's locks; entry 2: refused on queued bundle locks.
        for id in [1u64, 2] {
            registry
                .register(
                    [1; 16],
                    id,
                    Arc::new(vec![id as u8]),
                    0,
                    vault_mev_api::StandingPolicy {
                        until_slot: 14,
                        max_attempts: 4,
                        watch: vec![BANK_OPEN_WATCH, key(7)],
                    },
                    None,
                    10,
                )
                .unwrap();
        }
        assert_eq!(registry.touch(10, &[key(7)]), 2);
        let j1 = registry.take_job(10).unwrap();
        let j2 = registry.take_job(10).unwrap();
        registry.complete_job(&j1, &bank_refusal(5, &[7]), 10, t0);
        registry.complete_job(&j2, &bundle_refusal(&[7]), 10, t0);

        // Next-slot bank-open event targets slot 11 while bank 10 is still open.
        assert_eq!(registry.queue_bank_open(11, t0), 2);
        let open1 = registry.take_job(10).unwrap();
        let open2 = registry.take_job(10).unwrap();
        assert_eq!(open1.not_before_slot, Some(11));
        assert_eq!(open2.not_before_slot, Some(11));
        assert_eq!(
            registry.park_bundle_blocked(&open1),
            BundleParkOutcome::Parked
        );
        assert_eq!(
            registry.park_bundle_blocked(&open2),
            BundleParkOutcome::Parked
        );

        // Duplicate bank-open for slot 11 stays suppressed, yet release requeue preserves slot 11.
        assert_eq!(registry.queue_bank_open(11, t0), 0);
        assert_eq!(
            registry
                .requeue_bank_releases(t0, 10, bank_held_by(&[]))
                .queued,
            1
        );
        assert_eq!(
            registry
                .requeue_bundle_releases(t0, 10, held_by(&[]))
                .queued,
            1
        );
        let resumed1 = registry.take_job(10).unwrap();
        let resumed2 = registry.take_job(10).unwrap();
        for resumed in [resumed1, resumed2] {
            assert_eq!(resumed.queued_by, QueuedBy::BankOpen);
            assert_eq!(resumed.not_before_slot, Some(11));
            assert!(resumed.bank_release.is_none());
            assert!(resumed.bundle_release.is_none());
        }
    }

    #[test]
    fn parking_requeues_concurrent_bank_open_and_touch_retouches() {
        let registry = StandingRegistry::with_min_move_bps(0);
        let t0 = Instant::now();
        registry
            .register(
                [1; 16],
                1,
                Arc::new(vec![1]),
                0,
                vault_mev_api::StandingPolicy {
                    until_slot: 14,
                    max_attempts: 4,
                    watch: vec![BANK_OPEN_WATCH, key(7)],
                },
                None,
                10,
            )
            .unwrap();
        assert_eq!(registry.touch(10, &[key(7)]), 1);
        let j1 = registry.take_job(10).unwrap();
        registry.complete_job(&j1, &bank_refusal(5, &[7]), 10, t0);
        assert_eq!(
            registry
                .requeue_bank_releases(t0, 10, bank_held_by(&[]))
                .queued,
            1
        );
        let taken = registry.take_job(10).unwrap();
        assert_eq!(taken.queued_by, QueuedBy::BankRelease);

        // A concurrent touch while in flight must be re-queued as Touch, not wiped.
        assert_eq!(registry.touch(10, &[key(7)]), 0);
        assert_eq!(
            registry.park_bundle_blocked(&taken),
            BundleParkOutcome::Parked
        );
        let retouched = registry.take_job(10).unwrap();
        assert_eq!(retouched.queued_by, QueuedBy::Touch);
        assert!(retouched.bank_release.is_none());

        // A concurrent bank-open while in flight must be re-queued as BankOpen with target slot 11.
        assert_eq!(registry.queue_bank_open(11, t0), 1);
        assert_eq!(
            registry.park_bundle_blocked(&retouched),
            BundleParkOutcome::Parked
        );
        let open = registry.take_job(10).unwrap();
        assert_eq!(open.queued_by, QueuedBy::BankOpen);
        assert_eq!(open.not_before_slot, Some(11));
    }

    #[test]
    fn bank_release_probes_deduplicate_shared_blockers_and_cap_each_acquisition() {
        let registry = StandingRegistry::with_min_move_bps(0);
        let t0 = Instant::now();
        let shared = [
            BundleLockBlocker {
                pubkey: key(7),
                writable: true,
            },
            BundleLockBlocker {
                pubkey: key(7),
                writable: true,
            },
            BundleLockBlocker {
                pubkey: key(7),
                writable: false,
            },
        ];
        // 100 entries sharing the same 2 distinct (pubkey, writable) pairs probe only 2 items.
        for id in 1..=100u64 {
            register(&registry, id, policy(14, 2, &[7]));
            assert!(registry.wait_for_bank_release(id, 5, &shared, t0));
        }
        let mut probed = Vec::new();
        let outcome = registry.requeue_bank_releases(t0, 10, |bank_id, blockers| {
            probed.push((bank_id, blockers.len()));
            Some(blockers.iter().map(|b| b.writable).collect())
        });
        assert_eq!(probed, vec![(5, 2)]);
        assert_eq!(
            outcome,
            BankReleaseRequeue {
                checked: 100,
                queued: 0,
                unknown: 0,
                deferred: 0,
            }
        );

        // Distinct accounts above BANK_RELEASE_PROBES_PER_PASS sweep in bounded chunks without
        // starving lower-priority entries at the tail.
        registry.clear();
        let total = (BANK_RELEASE_PROBES_PER_PASS * 2 + 5) as u64;
        let tail_key = Pubkey::new_from_array([255; 32]);
        for id in 1..=total {
            let pk = if id == total {
                tail_key
            } else {
                let mut bytes = [0u8; 32];
                bytes[..8].copy_from_slice(&id.to_le_bytes());
                Pubkey::new_from_array(bytes)
            };
            registry
                .register_with_priority(
                    [1; 16],
                    id,
                    Arc::new(vec![1]),
                    0,
                    vault_mev_api::StandingPolicy {
                        until_slot: 14,
                        max_attempts: 2,
                        watch: vec![pk],
                    },
                    None,
                    10,
                    total - id,
                    None,
                )
                .unwrap();
            assert!(registry.wait_for_bank_release(
                id,
                5,
                &[BundleLockBlocker {
                    pubkey: pk,
                    writable: true,
                }],
                t0,
            ));
        }
        let mut chunk_sizes = Vec::new();
        let mut total_queued = 0usize;
        loop {
            let pass = registry.requeue_bank_releases(t0, 10, |_, blockers| {
                assert!(blockers.len() <= BANK_RELEASE_PROBES_PER_PASS);
                chunk_sizes.push(blockers.len());
                Some(blockers.iter().map(|b| b.pubkey != tail_key).collect())
            });
            total_queued += pass.queued;
            if pass.deferred == 0 {
                break;
            }
        }
        assert_eq!(
            chunk_sizes,
            vec![
                BANK_RELEASE_PROBES_PER_PASS,
                BANK_RELEASE_PROBES_PER_PASS,
                5
            ]
        );
        assert_eq!(total_queued, 1);
        assert_eq!(registry.take_job(10).unwrap().request_id, total);

        // Empty blockers queue without invoking `held`.
        registry.clear();
        register(&registry, 1, policy(14, 2, &[7]));
        assert!(registry.wait_for_bank_release(1, 5, &[], t0));
        let empty_pass = registry.requeue_bank_releases(t0, 10, |_, _| {
            panic!("empty blocker slice should not acquire bank account locks");
        });
        assert_eq!(empty_pass.queued, 1);

        // Oversized single entry (> BANK_RELEASE_PROBES_PER_PASS unique blockers) is still chunked.
        registry.clear();
        register(&registry, 1, policy(14, 2, &[7]));
        let huge: Vec<BundleLockBlocker> = (0..(BANK_RELEASE_PROBES_PER_PASS + 17))
            .map(|i| {
                let mut bytes = [0u8; 32];
                bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
                BundleLockBlocker {
                    pubkey: Pubkey::new_from_array(bytes),
                    writable: true,
                }
            })
            .collect();
        assert!(registry.wait_for_bank_release(1, 5, &huge, t0));
        let mut huge_chunks = Vec::new();
        let huge_pass = registry.requeue_bank_releases(t0, 10, |_, blockers| {
            assert!(blockers.len() <= BANK_RELEASE_PROBES_PER_PASS);
            huge_chunks.push(blockers.len());
            Some(vec![false; blockers.len()])
        });
        assert_eq!(huge_chunks, vec![BANK_RELEASE_PROBES_PER_PASS, 17]);
        assert_eq!(huge_pass.queued, 1);
        assert_eq!(huge_pass.deferred, 0);
    }

    /// Test fee payer. Account 6 is its settlement account.
    const PAYER: u8 = 60;
    const TEST_PROGRAM: Pubkey = Pubkey::new_from_array([41; 32]);

    fn test_legs(watch: &[Pubkey], prepared: &PreparedTransaction) -> Option<StandingLegs> {
        standing_legs(watch, prepared, TEST_PROGRAM)
    }

    fn wsol_account(byte: u8, amount: u64) -> PreparedTokenAccount {
        PreparedTokenAccount {
            pubkey: key(byte),
            mint: WSOL_MINT,
            owner: if byte == 6 { key(PAYER) } else { key(61) },
            amount,
        }
    }

    /// Synthetic instruction with two settlement boundaries and additional token accounts.
    fn flash_loan_envelope(first: u8, last: u8, balances: (u64, u64)) -> PreparedTransaction {
        let token = |byte: u8| PreparedTokenAccount {
            pubkey: key(byte),
            mint: key(99),
            owner: if byte == 22 { key(PAYER) } else { key(61) },
            amount: 1,
        };
        let instruction = |program: Pubkey, bytes: &[u8]| PreparedInstruction {
            program_id: program,
            accounts: bytes.iter().map(|byte| key(*byte)).collect(),
        };
        PreparedTransaction::for_tests(
            key(PAYER),
            vec![
                instruction(key(40), &[5, 30, 31]),
                instruction(
                    TEST_PROGRAM,
                    &[41, 6, 22, 42, 44, first, 20, 22, 6, 43, 45, 21, last, 9],
                ),
                instruction(key(40), &[5, 30]),
            ],
            vec![
                wsol_account(5, 10_000),
                wsol_account(6, 1),
                wsol_account(first, balances.0),
                wsol_account(last, balances.1),
                wsol_account(9, 50_000),
                token(20),
                token(21),
                token(22),
            ],
        )
    }

    #[test]
    fn legs_are_read_from_the_settlement_instruction() {
        let watch: Vec<Pubkey> = [5u8, 7, 8, 9, 20, 21, 22]
            .iter()
            .map(|byte| key(*byte))
            .collect();
        assert_eq!(
            test_legs(&watch, &flash_loan_envelope(7, 8, (1, 1))),
            Some(StandingLegs {
                first: vec![key(7)],
                last: vec![key(8), key(9)],
            })
        );
        assert_eq!(
            test_legs(&watch, &flash_loan_envelope(8, 7, (1, 1))),
            Some(StandingLegs {
                first: vec![key(8)],
                last: vec![key(7), key(9)],
            })
        );
        // The same accounts under an unrelated program give no direction.
        let unrelated_program = PreparedTransaction::for_tests(
            key(PAYER),
            vec![PreparedInstruction {
                program_id: key(46),
                accounts: [6u8, 6, 7, 20, 21, 8]
                    .iter()
                    .map(|byte| key(*byte))
                    .collect(),
            }],
            vec![wsol_account(6, 1), wsol_account(7, 1), wsol_account(8, 1)],
        );
        assert_eq!(test_legs(&watch, &unrelated_program), None);
        // A single occurrence does not bound the legs.
        let once = PreparedTransaction::for_tests(
            key(PAYER),
            vec![PreparedInstruction {
                program_id: TEST_PROGRAM,
                accounts: [22u8, 6, 43, 45, 21, 8]
                    .iter()
                    .map(|byte| key(*byte))
                    .collect(),
            }],
            vec![wsol_account(6, 1), wsol_account(8, 1)],
        );
        assert_eq!(test_legs(&watch, &once), None);
    }

    /// Additional fee accounts cannot change the settlement boundaries.
    #[test]
    fn unwatched_fee_accounts_after_the_last_leg_do_not_move_it() {
        let watch: Vec<Pubkey> = [7u8, 8, 20, 21].iter().map(|byte| key(*byte)).collect();
        let envelope = |first: u8, last: u8| {
            PreparedTransaction::for_tests(
                key(PAYER),
                vec![PreparedInstruction {
                    program_id: TEST_PROGRAM,
                    accounts: [
                        6u8, 22, 42, 44, first, 20, 22, 6, 43, 45, 21, last, 34, 35, 36,
                    ]
                    .iter()
                    .map(|byte| key(*byte))
                    .collect(),
                }],
                vec![
                    wsol_account(6, 1),
                    wsol_account(first, 1),
                    wsol_account(last, 1),
                    wsol_account(34, 1),
                    wsol_account(35, 1),
                    wsol_account(36, 1),
                ],
            )
        };
        let forward_legs = test_legs(&watch, &envelope(7, 8)).unwrap();
        assert_eq!(
            forward_legs,
            StandingLegs {
                first: vec![key(7)],
                last: vec![key(8)],
            }
        );
        // Both watched accounts gained WSOL.
        assert_eq!(
            touch_direction(Some(&forward_legs), &[(key(8), 500), (key(7), 100)]),
            TouchDirection::Favored
        );
        assert_eq!(
            test_legs(&watch, &envelope(8, 7)),
            Some(StandingLegs {
                first: vec![key(8)],
                last: vec![key(7)],
            })
        );
    }

    #[test]
    fn touch_direction_reverses_the_trigger() {
        let legs = StandingLegs {
            first: vec![key(7)],
            last: vec![key(8), key(9)],
        };
        let legs = Some(&legs);
        // WSOL left the first leg's pool, or entered the last leg's: buy first, sell last.
        assert_eq!(
            touch_direction(legs, &[(key(7), -500)]),
            TouchDirection::Favored
        );
        assert_eq!(
            touch_direction(legs, &[(key(8), 500)]),
            TouchDirection::Favored
        );
        assert_eq!(
            touch_direction(legs, &[(key(7), 500)]),
            TouchDirection::Disfavored
        );
        assert_eq!(
            touch_direction(legs, &[(key(8), -500)]),
            TouchDirection::Disfavored
        );
        // A sell into the last leg's pool pays its fee account a little: the vault decides.
        assert_eq!(
            touch_direction(legs, &[(key(8), -500), (key(9), 2)]),
            TouchDirection::Disfavored
        );
        assert_eq!(
            touch_direction(legs, &[(key(7), 0)]),
            TouchDirection::Unknown
        );
        assert_eq!(
            touch_direction(legs, &[(key(10), 500)]),
            TouchDirection::Unknown
        );
        assert_eq!(
            touch_direction(None, &[(key(7), -500)]),
            TouchDirection::Unknown
        );
    }

    /// Both directions of one pair, as the client arms them: entry 1 buys on pool A (WSOL vault
    /// 7) and sells on pool B (8), entry 2 the reverse.
    #[test]
    fn unconfigured_program_preserves_an_undirected_standing_entry() {
        let registry = StandingRegistry::with_min_move_bps(0);
        register(&registry, 1, policy(14, 16, &[5, 7, 8, 9, 20, 21, 22]));
        let prepared = Arc::new(flash_loan_envelope(7, 8, (1_000, 1_000)));
        assert!(registry.attach_prepared_for_program(1, prepared, None));
        assert_eq!(registry.legs(1), None);
        let touched = TouchedAccount {
            pubkey: key(7),
            token_balance: Some(1_100),
            tx_index: Some(100),
        };
        registry.touch_observed(10, &[touched], Instant::now());
        let job = registry.take_job(10).unwrap();
        assert_eq!(job.request_id, 1);
        assert!(job.prepared.is_some());
        assert_eq!(job.direction, TouchDirection::Unknown);
    }

    #[test]
    fn a_touch_runs_the_favoured_direction_first() {
        let registry = StandingRegistry::with_min_move_bps(0);
        register(&registry, 1, policy(14, 16, &[5, 7, 8, 9, 20, 21, 22]));
        register(&registry, 2, policy(14, 16, &[5, 7, 8, 9, 20, 21, 22]));
        assert!(registry.attach_prepared_for_program(
            1,
            Arc::new(flash_loan_envelope(7, 8, (1_000, 1_000))),
            Some(TEST_PROGRAM),
        ));
        assert!(registry.attach_prepared_for_program(
            2,
            Arc::new(flash_loan_envelope(8, 7, (1_000, 1_000))),
            Some(TEST_PROGRAM),
        ));
        assert_eq!(registry.legs(1).map(|legs| legs.first), Some(vec![key(7)]));
        assert_eq!(registry.legs(2).map(|legs| legs.first), Some(vec![key(8)]));
        let vault = |byte: u8, balance: u64| TouchedAccount {
            pubkey: key(byte),
            token_balance: Some(balance),
            tx_index: Some(100),
        };
        let run = |registry: &StandingRegistry| -> Vec<(u64, TouchDirection)> {
            let mut order = Vec::new();
            while let Some(job) = registry.take_job(10) {
                order.push((job.request_id, job.direction));
                registry.complete_job(
                    &job,
                    &result(
                        SubmitTransactionStatus::ExecutionFailed,
                        Some("Custom(6000)"),
                    ),
                    10,
                    Instant::now(),
                );
            }
            order
        };

        // A buy on pool A: WSOL into A, the token dear there. Sell on A first: entry 2.
        assert_eq!(
            registry
                .touch_observed(10, &[vault(7, 1_100)], Instant::now())
                .queued,
            2
        );
        assert_eq!(
            run(&registry),
            vec![
                (2, TouchDirection::Favored),
                (1, TouchDirection::Disfavored)
            ]
        );
        // A sell on pool A, measured against the balance the last touch left: entry 1.
        assert_eq!(
            registry
                .touch_observed(10, &[vault(7, 1_050)], Instant::now())
                .queued,
            2
        );
        assert_eq!(
            run(&registry),
            vec![
                (1, TouchDirection::Favored),
                (2, TouchDirection::Disfavored)
            ]
        );
        // A replayed block moved pool B; our next touch on B compares with that balance, not
        // with the one preparation read.
        registry.observe_balances(&[vault(8, 2_000)]);
        assert_eq!(
            registry
                .touch_observed(10, &[vault(8, 1_900)], Instant::now())
                .queued,
            2
        );
        assert_eq!(
            run(&registry),
            vec![
                (2, TouchDirection::Favored),
                (1, TouchDirection::Disfavored)
            ]
        );
        // No balance move on a leg: the old order (request id).
        assert_eq!(
            registry
                .touch_observed(
                    10,
                    &[TouchedAccount {
                        pubkey: key(20),
                        token_balance: Some(5),
                        tx_index: None
                    }],
                    Instant::now()
                )
                .queued,
            2
        );
        assert_eq!(
            run(&registry),
            vec![(1, TouchDirection::Unknown), (2, TouchDirection::Unknown)]
        );
    }

    #[test]
    fn balances_follow_only_watched_accounts_and_leave_with_their_watchers() {
        let registry = StandingRegistry::with_min_move_bps(0);
        register(&registry, 1, policy(14, 3, &[7]));
        registry.observe_balances(&[
            TouchedAccount {
                pubkey: key(7),
                token_balance: Some(10),
                tx_index: None,
            },
            TouchedAccount {
                pubkey: key(9),
                token_balance: Some(10),
                tx_index: None,
            },
        ]);
        {
            let state = registry.state.lock().unwrap();
            assert_eq!(state.balances.get(&key(7)), Some(&10));
            assert!(!state.balances.contains_key(&key(9)));
        }
        assert!(registry.cancel([1; 16], 1).is_some());
        assert!(registry.state.lock().unwrap().balances.is_empty());
    }

    #[test]
    fn standing_lock_wait_defaults_to_two_milliseconds() {
        if std::env::var_os("VAULT_MEV_STANDING_LOCK_WAIT_US").is_none() {
            assert_eq!(standing_lock_wait(), Duration::from_millis(2));
        }
    }
}
