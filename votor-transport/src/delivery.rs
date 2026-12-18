//! Local delivery metadata. None of this changes the consensus wire format.
use {
    bytes::Bytes,
    solana_pubkey::Pubkey,
    std::{
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
        time::{Duration, Instant},
    },
};

pub(crate) const RETRY_POLL_INTERVAL: Duration = Duration::from_millis(20);
pub(crate) const RETRY_INTERVAL: Duration = Duration::from_millis(100);
pub const MAX_REWARD_AGE: Duration = Duration::from_secs(4);
pub(crate) const MAX_REWARD_SENDS: usize = 4;
pub(crate) const MAX_PENDING_REWARDS: usize = 16;

/// Routing and expiry of an already-signed notarize or skip vote.
#[derive(Clone, Debug)]
pub struct RewardVote {
    pub slot: u64,
    pub reward_slot: u64,
    pub leader: Pubkey,
    pub expires_at: Instant,
    /// Shared progress, updated by the voting service even when there are no new votes.
    pub finalized_slot: Arc<AtomicU64>,
    /// Entering standstill cancels outstanding targeted copies.
    pub retry_cancelled: Arc<AtomicBool>,
}

/// The endpoint's local egress envelope, never serialized onto the network.
#[derive(Debug)]
pub struct OutboundMessage {
    pub(crate) data: Bytes,
    pub(crate) identity: Option<Pubkey>,
    pub(crate) created_at: Instant,
    pub(crate) queued_at: Instant,
    pub(crate) reward: Option<RewardVote>,
}

impl OutboundMessage {
    pub fn consensus(data: Bytes, identity: Pubkey, reward: Option<RewardVote>) -> Self {
        Self::consensus_at(data, identity, reward, Instant::now())
    }

    /// `created_at` precedes signing and persistence for freshly generated votes.
    pub fn consensus_at(
        data: Bytes,
        identity: Pubkey,
        reward: Option<RewardVote>,
        created_at: Instant,
    ) -> Self {
        Self {
            data,
            identity: Some(identity),
            created_at,
            queued_at: Instant::now(),
            reward,
        }
    }
}

/// Unattributed transport probes used by endpoint tests and non-consensus callers.
impl From<Bytes> for OutboundMessage {
    fn from(data: Bytes) -> Self {
        let now = Instant::now();
        Self {
            data,
            identity: None,
            created_at: now,
            queued_at: now,
            reward: None,
        }
    }
}

pub(crate) struct PendingReward {
    pub data: Bytes,
    pub identity: Pubkey,
    pub created_at: Instant,
    pub vote: RewardVote,
    pub next_retry: Instant,
    pub sends: usize,
    pub retry_disabled: bool,
}

impl PendingReward {
    pub fn expired(&self, now: Instant) -> bool {
        now >= self.vote.expires_at
            || self.vote.finalized_slot.load(Ordering::Relaxed) >= self.vote.reward_slot
    }

    pub fn sent(&mut self, now: Instant, rtt: Duration) {
        self.sends = self.sends.saturating_add(1);
        let backoff = RETRY_INTERVAL.saturating_mul(1u32 << self.sends.saturating_sub(1).min(2));
        self.next_retry = now
            .checked_add(backoff.max(rtt).min(Duration::from_millis(400)))
            .unwrap_or(now);
    }
}

/// Shadow-account every accepted datagram against the receiver's burst allowance.
/// Only speculative retries are gated: original consensus must never be dropped
/// because retries spent credit. Debt suppresses retries until capacity recovers.
pub(crate) struct SendBudget {
    tokens: f64,
    updated: Instant,
}

impl SendBudget {
    pub fn new(rate: usize, now: Instant) -> Self {
        Self {
            tokens: rate as f64,
            updated: now,
        }
    }

    fn refill(&mut self, rate: usize, now: Instant) {
        self.tokens = (self.tokens
            + now.saturating_duration_since(self.updated).as_secs_f64() * rate as f64)
            .min(rate as f64);
        self.updated = now;
    }

    pub fn retry_allowed(&mut self, rate: usize, now: Instant) -> bool {
        self.refill(rate, now);
        // Leave up to a full second of new consensus (normally 30 packets).
        let reserve = (rate.saturating_mul(3) / 5).min(30);
        self.tokens >= reserve.saturating_add(1) as f64
    }

    /// Called only after Quinn accepts a datagram. Returns whether it used debt.
    pub fn record_send(&mut self, rate: usize, now: Instant) -> bool {
        self.refill(rate, now);
        let over_budget = self.tokens < 1.0;
        self.tokens -= 1.0;
        over_budget
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    #[test]
    fn retries_share_budget_and_reserve_fresh_consensus() {
        let now = Instant::now();
        let mut budget = SendBudget::new(50, now);
        for _ in 0..20 {
            assert!(budget.retry_allowed(50, now));
            assert!(!budget.record_send(50, now));
        }
        assert!(!budget.retry_allowed(50, now));
        for _ in 0..30 {
            assert!(!budget.record_send(50, now));
        }
        assert!(!budget.retry_allowed(50, now + Duration::from_millis(600)));
        assert!(budget.retry_allowed(50, now + Duration::from_millis(620)));
        // Admission checks for a deferred or failed send must not spend credit.
        assert!(budget.retry_allowed(50, now + Duration::from_millis(620)));
    }

    #[test]
    fn finalization_of_vote_does_not_expire_reward_retry() {
        let now = Instant::now();
        let finalized_slot = Arc::new(AtomicU64::new(100));
        let mut pending = PendingReward {
            data: Bytes::from_static(b"signed vote"),
            identity: Pubkey::new_unique(),
            created_at: now,
            vote: RewardVote {
                slot: 100,
                reward_slot: 108,
                leader: Pubkey::new_unique(),
                expires_at: now + Duration::from_secs(2),
                finalized_slot: finalized_slot.clone(),
                retry_cancelled: Arc::default(),
            },
            next_retry: now,
            sends: 0,
            retry_disabled: false,
        };
        assert!(!pending.expired(now));
        pending.sent(now, Duration::from_millis(250));
        assert_eq!(pending.next_retry, now + Duration::from_millis(250));
        assert!(pending.expired(now + Duration::from_secs(2)));
        finalized_slot.store(108, Ordering::Relaxed);
        assert!(pending.expired(now));
    }

    #[test]
    fn retries_do_not_drop_a_later_burst_of_fresh_consensus() {
        let now = Instant::now();
        let mut budget = SendBudget::new(50, now);
        for _ in 0..30 {
            budget.record_send(50, now);
        }
        for _ in 0..10 {
            if budget.retry_allowed(50, now) {
                budget.record_send(50, now);
            }
        }
        for _ in 0..20 {
            assert!(!budget.record_send(50, now));
        }
        // Original overload still goes through and prevents speculative sends.
        assert!(budget.record_send(50, now));
        assert!(!budget.retry_allowed(50, now + Duration::from_millis(620)));
        assert!(budget.retry_allowed(50, now + Duration::from_millis(640)));
    }
}
