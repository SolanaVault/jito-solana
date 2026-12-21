//! Bounded communication with the background endpoint discovery worker.
use {
    crossbeam_channel::{Receiver, Sender, bounded},
    solana_pubkey::Pubkey,
    std::{
        collections::HashMap,
        net::SocketAddr,
        sync::{
            Mutex,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
        time::{Duration, Instant},
    },
};

pub const RECOVERY_COOLDOWN: Duration = Duration::from_secs(30);
const CAPACITY: usize = 64;
const LEADER_CAPACITY: usize = 8;
const TIMEOUT_STREAK_WINDOW: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryTrigger {
    InvalidIdentity,
    HandshakeTimeout,
    CanonicalRecheck,
}

impl RecoveryTrigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidIdentity => "invalid_identity",
            Self::HandshakeTimeout => "handshake_timeout",
            Self::CanonicalRecheck => "canonical_recheck",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RecoveryRequest {
    pub peer: Pubkey,
    pub local_identity: Pubkey,
    pub failed_address: SocketAddr,
    pub canonical_address: Option<SocketAddr>,
    pub generation: u64,
    pub requested_at: Instant,
    pub trigger: RecoveryTrigger,
}

#[derive(Clone, Copy, Debug)]
pub struct RecoveryCandidate {
    pub request: RecoveryRequest,
    pub address: SocketAddr,
    pub expires_at: Instant,
}

#[derive(Clone, Copy)]
struct PeerFailures {
    address: SocketAddr,
    identity_failures: u32,
    timeouts: u32,
    last_failure: Instant,
    last_timeout: Option<Instant>,
    last_request: Option<Instant>,
}

#[derive(Default)]
struct FailureState {
    generation: u64,
    peers: HashMap<Pubkey, PeerFailures>,
}

/// Network discovery never runs on a consensus runtime thread. Disabled until a
/// worker attaches, so existing endpoint callers retain their current behavior.
pub struct PeerRecovery {
    enabled: AtomicBool,
    requests: Sender<RecoveryRequest>,
    receiver: Receiver<RecoveryRequest>,
    leader_requests: Sender<RecoveryRequest>,
    leader_receiver: Receiver<RecoveryRequest>,
    generation: AtomicU64,
    failures: Mutex<FailureState>,
    candidates: Sender<RecoveryCandidate>,
    candidate_receiver: Receiver<RecoveryCandidate>,
}

impl Default for PeerRecovery {
    fn default() -> Self {
        let (requests, receiver) = bounded(CAPACITY);
        let (leader_requests, leader_receiver) = bounded(LEADER_CAPACITY);
        let (candidates, candidate_receiver) = bounded(CAPACITY);
        Self {
            enabled: AtomicBool::new(false),
            requests,
            receiver,
            leader_requests,
            leader_receiver,
            generation: AtomicU64::new(0),
            failures: Mutex::default(),
            candidates,
            candidate_receiver,
        }
    }
}

impl PeerRecovery {
    pub fn attach(&self) -> (Receiver<RecoveryRequest>, Receiver<RecoveryRequest>) {
        assert!(
            !self.enabled.swap(true, Ordering::AcqRel),
            "recovery worker already attached"
        );
        (self.receiver.clone(), self.leader_receiver.clone())
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn request_is_current(&self, request: &RecoveryRequest) -> bool {
        request.generation == self.generation()
    }

    pub(crate) fn invalid_identity(&self, request: RecoveryRequest, now: Instant) -> bool {
        self.record_failure(request, now, false)
    }

    pub(crate) fn handshake_timed_out(&self, request: RecoveryRequest, now: Instant) -> bool {
        self.record_failure(request, now, true)
    }

    pub(crate) fn clear_timeouts(&self, peer: Pubkey) {
        if self.enabled.load(Ordering::Acquire)
            && let Ok(mut state) = self.failures.try_lock()
            && let Some(entry) = state.peers.get_mut(&peer)
        {
            entry.timeouts = 0;
            entry.last_timeout = None;
        }
    }

    fn record_failure(&self, mut request: RecoveryRequest, now: Instant, timed_out: bool) -> bool {
        if !self.enabled.load(Ordering::Acquire) || !self.request_is_current(&request) {
            return false;
        }
        // This runs on a QUIC task. Never wait for another task, including
        // identity rotation; another failed dial can retry a contended update.
        let Ok(mut state) = self.failures.try_lock() else {
            return false;
        };
        if !self.request_is_current(&request) {
            return false;
        }
        if state.generation != request.generation {
            state.peers.clear();
            state.generation = request.generation;
        }
        if state.peers.len() >= crate::MAX_ALPENGLOW_VOTE_ACCOUNTS
            && !state.peers.contains_key(&request.peer)
        {
            state.peers.retain(|_, failure| {
                now.saturating_duration_since(failure.last_failure) < Duration::from_secs(300)
            });
            if state.peers.len() >= crate::MAX_ALPENGLOW_VOTE_ACCOUNTS {
                return false;
            }
        }
        let initial = PeerFailures {
            address: request.failed_address,
            identity_failures: 0,
            timeouts: 0,
            last_failure: now,
            last_timeout: None,
            last_request: None,
        };
        let entry = state.peers.entry(request.peer).or_insert(initial);
        if entry.address != request.failed_address
            || now.saturating_duration_since(entry.last_failure) >= Duration::from_secs(300)
        {
            *entry = initial;
        }
        entry.last_failure = now;
        let (attempts, queue) = if timed_out {
            if entry
                .last_timeout
                .is_none_or(|last| now.saturating_duration_since(last) >= TIMEOUT_STREAK_WINDOW)
            {
                entry.timeouts = 0;
            }
            entry.last_timeout = Some(now);
            entry.timeouts = entry.timeouts.saturating_add(1);
            request.trigger = RecoveryTrigger::HandshakeTimeout;
            (entry.timeouts, &self.leader_requests)
        } else {
            entry.timeouts = 0;
            entry.last_timeout = None;
            entry.identity_failures = entry.identity_failures.saturating_add(1);
            request.trigger = RecoveryTrigger::InvalidIdentity;
            (entry.identity_failures, &self.requests)
        };
        if attempts >= 2
            && entry
                .last_request
                .is_none_or(|last| now.saturating_duration_since(last) >= RECOVERY_COOLDOWN)
        {
            request.requested_at = now;
            let queued = queue.try_send(request).is_ok();
            // The next handshake timeout can retry if the priority queue was
            // full. Its entire reward window can pass during one cooldown.
            if queued || !timed_out {
                entry.last_request = Some(now);
            }
            return queued;
        }
        false
    }

    pub fn publish(&self, candidate: RecoveryCandidate) -> bool {
        self.request_is_current(&candidate.request) && self.candidates.try_send(candidate).is_ok()
    }

    pub(crate) fn take_candidates(&self, limit: usize) -> Vec<RecoveryCandidate> {
        let mut candidates = Vec::new();
        // Bound work even if a producer keeps refilling the queue.
        for _ in 0..CAPACITY {
            if candidates.len() >= limit {
                break;
            }
            let Ok(candidate) = self.candidate_receiver.try_recv() else {
                break;
            };
            if self.request_is_current(&candidate.request) {
                candidates.push(candidate);
            }
        }
        candidates
    }

    pub(crate) fn reset(&self) {
        // In-flight RPCs and QUIC tasks retain the old generation, including
        // A -> B -> A rotations. Rotation never waits for the worker or a mutex.
        self.generation.fetch_add(1, Ordering::AcqRel);
        for _ in 0..CAPACITY {
            if self.candidate_receiver.try_recv().is_err() {
                break;
            }
        }
        for _ in 0..CAPACITY {
            if self.receiver.try_recv().is_err() {
                break;
            }
        }
        for _ in 0..LEADER_CAPACITY {
            if self.leader_receiver.try_recv().is_err() {
                break;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    #[test]
    fn rotation_and_contended_failure_state_never_wait_for_discovery() {
        let recovery = PeerRecovery::default();
        let (receiver, _) = recovery.attach();
        let request = RecoveryRequest {
            peer: Pubkey::new_unique(),
            local_identity: Pubkey::new_unique(),
            failed_address: "127.0.0.1:8001".parse().unwrap(),
            canonical_address: Some("127.0.0.1:8000".parse().unwrap()),
            generation: recovery.generation(),
            requested_at: Instant::now(),
            trigger: RecoveryTrigger::InvalidIdentity,
        };
        let candidate = RecoveryCandidate {
            request,
            address: request.failed_address,
            expires_at: Instant::now() + RECOVERY_COOLDOWN,
        };
        let guard = recovery.failures.lock().unwrap();
        // Calling either method while holding this lock used to block the
        // transport runtime or identity-update acknowledgement.
        assert!(!recovery.invalid_identity(request, Instant::now()));
        recovery.reset();
        recovery.reset();
        assert!(!recovery.request_is_current(&request));
        assert!(!recovery.publish(candidate));
        drop(guard);
        let current = RecoveryRequest {
            generation: recovery.generation(),
            ..request
        };
        recovery.invalid_identity(current, Instant::now());
        assert!(recovery.invalid_identity(current, Instant::now()));
        assert_eq!(receiver.try_recv().unwrap().generation, current.generation);
    }

    #[test]
    fn timeout_streak_is_recent_and_shares_cooldown_with_identity_failures() {
        let recovery = PeerRecovery::default();
        let (requests, leader_requests) = recovery.attach();
        let now = Instant::now();
        let address = "127.0.0.1:8001".parse().unwrap();
        let request = RecoveryRequest {
            peer: Pubkey::new_unique(),
            local_identity: Pubkey::new_unique(),
            failed_address: address,
            canonical_address: Some(address),
            generation: recovery.generation(),
            requested_at: now,
            trigger: RecoveryTrigger::HandshakeTimeout,
        };
        assert!(!recovery.handshake_timed_out(request, now));
        let later = now + TIMEOUT_STREAK_WINDOW;
        assert!(!recovery.handshake_timed_out(request, later));
        recovery.clear_timeouts(request.peer);
        assert!(!recovery.handshake_timed_out(request, later));
        assert!(recovery.handshake_timed_out(request, later));
        assert_eq!(leader_requests.try_recv().unwrap().requested_at, later);
        assert!(!recovery.invalid_identity(request, later));
        assert!(!recovery.invalid_identity(request, later));
        assert!(requests.is_empty());
        let retry = later + RECOVERY_COOLDOWN;
        assert!(!recovery.handshake_timed_out(request, retry));
        assert!(recovery.handshake_timed_out(request, retry));
        recovery.reset();
        assert!(leader_requests.is_empty());
    }

    #[test]
    fn full_priority_queue_does_not_start_a_timeout_cooldown() {
        let recovery = PeerRecovery::default();
        let (_, leader_requests) = recovery.attach();
        let now = Instant::now();
        let address = "127.0.0.1:8001".parse().unwrap();
        let request = RecoveryRequest {
            peer: Pubkey::new_unique(),
            local_identity: Pubkey::new_unique(),
            failed_address: address,
            canonical_address: Some(address),
            generation: recovery.generation(),
            requested_at: now,
            trigger: RecoveryTrigger::HandshakeTimeout,
        };
        for _ in 0..LEADER_CAPACITY {
            let request = RecoveryRequest {
                peer: Pubkey::new_unique(),
                ..request
            };
            assert!(!recovery.handshake_timed_out(request, now));
            assert!(recovery.handshake_timed_out(request, now));
        }
        assert!(!recovery.handshake_timed_out(request, now));
        assert!(!recovery.handshake_timed_out(request, now));
        assert_eq!(leader_requests.len(), LEADER_CAPACITY);
        leader_requests.try_recv().unwrap();
        let next_timeout = now + Duration::from_secs(3);
        assert!(recovery.handshake_timed_out(request, next_timeout));
        assert!(!recovery.handshake_timed_out(request, next_timeout));
    }

    #[test]
    fn requests_are_bounded_and_rate_limited() {
        let recovery = PeerRecovery::default();
        let (receiver, _) = recovery.attach();
        let request = RecoveryRequest {
            peer: Pubkey::new_unique(),
            local_identity: Pubkey::new_unique(),
            failed_address: "127.0.0.1:8001".parse().unwrap(),
            requested_at: Instant::now(),
            trigger: RecoveryTrigger::InvalidIdentity,
            canonical_address: Some("127.0.0.1:8001".parse().unwrap()),
            generation: recovery.generation(),
        };
        let now = Instant::now();
        recovery.invalid_identity(request, now);
        assert!(receiver.is_empty());
        recovery.invalid_identity(request, now);
        assert_eq!(receiver.try_recv().unwrap().peer, request.peer);
        for _ in 0..100 {
            recovery.invalid_identity(request, now);
        }
        assert!(receiver.is_empty());
        recovery.invalid_identity(request, now + RECOVERY_COOLDOWN);
        assert!(receiver.try_recv().is_ok());
        recovery.reset();
        assert!(receiver.is_empty());
        let request = RecoveryRequest {
            generation: recovery.generation(),
            ..request
        };
        for _ in 0..CAPACITY + 1 {
            let request = RecoveryRequest {
                peer: Pubkey::new_unique(),
                ..request
            };
            recovery.invalid_identity(request, now);
            recovery.invalid_identity(request, now);
        }
        assert_eq!(receiver.len(), CAPACITY);
        let candidate = RecoveryCandidate {
            request,
            address: request.failed_address,
            expires_at: now + RECOVERY_COOLDOWN,
        };
        for _ in 0..CAPACITY {
            assert!(recovery.publish(candidate));
        }
        assert!(!recovery.publish(candidate));
        recovery.reset();
        assert!(receiver.is_empty());
        assert!(recovery.take_candidates(CAPACITY).is_empty());
    }
}
