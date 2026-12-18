//! Outbound (client) direction: we initiate, send-only.
use {
    crate::{
        METRICS_INTERVAL, PeerListReceiver, close_codes,
        delivery::{
            MAX_PENDING_REWARDS, MAX_REWARD_AGE, MAX_REWARD_SENDS, OutboundMessage, PendingReward,
            RETRY_INTERVAL, RETRY_POLL_INTERVAL, SendBudget,
        },
        endpoint::{EgressMessage, KeyUpdateListener},
        error::Error,
        recovery::{
            PeerRecovery, RECOVERY_COOLDOWN, RecoveryCandidate, RecoveryRequest, RecoveryTrigger,
        },
        stats::{self, ClientStats, record_client_error},
        transport::new_client_config,
    },
    bytes::Bytes,
    log::{debug, error, info, warn},
    quinn::{Connection, ConnectionError, Endpoint, SendDatagramError},
    solana_keypair::{Keypair, Signer},
    solana_pubkey::{Pubkey, PubkeyHasherBuilder},
    solana_tls_utils::{get_remote_pubkey, socket_addr_to_quic_server_name},
    std::{
        collections::{BTreeMap, HashMap},
        net::SocketAddr,
        sync::{Arc, atomic::Ordering},
        time::{Duration, Instant},
    },
    tokio::{
        sync::mpsc,
        task::JoinSet,
        time::{MissedTickBehavior, interval, timeout},
    },
    tokio_util::sync::CancellationToken,
};

/// How often the outbound loop reconciles its connection table against the
/// peer_list. Doubles as the retry interval for failed connects.
pub(crate) const RECONCILE_INTERVAL: Duration = Duration::from_secs(1);

/// Upper bound on a single handshake attempt, enforced inside the connect task.
/// Accommodates any plausible RTT with margin.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);

/// State of a peer's entry in the outbound table.
#[derive(Debug)]
pub(crate) enum PeerState {
    /// Handshake in progress.
    Connecting { attempt: u64 },
    /// Live send-only connection.
    Established {
        connection: Connection,
        // This is cached at install so reconcile can
        // detect an address change without locking quinn state.
        target_address: SocketAddr,
    },
}

enum SendOutcome {
    Accepted(Duration),
    NoConnection,
    RateLimited,
    BufferFull,
    InvalidPeer,
}

#[derive(Debug)]
struct TimedOutDial {
    address: SocketAddr,
    canonical_address: Option<SocketAddr>,
    generation: u64,
}

/// A failed normal dial carries its target only on handshake timeout.
type HandshakeOutcome = Result<(Pubkey, Connection), (Pubkey, Option<TimedOutDial>)>;

/// Enforce the send-only contract of an outbound connection.
async fn reject_reverse_datagrams(peer: Pubkey, connection: Connection) {
    if connection.read_datagram().await.is_ok() {
        warn!("Peer {peer} sent a datagram on a send-only connection; closing.");
        close_codes::FLOODING.close(&connection);
    }
}

/// Open and authenticate a new connection to `peer` at `addr`.
async fn connect(
    endpoint: Endpoint,
    peer: Pubkey,
    addr: SocketAddr,
    stats: Arc<ClientStats>,
    recovery: Option<(Arc<PeerRecovery>, RecoveryRequest)>,
) -> HandshakeOutcome {
    let attempt = async {
        let server_name = socket_addr_to_quic_server_name(addr);
        let connection = endpoint.connect(addr, &server_name)?.await?;
        let attested = get_remote_pubkey(&connection);
        if attested != Some(peer) {
            if let Some((recovery, request)) = &recovery
                && recovery.invalid_identity(*request, Instant::now())
            {
                warn!("Votor authentication failed, scheduling endpoint discovery");
            }
            close_codes::INVALID_IDENTITY.close(&connection);
            return Err(Error::InvalidIdentity(addr));
        }
        Ok(connection)
    };
    let timeout_outcome = || {
        Err((
            peer,
            recovery.as_ref().map(|(_, request)| TimedOutDial {
                address: addr,
                canonical_address: request.canonical_address,
                generation: request.generation,
            }),
        ))
    };
    match timeout(HANDSHAKE_TIMEOUT, attempt).await {
        Ok(Ok(connection)) => Ok((peer, connection)),
        Ok(Err(e)) => {
            let timed_out = matches!(e, Error::Connection(ConnectionError::TimedOut));
            warn!("Connection attempt to ({peer}, {addr}) failed: {e:?}");
            record_client_error(&e, &stats);
            if timed_out {
                timeout_outcome()
            } else {
                Err((peer, None))
            }
        }
        Err(_elapsed) => {
            warn!("Connection attempt to ({peer}, {addr}) timed out after {HANDSHAKE_TIMEOUT:?}");
            stats.connect_failed.fetch_add(1, Ordering::Relaxed);
            timeout_outcome()
        }
    }
}

struct FallbackAddress {
    address: SocketAddr,
    canonical_when_recovered: Option<SocketAddr>,
    expires_at: Instant,
    last_primary_probe: Instant,
    last_primary_address: SocketAddr,
}

/// Outbound control loop for the egress direction (we-connect, send-only).
/// Strives to ensure open connections to everyone in the peer_list.
pub(crate) struct OutboundLoop {
    pub(crate) recovery: Arc<PeerRecovery>,
    fallbacks: HashMap<Pubkey, FallbackAddress>,
    recovery_probes: JoinSet<(u64, RecoveryCandidate, HandshakeOutcome)>,
    probing: HashMap<Pubkey, u64>,
    endpoint: Endpoint,
    local_pubkey: Pubkey,
    /// Channel for outbound messages
    egress_receiver: mpsc::Receiver<EgressMessage>,
    key_updates: KeyUpdateListener,
    peer_list_receiver: PeerListReceiver,
    /// Per-peer send-only connection state.
    /// Size is limited to the peer_list size by reconcile task.
    peer_state: HashMap<Pubkey, PeerState, PubkeyHasherBuilder>,
    in_flight_handshakes: JoinSet<(u64, HandshakeOutcome)>,
    next_attempt: u64,
    reverse_datagram_readers: JoinSet<()>,
    cancel: CancellationToken,
    stats: Arc<ClientStats>,
    max_datagrams_per_second_per_peer: usize,
    #[cfg(test)]
    send_order: Vec<Pubkey>,
    reward_votes: BTreeMap<u64, PendingReward>,
    send_budgets: HashMap<Pubkey, SendBudget, PubkeyHasherBuilder>,
}

impl OutboundLoop {
    pub(crate) fn new(
        endpoint: Endpoint,
        local_pubkey: Pubkey,
        egress_receiver: mpsc::Receiver<EgressMessage>,
        key_updates: KeyUpdateListener,
        peer_list_receiver: PeerListReceiver,
        cancel: CancellationToken,
        max_datagrams_per_second_per_peer: usize,
    ) -> Self {
        Self {
            recovery: Arc::new(PeerRecovery::default()),
            fallbacks: HashMap::new(),
            recovery_probes: JoinSet::new(),
            probing: HashMap::new(),
            endpoint,
            local_pubkey,
            egress_receiver,
            key_updates,
            peer_list_receiver,
            peer_state: HashMap::with_hasher(PubkeyHasherBuilder::default()),
            in_flight_handshakes: JoinSet::new(),
            next_attempt: 1,
            reverse_datagram_readers: JoinSet::new(),
            cancel,
            stats: Arc::default(),
            max_datagrams_per_second_per_peer,
            #[cfg(test)]
            send_order: Vec::new(),
            reward_votes: BTreeMap::new(),
            send_budgets: HashMap::with_hasher(PubkeyHasherBuilder::default()),
        }
    }

    pub(crate) async fn run(mut self) {
        let mut metrics_timer = interval(METRICS_INTERVAL);
        metrics_timer.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let mut reconcile_timer = interval(RECONCILE_INTERVAL);
        reconcile_timer.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let mut retry_timer = interval(RETRY_POLL_INTERVAL);
        retry_timer.set_missed_tick_behavior(MissedTickBehavior::Skip);

        // A receiver clone is needed to drive change notifications, as they call for &mut.
        let mut peer_list_receiver = self.peer_list_receiver.clone();

        info!("Votor QUIC transport client ready.");
        loop {
            tokio::select! {
                changed = self.key_updates.receiver.changed() => {
                    if changed.is_err() {
                        // Unreachable: endpoint holds the identity sender for this loop's lifetime.
                        error!("OutboundLoop: identity channel closed while running, exiting.");
                        debug_assert!(false, "identity channel closed while running");
                        break;
                    }
                    let new_keypair = self.key_updates.receiver.borrow_and_update().insecure_clone();
                    self.apply_identity_change(new_keypair);
                    self.reconcile();
                }
                // The peer set changed: reconcile the connection table right away.
                changed = peer_list_receiver.changed() => {
                    if changed.is_err() {
                        // Unreachable: PeerListService only drops sender when we drop the receiver.
                        error!("OutboundLoop: peer_list channel closed while running, exiting.");
                        debug_assert!(false, "peer_list channel closed while running");
                        break;
                    }
                    self.reconcile();
                }
                Some(joined) = self.in_flight_handshakes.join_next() => {
                    // we never abort these (without also wiping in_flight_handshakes)
                    // and panics are fatal in the validator.
                    let outcome = joined.expect("outbound handshake task panicked or was aborted");
                    self.handle_handshake_outcome(outcome);
                }
                Some(joined) = self.recovery_probes.join_next(), if self.egress_receiver.is_empty() => {
                    let (attempt, candidate, outcome) = joined.expect("recovery handshake task panicked");
                    self.finish_recovery(attempt, candidate, outcome);
                }
                Some(joined) = self.reverse_datagram_readers.join_next() => {
                    joined.expect("outbound reverse-datagram reader task panicked or was aborted");
                }
                maybe_message = self.egress_receiver.recv() => {
                    let Some(message) = maybe_message else {
                        debug_assert!(
                            self.cancel.is_cancelled(),
                            "egress channel closed before cancel signal is given"
                        );
                        error!("OutboundLoop: egress channel closed, exiting.");
                        break;
                    };
                    self.handle_egress_message(message);
                }
                _ = retry_timer.tick(), if !self.reward_votes.is_empty() => {
                    self.retry_reward_votes(Instant::now());
                }
                // Periodic reconcile: connect to missing peers, drop departed peers.
                _ = reconcile_timer.tick() => {
                    self.reconcile();
                    // Recovery is speculative maintenance. Never do it from a
                    // fresh vote's identity-sync or peer-list reconciliation.
                    if self.egress_receiver.is_empty() { self.poll_recovery(); }
                },
                _ = metrics_timer.tick() => {
                    debug!("OutboundLoop: running bookkeeping tasks");
                    self.stats.report(self.total_peers());
                }
                _ = self.cancel.cancelled() => break,
            }
        }
    }

    /// Counts the number of established connections
    fn total_peers(&self) -> u64 {
        // scan is not ideal but is simple and correct, and we have < 2000 entries
        self.peer_state
            .values()
            .filter(|entry| matches!(entry, PeerState::Established { .. }))
            .count() as u64
    }

    /// Rebuild the client TLS config against the new identity, swap it into the
    /// quinn endpoint, close every existing connection (since they use old ID),
    /// and adopt the new pubkey. The next reconcile will reconnect to everyone.
    fn apply_identity_change(&mut self, new_keypair: Keypair) {
        let client_config = new_client_config(&new_keypair, self.max_datagrams_per_second_per_peer);
        self.local_pubkey = new_keypair.pubkey();
        self.stats
            .reward_cancelled
            .fetch_add(self.reward_votes.len() as u64, Ordering::Relaxed);
        self.reward_votes.clear();
        self.recovery.reset();
        self.fallbacks.clear();
        self.recovery_probes = JoinSet::new();
        self.probing.clear();
        self.send_budgets.clear();
        self.endpoint.set_default_client_config(client_config);
        // Dropping the JoinSet aborts every in-flight handshake. We do not
        // want them as they began under the old identity.
        self.in_flight_handshakes = JoinSet::new();
        self.reverse_datagram_readers = JoinSet::new();
        let closed = self
            .peer_state
            .drain()
            .filter(|(_peer, entry)| {
                if let PeerState::Established { connection, .. } = entry {
                    close_codes::IDENTITY_CHANGED.close(connection);
                    true
                } else {
                    false
                }
            })
            .count() as u64;
        self.stats
            .connection_closed_identity_changed
            .fetch_add(closed, Ordering::Relaxed);
        // Never blocks, and a dropped ack only matters at shutdown, when the
        // updater is gone anyway.
        let _ = self.key_updates.ack.try_send(());
        info!(
            "outbound identity changed to {} ({} connection(s) closed)",
            self.local_pubkey, closed
        );
    }

    /// Reconcile the connection table against the current peer_list.
    fn reconcile(&mut self) {
        debug!("OutboundLoop: running reconcile");
        let peer_list = self.peer_list_receiver.borrow().clone();
        // With pushing off every peer we hold counts as departed.
        let push_enabled = peer_list.push_enabled;

        // 1. Close connections for departed peers.
        let mut closed_not_in_peer_list = 0u64;
        self.peer_state.retain(|peer, state| {
            if push_enabled && peer_list.peers.contains_key(peer) {
                return true;
            }
            match state {
                PeerState::Established { connection, .. } => {
                    info!("OutboundLoop: closing connection to {peer}: no longer desired.");
                    close_codes::NOT_ADMITTED.close(connection);
                    closed_not_in_peer_list = closed_not_in_peer_list.saturating_add(1);
                    false
                }
                // Late outcomes are ignored using their attempt IDs.
                PeerState::Connecting { .. } => false,
            }
        });
        self.stats
            .connection_closed_not_in_peer_list
            .fetch_add(closed_not_in_peer_list, Ordering::Relaxed);

        self.probing
            .retain(|peer, _| push_enabled && peer_list.peers.contains_key(peer));
        self.fallbacks
            .retain(|peer, _| push_enabled && peer_list.peers.contains_key(peer));
        self.send_budgets
            .retain(|peer, _| peer_list.peers.contains_key(peer));
        if !push_enabled {
            return;
        }

        // 2. Ensure a connection for every addressable peer.
        for (peer, addr) in peer_list.peers.iter() {
            if *peer == self.local_pubkey {
                continue;
            }
            // No gossip address yet (or anymore)
            let selected = self.desired_address(*peer, *addr);
            let Some(addr) = selected.as_ref() else {
                self.stats
                    .connect_failed_no_address
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let needs_connection = match self.peer_state.get(peer) {
                // A handshake is already in flight; do not spawn a second task for this peer.
                Some(PeerState::Connecting { .. }) => false,
                Some(PeerState::Established {
                    connection,
                    target_address: cur,
                }) => {
                    // desired peer address has changed
                    if cur != addr {
                        info!(
                            "OutboundLoop: closing connection to {peer}: desired address changed \
                             from {cur} to {addr}."
                        );
                        close_codes::PEER_MOVED.close(connection);
                        self.stats
                            .connection_closed_peer_moved
                            .fetch_add(1, Ordering::Relaxed);
                        true
                    } else {
                        // Reconnect if the connection has died.
                        connection
                            .close_reason()
                            .inspect(|reason| {
                                self.stats.connection_lost.fetch_add(1, Ordering::Relaxed);
                                info!("OutboundLoop: connection to {peer} was closed: {reason}");
                            })
                            .is_some()
                    }
                }
                None => true,
            };
            if needs_connection {
                info!("OutboundLoop: initiating connection to {peer} ({addr})");
                self.start_connection(*peer, *addr, peer_list.peers[peer]);
            }
        }
    }

    fn allocate_attempt(&mut self) -> u64 {
        let attempt = self.next_attempt;
        self.next_attempt = attempt
            .checked_add(1)
            .expect("dial attempt counter exhausted");
        attempt
    }

    fn start_connection(
        &mut self,
        peer: Pubkey,
        address: SocketAddr,
        canonical_address: Option<SocketAddr>,
    ) {
        let attempt = self.allocate_attempt();
        let request = RecoveryRequest {
            peer,
            local_identity: self.local_pubkey,
            failed_address: address,
            canonical_address,
            generation: self.recovery.generation(),
            requested_at: Instant::now(),
            trigger: RecoveryTrigger::InvalidIdentity,
        };
        let endpoint = self.endpoint.clone();
        let stats = self.stats.clone();
        let recovery = self.recovery.clone();
        self.in_flight_handshakes.spawn(async move {
            (
                attempt,
                connect(endpoint, peer, address, stats, Some((recovery, request))).await,
            )
        });
        self.peer_state
            .insert(peer, PeerState::Connecting { attempt });
    }

    fn identity_is_current(&self, identity: Pubkey) -> bool {
        identity == self.local_pubkey
            && !self.key_updates.receiver.has_changed().unwrap_or(true)
            && identity == self.key_updates.receiver.borrow().pubkey()
    }

    fn sync_identity_if_changed(&mut self) {
        // select! may dequeue a new-identity vote before its watch notification.
        if matches!(self.key_updates.receiver.has_changed(), Ok(true)) {
            let keypair = self
                .key_updates
                .receiver
                .borrow_and_update()
                .insecure_clone();
            self.apply_identity_change(keypair);
            self.reconcile();
        }
    }

    fn handle_egress_message(&mut self, message: EgressMessage) {
        match message {
            EgressMessage::Broadcast(data) => self.handle_outbound(data.into()),
            EgressMessage::Consensus(message) => self.handle_outbound(message),
            EgressMessage::Unicast { peer, message } => {
                self.sync_identity_if_changed();
                if matches!(
                    self.send_to_peer(peer, &message, false, Instant::now()),
                    SendOutcome::NoConnection
                ) {
                    self.stats
                        .unicast_dropped_no_connection
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    fn handle_outbound(&mut self, message: OutboundMessage) {
        self.sync_identity_if_changed();
        let now = Instant::now();
        self.stats.vote_prepare_us_max.fetch_max(
            message
                .queued_at
                .saturating_duration_since(message.created_at)
                .as_micros()
                .min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
        self.stats.egress_queue_us_max.fetch_max(
            now.saturating_duration_since(message.queued_at)
                .as_micros()
                .min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
        if message
            .identity
            .is_some_and(|id| !self.identity_is_current(id))
        {
            self.stats
                .stale_identity_dropped
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let push_enabled = self.peer_list_receiver.borrow().push_enabled;

        let reward = message
            .reward
            .filter(|vote| !vote.retry_cancelled.load(Ordering::Relaxed));
        let priority = reward.as_ref().map(|r| r.leader);
        if let Some(mut vote) = reward {
            vote.expires_at = vote.expires_at.min(
                message
                    .created_at
                    .checked_add(MAX_REWARD_AGE)
                    .unwrap_or(message.created_at),
            );
            let mut pending = PendingReward {
                data: message.data.clone(),
                identity: message.identity.unwrap_or(self.local_pubkey),
                created_at: message.created_at,
                next_retry: now,
                sends: 0,
                retry_disabled: false,
                vote,
            };
            if !pending.expired(now)
                && pending.vote.leader != self.local_pubkey
                && !self.reward_votes.contains_key(&pending.vote.slot)
            {
                // First send goes to the reward leader, before the all-peer broadcast.
                if push_enabled {
                    self.send_reward(&mut pending, now);
                }
                if self.reward_votes.len() == MAX_PENDING_REWARDS {
                    self.reward_votes.pop_first();
                    self.stats
                        .reward_cache_evicted
                        .fetch_add(1, Ordering::Relaxed);
                }
                self.reward_votes.insert(pending.vote.slot, pending);
                self.stats.reward_queued.fetch_add(1, Ordering::Relaxed);
            } else if push_enabled
                && !self.reward_votes.contains_key(&pending.vote.slot)
                && let Some(peer) = priority
            {
                if pending.expired(now) {
                    self.stats.reward_expired.fetch_add(1, Ordering::Relaxed);
                    self.stats
                        .reward_expired_unsent
                        .fetch_add(1, Ordering::Relaxed);
                    self.record_reward_age(&pending, now);
                }
                self.send_to_peer(peer, &message.data, false, now);
            }
        }
        if !push_enabled {
            // Hold only our bounded, signed reward votes while admission catches up.
            // Nothing is sent or dialed until pushing is enabled.
            return;
        }
        // Snapshot keys: send failures may remove dead connections from the table.
        let peers: Vec<_> = self
            .peer_state
            .keys()
            .copied()
            .filter(|p| Some(*p) != priority)
            .collect();
        for peer in peers {
            self.send_to_peer(peer, &message.data, false, now);
        }
    }

    fn send_to_peer(
        &mut self,
        peer: Pubkey,
        data: &Bytes,
        retry: bool,
        now: Instant,
    ) -> SendOutcome {
        #[cfg(test)]
        self.send_order.push(peer);
        let Some(PeerState::Established { connection, .. }) = self.peer_state.get(&peer) else {
            return SendOutcome::NoConnection;
        };
        let connection = connection.clone();
        if let Some(reason) = connection.close_reason() {
            self.peer_state.remove(&peer);
            self.stats.connection_lost.fetch_add(1, Ordering::Relaxed);
            info!("OutboundLoop: connection to {peer} was closed: {reason}");
            return SendOutcome::NoConnection;
        }
        let budget = self
            .send_budgets
            .entry(peer)
            .or_insert_with(|| SendBudget::new(self.max_datagrams_per_second_per_peer, now));
        if retry && !budget.retry_allowed(self.max_datagrams_per_second_per_peer, now) {
            self.stats.send_rate_limited.fetch_add(1, Ordering::Relaxed);
            return SendOutcome::RateLimited;
        }
        if connection.datagram_send_buffer_space() < data.len() {
            self.stats
                .send_buffer_pressure
                .fetch_add(1, Ordering::Relaxed);
            // Do not let a speculative retry evict fresh consensus datagrams.
            if retry {
                return SendOutcome::BufferFull;
            }
        }
        match connection.send_datagram(data.clone()) {
            Ok(()) => {
                if budget.record_send(self.max_datagrams_per_second_per_peer, now) {
                    self.stats
                        .send_fresh_over_budget
                        .fetch_add(1, Ordering::Relaxed);
                }
                self.stats.datagrams_sent.fetch_add(1, Ordering::Relaxed);
                SendOutcome::Accepted(connection.rtt())
            }
            Err(SendDatagramError::ConnectionLost(reason)) => {
                self.peer_state.remove(&peer);
                self.stats.connection_lost.fetch_add(1, Ordering::Relaxed);
                info!("OutboundLoop: connection to {peer} was closed: {reason}");
                SendOutcome::NoConnection
            }
            Err(SendDatagramError::UnsupportedByPeer | SendDatagramError::TooLarge) => {
                self.stats.peer_config_error.fetch_add(1, Ordering::Relaxed);
                SendOutcome::InvalidPeer
            }
            Err(SendDatagramError::Disabled) => unreachable!("datagrams enabled by construction"),
        }
    }

    fn send_reward(&mut self, pending: &mut PendingReward, now: Instant) {
        let peer = pending.vote.leader;
        let retry = pending.sends != 0;
        let outcome = self.send_to_peer(peer, &pending.data, retry, now);
        match outcome {
            SendOutcome::Accepted(rtt) => {
                pending.sent(now, rtt);
                if pending.sends == MAX_REWARD_SENDS {
                    self.stats
                        .reward_retry_limit
                        .fetch_add(1, Ordering::Relaxed);
                }
                if retry {
                    self.stats
                        .reward_retries_sent
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.stats
                        .reward_initial_sent
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            SendOutcome::NoConnection => {
                self.stats
                    .reward_no_connection
                    .fetch_add(1, Ordering::Relaxed);
                pending.next_retry = now.checked_add(RETRY_INTERVAL).unwrap_or(now);
                self.connect_reward_leader(peer);
            }
            SendOutcome::RateLimited | SendOutcome::BufferFull => {
                self.stats
                    .reward_retry_deferred
                    .fetch_add(1, Ordering::Relaxed);
                pending.next_retry = now.checked_add(RETRY_INTERVAL).unwrap_or(now);
            }
            SendOutcome::InvalidPeer => {
                pending.retry_disabled = true;
            }
        }
        self.record_reward_age(pending, now);
    }

    fn record_reward_age(&self, pending: &PendingReward, now: Instant) {
        self.stats.reward_age_us_max.fetch_max(
            now.saturating_duration_since(pending.created_at)
                .as_micros()
                .min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
    }
    /// Retry only this peer immediately if it has no active dial. Never replace a
    /// live connection just because a datagram has no application acknowledgement.
    fn connect_reward_leader(&mut self, peer: Pubkey) {
        let peers = self.peer_list_receiver.borrow().clone();
        if !peers.push_enabled || self.peer_state.contains_key(&peer) {
            return;
        }
        let Some(canonical) = peers.peers.get(&peer) else {
            return;
        };
        let Some(addr) = self.desired_address(peer, *canonical) else {
            return;
        };
        self.start_connection(peer, addr, *canonical);
    }

    fn retry_reward_votes(&mut self, now: Instant) {
        self.sync_identity_if_changed();
        let slots: Vec<_> = self.reward_votes.keys().copied().collect();
        for slot in slots {
            let mut pending = self.reward_votes.remove(&slot).unwrap();
            let peers = self.peer_list_receiver.borrow().clone();
            if pending.vote.retry_cancelled.load(Ordering::Relaxed)
                || !self.identity_is_current(pending.identity)
            {
                self.stats.reward_cancelled.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if pending.expired(now) {
                self.stats.reward_expired.fetch_add(1, Ordering::Relaxed);
                if pending.sends == 0 {
                    self.stats
                        .reward_expired_unsent
                        .fetch_add(1, Ordering::Relaxed);
                }
                self.record_reward_age(&pending, now);
                continue;
            }
            if !peers.push_enabled {
                self.reward_votes.insert(slot, pending);
                continue;
            }
            if !peers.peers.contains_key(&pending.vote.leader) {
                self.stats.reward_cancelled.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if pending.sends >= MAX_REWARD_SENDS || pending.retry_disabled {
                // Keep the entry until expiry so a duplicate PushVote cannot re-arm it.
                self.reward_votes.insert(slot, pending);
                continue;
            }
            if now >= pending.next_retry && self.egress_receiver.is_empty() {
                self.send_reward(&mut pending, now);
            }
            self.reward_votes.insert(slot, pending);
        }
    }

    fn desired_address(&self, peer: Pubkey, canonical: Option<SocketAddr>) -> Option<SocketAddr> {
        if let Some(fallback) = self.fallbacks.get(&peer) {
            let working = matches!(self.peer_state.get(&peer), Some(PeerState::Established { connection, target_address }) if *target_address == fallback.address && connection.close_reason().is_none());
            // A lease must not pin a dead fallback over a newly learned
            // canonical socket. Normal reconnects get that update immediately.
            if working
                || (fallback.expires_at > Instant::now()
                    && (canonical.is_none() || canonical == fallback.canonical_when_recovered))
            {
                return Some(fallback.address);
            }
        }
        canonical
    }

    fn poll_recovery(&mut self) {
        let available = 2usize.saturating_sub(self.recovery_probes.len());
        for candidate in self.recovery.take_candidates(available) {
            let peers = self.peer_list_receiver.borrow().clone();
            if matches!(self.peer_state.get(&candidate.request.peer), Some(PeerState::Established { connection, .. }) if connection.close_reason().is_none())
            {
                continue;
            }
            if peers.push_enabled && self.candidate_is_current(&candidate) {
                self.probe_recovery(candidate);
            }
        }
        // A valid fallback remains usable while a new canonical address is
        // authenticated. Never tear down a working connection on lease expiry.
        let peers = self.peer_list_receiver.borrow().clone();
        let mut primary_probes = Vec::new();
        let available = 2usize.saturating_sub(self.recovery_probes.len());
        if peers.push_enabled {
            for (peer, fallback) in &mut self.fallbacks {
                if primary_probes.len() >= available {
                    break;
                }
                if let Some(Some(address)) = peers.peers.get(peer)
                    && !self.probing.contains_key(peer)
                    && *address != fallback.address
                    && (*address != fallback.last_primary_address
                        || fallback.last_primary_probe.elapsed() >= RECOVERY_COOLDOWN)
                {
                    fallback.last_primary_probe = Instant::now();
                    fallback.last_primary_address = *address;
                    primary_probes.push(RecoveryCandidate {
                        request: RecoveryRequest {
                            peer: *peer,
                            local_identity: self.local_pubkey,
                            failed_address: fallback.address,
                            canonical_address: Some(*address),
                            generation: self.recovery.generation(),
                            requested_at: Instant::now(),
                            trigger: RecoveryTrigger::CanonicalRecheck,
                        },
                        address: *address,
                        expires_at: Instant::now()
                            .checked_add(RECOVERY_COOLDOWN)
                            .expect("bounded recovery lease"),
                    });
                }
            }
        }
        for candidate in primary_probes {
            if self.recovery_probes.len() >= 2 {
                break;
            }
            self.probe_recovery(candidate);
        }
    }

    fn candidate_is_current(&self, candidate: &RecoveryCandidate) -> bool {
        let peers = self.peer_list_receiver.borrow();
        let desired =
            self.desired_address(candidate.request.peer, candidate.request.canonical_address);
        self.identity_is_current(candidate.request.local_identity)
            && self.recovery.request_is_current(&candidate.request)
            && candidate.expires_at > Instant::now()
            && peers.push_enabled
            && peers.peers.get(&candidate.request.peer)
                == Some(&candidate.request.canonical_address)
            && (candidate.request.trigger != RecoveryTrigger::HandshakeTimeout
                || (candidate.request.requested_at.elapsed() < RECOVERY_COOLDOWN
                    && peers
                        .upcoming_reward_leaders
                        .contains(&candidate.request.peer)))
            && (desired == Some(candidate.request.failed_address)
                || (Some(candidate.address) == candidate.request.canonical_address
                    && desired == Some(candidate.address)))
    }

    fn probe_recovery(&mut self, candidate: RecoveryCandidate) {
        if self.probing.contains_key(&candidate.request.peer) {
            return;
        }
        // Normal reconnects own their preferred socket. A speculative dial
        // must not compete for the remote validator's per-identity admission.
        if matches!(
            self.peer_state.get(&candidate.request.peer),
            Some(PeerState::Connecting { .. })
        ) && self.desired_address(candidate.request.peer, candidate.request.canonical_address)
            == Some(candidate.address)
        {
            return;
        }
        let attempt = self.allocate_attempt();
        self.probing.insert(candidate.request.peer, attempt);
        let endpoint = self.endpoint.clone();
        let stats = self.stats.clone();
        self.recovery_probes.spawn(async move {
            let outcome = connect(
                endpoint,
                candidate.request.peer,
                candidate.address,
                stats,
                None,
            )
            .await;
            (attempt, candidate, outcome)
        });
    }

    fn finish_recovery(
        &mut self,
        attempt: u64,
        candidate: RecoveryCandidate,
        outcome: HandshakeOutcome,
    ) {
        let active = self.probing.get(&candidate.request.peer) == Some(&attempt);
        if active {
            self.probing.remove(&candidate.request.peer);
        }
        let Ok((peer, connection)) = outcome else {
            return;
        };
        if !active || !self.candidate_is_current(&candidate) || connection.close_reason().is_some()
        {
            close_codes::PEER_MOVED.close(&connection);
            return;
        }
        let canonical = Some(candidate.address) == candidate.request.canonical_address;
        // A normal reconnect or another recovery may already have restored
        // delivery. Only an intentional canonical revalidation may replace a
        // healthy fallback, and never with a duplicate of its current socket.
        if let Some(PeerState::Established {
            connection: current,
            target_address,
        }) = self.peer_state.get(&peer)
            && current.close_reason().is_none()
            && (!canonical || *target_address == candidate.address)
        {
            close_codes::PEER_MOVED.close(&connection);
            return;
        }
        if canonical {
            self.fallbacks.remove(&peer);
        } else {
            self.fallbacks.insert(
                peer,
                FallbackAddress {
                    address: candidate.address,
                    canonical_when_recovered: candidate.request.canonical_address,
                    expires_at: candidate.expires_at,
                    last_primary_probe: Instant::now(),
                    last_primary_address: candidate
                        .request
                        .canonical_address
                        .unwrap_or(candidate.request.failed_address),
                },
            );
        }
        solana_metrics::datapoint_info!(
            "votor_endpoint_recovery",
            ("status", "authenticated", String),
            ("trigger", candidate.request.trigger.as_str(), String)
        );
        self.install_connection(peer, connection);
    }

    /// Only the matching dial may change a Connecting entry. A late result
    /// cannot erase a newer reconnect after recovery or an identity rotation.
    fn handle_handshake_outcome(&mut self, (attempt, outcome): (u64, HandshakeOutcome)) {
        let peer = match &outcome {
            Ok((peer, _)) | Err((peer, _)) => *peer,
        };
        if !matches!(self.peer_state.get(&peer), Some(PeerState::Connecting { attempt: current }) if *current == attempt)
        {
            if let Ok((_, connection)) = outcome {
                close_codes::PEER_MOVED.close(&connection);
            }
            return;
        }
        match outcome {
            Ok((peer, connection)) => {
                let peers = self.peer_list_receiver.borrow().clone();
                let desired = peers
                    .peers
                    .get(&peer)
                    .and_then(|canonical| self.desired_address(peer, *canonical));
                if !self.identity_is_current(self.local_pubkey)
                    || !peers.push_enabled
                    || desired != Some(connection.remote_address())
                    || connection.close_reason().is_some()
                {
                    close_codes::PEER_MOVED.close(&connection);
                    self.peer_state.remove(&peer);
                    return;
                }
                self.install_connection(peer, connection);
            }
            Err((peer, timed_out)) => {
                self.peer_state.remove(&peer);
                if let Some(dial) = timed_out {
                    let peers = self.peer_list_receiver.borrow().clone();
                    let now = Instant::now();
                    if peers.push_enabled
                        && peers.upcoming_reward_leaders.contains(&peer)
                        && peers.peers.get(&peer) == Some(&dial.canonical_address)
                        && self.desired_address(peer, dial.canonical_address) == Some(dial.address)
                        && self.identity_is_current(self.local_pubkey)
                        && self.recovery.handshake_timed_out(
                            RecoveryRequest {
                                peer,
                                local_identity: self.local_pubkey,
                                failed_address: dial.address,
                                canonical_address: dial.canonical_address,
                                generation: dial.generation,
                                requested_at: now,
                                trigger: RecoveryTrigger::HandshakeTimeout,
                            },
                            now,
                        )
                    {
                        info!(
                            "Votor leader connection timed out repeatedly, scheduling endpoint discovery"
                        );
                    }
                } else {
                    self.recovery.clear_timeouts(peer);
                }
            }
        }
    }

    fn install_connection(&mut self, peer: Pubkey, connection: Connection) {
        self.recovery.clear_timeouts(peer);
        let target_address = connection.remote_address();
        let reader = connection.clone();
        if let Some(PeerState::Established {
            connection: old, ..
        }) = self.peer_state.insert(
            peer,
            PeerState::Established {
                connection,
                target_address,
            },
        ) {
            close_codes::PEER_MOVED.close(&old);
        }
        self.reverse_datagram_readers
            .spawn(reject_reverse_datagrams(peer, reader));
        info!("OutboundLoop: established connection to {peer} at {target_address}.");
        stats::record_connection_count(&self.stats.peak_connections, self.total_peers());
        let now = Instant::now();
        for pending in self
            .reward_votes
            .values_mut()
            .filter(|p| p.vote.leader == peer)
        {
            pending.next_retry = now;
        }
        self.retry_reward_votes(now);
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use {
        super::*,
        crate::PeerList,
        solana_net_utils::sockets::unique_port_range_for_tests,
        std::{collections::HashSet, net::Ipv4Addr},
        tokio::{sync::watch, time::sleep},
    };

    /// Recreates an edge case when client identity changes while a peer is in `Connecting`
    /// state, we must correctly terminate the handshake and leave things in a clean state.
    #[tokio::test]
    async fn identity_change_drops_handshakes() {
        let old_kp = Keypair::new();
        let old_pubkey = old_kp.pubkey();
        let port = unique_port_range_for_tests(1).next().unwrap();
        let mut endpoint = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .expect("bind client endpoint");
        endpoint.set_default_client_config(new_client_config(&old_kp, 50));

        let (_egress_tx, egress_rx) = mpsc::channel(1);
        let (_identity_tx, identity_rx) = watch::channel(Keypair::new());
        let (ack, _acks) = crossbeam_channel::unbounded();
        let (_peer_list_tx, peer_list_rx) = watch::channel(Arc::new(PeerList {
            peers: HashMap::default(),
            push_enabled: true,
            upcoming_reward_leaders: HashSet::new(),
        }));

        let mut outbound = OutboundLoop::new(
            endpoint,
            old_pubkey,
            egress_rx,
            KeyUpdateListener {
                receiver: identity_rx,
                ack,
            },
            peer_list_rx,
            CancellationToken::new(),
            50,
        );

        // Add a fake peer whose handshake is not finished at the moment of id change.
        let stuck_peer = Keypair::new().pubkey();
        outbound
            .peer_state
            .insert(stuck_peer, PeerState::Connecting { attempt: 0 });
        outbound.in_flight_handshakes.spawn(async {
            sleep(Duration::from_secs(10)).await;
            unreachable!("This future should never resolve");
        });
        outbound.reverse_datagram_readers.spawn(async {
            sleep(Duration::from_secs(10)).await;
            unreachable!("This future should never resolve");
        });

        let new_kp = Keypair::new();
        let new_pubkey = new_kp.pubkey();
        outbound.apply_identity_change(new_kp);
        assert!(
            outbound.in_flight_handshakes.is_empty(),
            "identity change must clear in_flight_handshakes"
        );
        assert!(
            outbound.reverse_datagram_readers.is_empty(),
            "identity change must clear reverse_datagram_readers"
        );
        assert!(
            outbound.peer_state.is_empty(),
            "identity change must clear state",
        );
        assert_eq!(
            outbound
                .stats
                .connection_closed_identity_changed
                .load(Ordering::Relaxed),
            0,
            "a peer in `Connecting` state must not count as a closed connection",
        );
        assert_eq!(
            outbound.local_pubkey, new_pubkey,
            "identity change must adopt the new pubkey",
        );
    }

    #[tokio::test]
    async fn reverse_datagram_closes_connection() {
        use crate::transport::new_server_config;

        const MAX_DATAGRAMS_PER_SECOND: usize = 50;
        let mut ports = unique_port_range_for_tests(2);

        let server_keypair = Keypair::new();
        let server = Endpoint::server(
            new_server_config(&server_keypair, MAX_DATAGRAMS_PER_SECOND, 1),
            SocketAddr::from((Ipv4Addr::LOCALHOST, ports.next().unwrap())),
        )
        .expect("bind server endpoint");
        let server_addr = server.local_addr().unwrap();

        let client_keypair = Keypair::new();
        let mut client = Endpoint::client(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            ports.next().unwrap(),
        )))
        .expect("bind client endpoint");
        client.set_default_client_config(new_client_config(
            &client_keypair,
            MAX_DATAGRAMS_PER_SECOND,
        ));

        let connecting = client
            .connect(server_addr, &socket_addr_to_quic_server_name(server_addr))
            .unwrap();
        let incoming = server.accept().await.unwrap();
        let (client_connection, server_connection) = tokio::join!(connecting, incoming);
        let client_connection = client_connection.unwrap();
        let server_connection = server_connection.unwrap();

        let reader = tokio::spawn(reject_reverse_datagrams(
            server_keypair.pubkey(),
            client_connection,
        ));
        server_connection
            .send_datagram(Bytes::new())
            .expect("client advertised datagram support");
        reader.await.unwrap();
        let reason = timeout(Duration::from_secs(5), server_connection.closed())
            .await
            .expect("client did not close after the reverse datagram");
        let quinn::ConnectionError::ApplicationClosed(close) = reason else {
            panic!("unexpected client close reason: {reason:?}");
        };
        assert_eq!(close.error_code, close_codes::FLOODING.code);
    }
    struct DatagramProxy {
        drop_client_packets: Arc<std::sync::atomic::AtomicBool>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for DatagramProxy {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    struct TestControls {
        egress: mpsc::Sender<EgressMessage>,
        identity: watch::Sender<Keypair>,
        peers: watch::Sender<Arc<PeerList>>,
        cancel: CancellationToken,
    }

    async fn reward_test_pair() -> (
        OutboundLoop,
        Connection,
        Endpoint,
        Pubkey,
        DatagramProxy,
        TestControls,
    ) {
        use crate::transport::new_server_config;
        let server_key = Keypair::new();
        let peer = server_key.pubkey();
        let server = Endpoint::server(
            new_server_config(&server_key, 50, 1),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let client_key = Keypair::new();
        let mut endpoint = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        endpoint.set_default_client_config(new_client_config(&client_key, 50));
        let server_addr = server.local_addr().unwrap();
        let proxy_socket = solana_net_utils::sockets::bind_to_async(Ipv4Addr::LOCALHOST.into(), 0)
            .await
            .unwrap();
        let addr = proxy_socket.local_addr().unwrap();
        let drop_client_packets = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let drop_flag = drop_client_packets.clone();
        let task = tokio::spawn(async move {
            let mut client_addr = None;
            let mut buffer = vec![0u8; 65_536];
            loop {
                let (len, from) = proxy_socket.recv_from(&mut buffer).await.unwrap();
                let to = if from == server_addr {
                    client_addr.unwrap()
                } else {
                    client_addr = Some(from);
                    if drop_flag.load(Ordering::Relaxed) {
                        continue;
                    }
                    server_addr
                };
                proxy_socket.send_to(&buffer[..len], to).await.unwrap();
            }
        });
        let proxy = DatagramProxy {
            drop_client_packets,
            task,
        };
        let connecting = endpoint
            .connect(addr, &socket_addr_to_quic_server_name(addr))
            .unwrap();
        let incoming = server.accept().await.unwrap();
        let (client_connection, server_connection) = tokio::join!(connecting, incoming);
        let (tx, rx) = mpsc::channel(100);
        let (key_tx, key_rx) = watch::channel(client_key.insecure_clone());
        let (ack, _acks) = crossbeam_channel::unbounded();
        let (peers_tx, peers_rx) = watch::channel(Arc::new(PeerList {
            peers: HashMap::from([(peer, Some(addr))]),
            push_enabled: true,
            upcoming_reward_leaders: HashSet::new(),
        }));
        let cancel = CancellationToken::new();
        let controls = TestControls {
            egress: tx,
            identity: key_tx,
            peers: peers_tx,
            cancel: cancel.clone(),
        };
        let mut outbound = OutboundLoop::new(
            endpoint,
            client_key.pubkey(),
            rx,
            KeyUpdateListener {
                receiver: key_rx,
                ack,
            },
            peers_rx,
            cancel,
            50,
        );
        outbound
            .peer_state
            .insert(peer, PeerState::Connecting { attempt: 0 });
        outbound.handle_handshake_outcome((0, Ok((peer, client_connection.unwrap()))));
        (
            outbound,
            server_connection.unwrap(),
            server,
            peer,
            proxy,
            controls,
        )
    }

    #[tokio::test]
    async fn handshake_timeouts_schedule_recovery_only_for_upcoming_reward_leaders() {
        let (mut outbound, _old_receiver, live, peer, _proxy, controls) = reward_test_pair().await;
        let blackhole = solana_net_utils::sockets::bind_to(Ipv4Addr::LOCALHOST.into(), 0).unwrap();
        let address = blackhole.local_addr().unwrap();
        let (requests, leader_requests) = outbound.recovery.attach();
        for upcoming in [false, true] {
            controls.peers.send_replace(Arc::new(PeerList {
                peers: HashMap::from([(peer, Some(address))]),
                push_enabled: true,
                upcoming_reward_leaders: upcoming.then_some(peer).into_iter().collect(),
            }));
            for attempt in 0..2 {
                outbound.reconcile();
                let outcome = timeout(
                    HANDSHAKE_TIMEOUT + Duration::from_secs(1),
                    outbound.in_flight_handshakes.join_next(),
                )
                .await
                .unwrap()
                .unwrap()
                .unwrap();
                assert!(matches!(outcome.1, Err((_, Some(_)))));
                outbound.handle_handshake_outcome(outcome);
                assert_eq!(leader_requests.len(), usize::from(upcoming && attempt == 1));
                assert!(requests.is_empty());
            }
        }
        let request = leader_requests.try_recv().unwrap();
        assert_eq!(request.peer, peer);
        assert_eq!(request.failed_address, address);
        assert_eq!(request.trigger, RecoveryTrigger::HandshakeTimeout);
        let candidate = RecoveryCandidate {
            request,
            address: live.local_addr().unwrap(),
            expires_at: Instant::now() + RECOVERY_COOLDOWN,
        };
        assert!(outbound.candidate_is_current(&candidate));
        let expired_request = RecoveryRequest {
            requested_at: Instant::now() - RECOVERY_COOLDOWN,
            ..request
        };
        assert!(!outbound.candidate_is_current(&RecoveryCandidate {
            request: expired_request,
            ..candidate
        }));
        controls.peers.send_replace(Arc::new(PeerList {
            peers: HashMap::from([(peer, Some(address))]),
            push_enabled: true,
            upcoming_reward_leaders: HashSet::new(),
        }));
        assert!(!outbound.candidate_is_current(&candidate));
    }

    #[tokio::test]
    async fn identity_mismatch_recovery_authenticates_endpoint_and_flushes_votes() {
        use crate::transport::new_server_config;
        let (mut outbound, _old_receiver, live, peer, _proxy, controls) = reward_test_pair().await;
        let original_address = controls.peers.borrow().peers[&peer].unwrap();
        let standby = Endpoint::server(
            new_server_config(&Keypair::new(), 50, 1),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let stale = standby.local_addr().unwrap();
        controls.peers.send_replace(Arc::new(PeerList {
            peers: HashMap::from([(peer, Some(stale))]),
            push_enabled: true,
            upcoming_reward_leaders: HashSet::new(),
        }));
        let (requests, _) = outbound.recovery.attach();
        for _ in 0..2 {
            outbound.reconcile();
            let incoming = standby.accept().await.unwrap();
            let (joined, _standby_connection) =
                tokio::join!(outbound.in_flight_handshakes.join_next(), incoming);
            let outcome = joined.unwrap().unwrap();
            assert!(
                outcome.1.is_err(),
                "standby identity must never be accepted"
            );
            outbound.handle_handshake_outcome(outcome);
        }
        let request = requests.try_recv().unwrap();
        assert_eq!(request.peer, peer);
        assert_eq!(request.failed_address, stale);
        let progress = Arc::new(std::sync::atomic::AtomicU64::new(100));
        outbound.handle_outbound(reward_message(outbound.local_pubkey, peer, 100, progress));
        assert_eq!(outbound.reward_votes[&100].sends, 0);
        let candidate = RecoveryCandidate {
            request,
            address: live.local_addr().unwrap(),
            expires_at: Instant::now() + Duration::from_secs(300),
        };
        assert!(outbound.recovery.publish(candidate));
        outbound.poll_recovery();
        let incoming = live.accept().await.unwrap();
        let (joined, connection) = tokio::join!(outbound.recovery_probes.join_next(), incoming);
        let (attempt, candidate, outcome) = joined.unwrap().unwrap();
        assert!(outcome.is_ok());
        outbound.finish_recovery(attempt, candidate, outcome);
        let receiver = connection.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(1), receiver.read_datagram())
                .await
                .unwrap()
                .unwrap(),
            Bytes::from_static(b"persisted signed vote")
        );
        // Gossip still points at the standby. Refresh must keep the authenticated fallback.
        outbound.reconcile();
        assert!(
            matches!(outbound.peer_state.get(&peer), Some(PeerState::Established { target_address, .. })
            if *target_address == live.local_addr().unwrap())
        );
        assert_eq!(controls.peers.borrow().peers[&peer], Some(stale));
        // Lease expiry alone must not discard a live connection.
        outbound.fallbacks.get_mut(&peer).unwrap().expires_at =
            Instant::now() - Duration::from_secs(1);
        assert_eq!(
            outbound.desired_address(peer, Some(stale)),
            Some(candidate.address)
        );
        // A candidate with the wrong remote identity cannot replace it.
        outbound.probe_recovery(RecoveryCandidate {
            address: stale,
            ..candidate
        });
        let incoming = standby.accept().await.unwrap();
        let (joined, _connection) = tokio::join!(outbound.recovery_probes.join_next(), incoming);
        let (attempt, bad_candidate, outcome) = joined.unwrap().unwrap();
        assert!(outcome.is_err());
        outbound.finish_recovery(attempt, bad_candidate, outcome);
        assert_eq!(
            outbound.desired_address(peer, Some(stale)),
            Some(candidate.address)
        );
        assert!(!outbound.candidate_is_current(&RecoveryCandidate {
            expires_at: Instant::now() - Duration::from_secs(1),
            ..candidate
        }));
        assert!(!outbound.candidate_is_current(&RecoveryCandidate {
            request: RecoveryRequest {
                local_identity: Pubkey::new_unique(),
                ..request
            },
            ..candidate
        }));
        // A late normal failure must not erase the recovered connection.
        outbound.handle_handshake_outcome((0, Err((peer, None))));
        assert!(matches!(
            outbound.peer_state.get(&peer),
            Some(PeerState::Established { .. })
        ));
        // Return to gossip only after the new canonical address authenticates.
        controls.peers.send_replace(Arc::new(PeerList {
            peers: HashMap::from([(peer, Some(original_address))]),
            push_enabled: true,
            upcoming_reward_leaders: HashSet::new(),
        }));
        // A changed canonical socket bypasses the retry cooldown.
        outbound.poll_recovery();
        let incoming = live.accept().await.unwrap();
        let (joined, _connection) = tokio::join!(outbound.recovery_probes.join_next(), incoming);
        let (attempt, canonical, outcome) = joined.unwrap().unwrap();
        assert!(outcome.is_ok());
        outbound.finish_recovery(attempt, canonical, outcome);
        assert!(!outbound.fallbacks.contains_key(&peer));
        assert_eq!(
            outbound.desired_address(peer, Some(original_address)),
            Some(original_address)
        );
        controls.identity.send_replace(Keypair::new());
        assert!(!outbound.candidate_is_current(&canonical));
        controls.peers.send_replace(Arc::new(PeerList {
            peers: HashMap::new(),
            push_enabled: true,
            upcoming_reward_leaders: HashSet::new(),
        }));
        outbound.reconcile();
        assert!(!outbound.candidate_is_current(&candidate));
        assert!(!outbound.fallbacks.contains_key(&peer));
    }

    fn recovery_candidate(
        outbound: &OutboundLoop,
        peer: Pubkey,
        failed: SocketAddr,
        address: SocketAddr,
    ) -> RecoveryCandidate {
        RecoveryCandidate {
            request: RecoveryRequest {
                peer,
                local_identity: outbound.local_pubkey,
                generation: outbound.recovery.generation(),
                failed_address: failed,
                canonical_address: outbound.peer_list_receiver.borrow().peers[&peer],
                requested_at: Instant::now(),
                trigger: RecoveryTrigger::InvalidIdentity,
            },
            address,
            expires_at: Instant::now() + Duration::from_secs(300),
        }
    }

    fn live_connection(outbound: &OutboundLoop, peer: Pubkey) -> Connection {
        match &outbound.peer_state[&peer] {
            PeerState::Established { connection, .. } => connection.clone(),
            state => panic!("expected an established connection, got {state:?}"),
        }
    }

    async fn complete_probe(
        outbound: &mut OutboundLoop,
        server: &Endpoint,
    ) -> (u64, RecoveryCandidate, HandshakeOutcome, Connection) {
        let incoming = timeout(Duration::from_secs(1), server.accept())
            .await
            .unwrap()
            .unwrap();
        let (joined, connection) = tokio::join!(outbound.recovery_probes.join_next(), incoming);
        let (attempt, candidate, outcome) = joined.unwrap().unwrap();
        (attempt, candidate, outcome, connection.unwrap())
    }

    #[tokio::test]
    async fn late_normal_dials_cannot_erase_newer_attempts() {
        let (mut outbound, _receiver, _server, peer, _proxy, _controls) = reward_test_pair().await;
        let old = live_connection(&outbound, peer);
        outbound
            .peer_state
            .insert(peer, PeerState::Connecting { attempt: 2 });
        outbound.handle_handshake_outcome((1, Err((peer, None))));
        assert!(matches!(
            outbound.peer_state[&peer],
            PeerState::Connecting { attempt: 2 }
        ));
        outbound.handle_handshake_outcome((1, Ok((peer, old))));
        assert!(matches!(
            outbound.peer_state[&peer],
            PeerState::Connecting { attempt: 2 }
        ));
        outbound.handle_handshake_outcome((2, Err((peer, None))));
        assert!(!outbound.peer_state.contains_key(&peer));
    }

    #[tokio::test]
    async fn recovery_does_not_duplicate_a_normal_reconnect() {
        let (mut outbound, _receiver, _server, peer, _proxy, controls) = reward_test_pair().await;
        let address = controls.peers.borrow().peers[&peer].unwrap();
        outbound
            .peer_state
            .insert(peer, PeerState::Connecting { attempt: 7 });
        let candidate = recovery_candidate(&outbound, peer, address, address);
        outbound.probe_recovery(candidate);
        assert!(outbound.recovery_probes.is_empty());
        assert!(outbound.probing.is_empty());
    }

    #[tokio::test]
    async fn identity_round_trip_and_peer_removal_invalidate_old_recovery() {
        let (mut outbound, _receiver, server, peer, _proxy, controls) = reward_test_pair().await;
        let address = controls.peers.borrow().peers[&peer].unwrap();
        let candidate = recovery_candidate(&outbound, peer, address, server.local_addr().unwrap());
        let original = controls.identity.borrow().insecure_clone();
        controls.identity.send_replace(Keypair::new());
        outbound.sync_identity_if_changed();
        controls.identity.send_replace(original);
        outbound.sync_identity_if_changed();
        assert_eq!(outbound.local_pubkey, candidate.request.local_identity);
        assert!(!outbound.candidate_is_current(&candidate));
        assert!(!outbound.recovery.publish(candidate));
        outbound.in_flight_handshakes = JoinSet::new();
        // A retained fallback must not let a late normal dial bypass admission.
        outbound.fallbacks.insert(
            peer,
            FallbackAddress {
                address,
                canonical_when_recovered: Some(address),
                expires_at: candidate.expires_at,
                last_primary_probe: Instant::now(),
                last_primary_address: address,
            },
        );
        let (connecting, incoming) = (
            outbound
                .endpoint
                .connect(address, &socket_addr_to_quic_server_name(address))
                .unwrap(),
            server.accept().await.unwrap(),
        );
        let (connection, _accepted) = tokio::join!(connecting, incoming);
        controls.peers.send_replace(Arc::new(PeerList {
            peers: HashMap::new(),
            push_enabled: true,
            upcoming_reward_leaders: HashSet::new(),
        }));
        outbound
            .peer_state
            .insert(peer, PeerState::Connecting { attempt: 100 });
        outbound.handle_handshake_outcome((100, Ok((peer, connection.unwrap()))));
        assert!(!outbound.peer_state.contains_key(&peer));
    }

    #[tokio::test]
    async fn obsolete_probe_and_pending_same_identity_update_are_rejected() {
        let (mut outbound, _receiver, server, peer, _proxy, controls) = reward_test_pair().await;
        let address = controls.peers.borrow().peers[&peer].unwrap();
        let candidate = recovery_candidate(&outbound, peer, address, server.local_addr().unwrap());
        outbound.probe_recovery(candidate);
        let (attempt, candidate, outcome, _accepted) = complete_probe(&mut outbound, &server).await;
        // An intervening admission change invalidates this attempt. It must
        // neither install the result nor clear a newer probe for the same peer.
        let newer = outbound.allocate_attempt();
        outbound.probing.insert(peer, newer);
        outbound.finish_recovery(attempt, candidate, outcome);
        assert_eq!(outbound.probing[&peer], newer);
        let same_identity = controls.identity.borrow().insecure_clone();
        controls.identity.send_replace(same_identity);
        assert!(!outbound.candidate_is_current(&candidate));
    }

    #[tokio::test]
    async fn late_or_closed_recovery_never_replaces_a_live_connection() {
        let (mut outbound, receiver, server, peer, _proxy, controls) = reward_test_pair().await;
        let working = live_connection(&outbound, peer);
        let address = controls.peers.borrow().peers[&peer].unwrap();
        let candidate = recovery_candidate(&outbound, peer, address, server.local_addr().unwrap());
        // A normal dial wins the race with this RPC candidate.
        outbound.probe_recovery(candidate);
        let (attempt, candidate, outcome, _accepted) = complete_probe(&mut outbound, &server).await;
        outbound.finish_recovery(attempt, candidate, outcome);
        assert_eq!(
            live_connection(&outbound, peer).stable_id(),
            working.stable_id()
        );
        assert!(working.close_reason().is_none());
        // Now exercise a canonical revalidation that closes before installation.
        let canonical = server.local_addr().unwrap();
        controls.peers.send_replace(Arc::new(PeerList {
            peers: HashMap::from([(peer, Some(canonical))]),
            push_enabled: true,
            upcoming_reward_leaders: HashSet::new(),
        }));
        outbound.fallbacks.insert(
            peer,
            FallbackAddress {
                address,
                canonical_when_recovered: Some(address),
                expires_at: candidate.expires_at,
                last_primary_probe: Instant::now(),
                last_primary_address: address,
            },
        );
        let candidate = recovery_candidate(&outbound, peer, address, canonical);
        outbound.probe_recovery(candidate);
        let (attempt, candidate, outcome, _accepted) = complete_probe(&mut outbound, &server).await;
        close_codes::PEER_MOVED.close(&outcome.as_ref().unwrap().1);
        outbound.finish_recovery(attempt, candidate, outcome);
        assert_eq!(
            live_connection(&outbound, peer).stable_id(),
            working.stable_id()
        );
        outbound.handle_outbound(OutboundMessage::consensus(
            Bytes::from_static(b"fresh vote"),
            outbound.local_pubkey,
            None,
        ));
        assert_eq!(
            timeout(Duration::from_secs(1), receiver.read_datagram())
                .await
                .unwrap()
                .unwrap(),
            Bytes::from_static(b"fresh vote")
        );
        // Once the fallback dies, the changed gossip address wins immediately,
        // even though the old five-minute lease has not expired.
        close_codes::PEER_MOVED.close(&working);
        assert_eq!(
            outbound.desired_address(peer, Some(canonical)),
            Some(canonical)
        );
    }

    #[tokio::test]
    async fn a_second_remote_hotswap_recovers_while_canonical_gossip_is_stale() {
        let (mut outbound, _receiver, server, peer, _proxy, controls) = reward_test_pair().await;
        let original = controls.peers.borrow().peers[&peer].unwrap();
        let old = live_connection(&outbound, peer);
        close_codes::PEER_MOVED.close(&old);
        let stale = "127.0.0.1:1".parse().unwrap();
        controls.peers.send_replace(Arc::new(PeerList {
            peers: HashMap::from([(peer, Some(stale))]),
            push_enabled: true,
            upcoming_reward_leaders: HashSet::new(),
        }));
        let first = recovery_candidate(&outbound, peer, stale, server.local_addr().unwrap());
        outbound.probe_recovery(first);
        let (attempt, candidate, outcome, _first_receiver) =
            complete_probe(&mut outbound, &server).await;
        outbound.finish_recovery(attempt, candidate, outcome);
        let first_connection = live_connection(&outbound, peer);
        assert_eq!(first_connection.remote_address(), first.address);
        close_codes::PEER_MOVED.close(&first_connection);
        let second = recovery_candidate(&outbound, peer, first.address, original);
        assert_ne!(
            second.request.failed_address,
            second.request.canonical_address.unwrap()
        );
        assert!(outbound.candidate_is_current(&second));
        outbound.probe_recovery(second);
        let (attempt, candidate, outcome, receiver) = complete_probe(&mut outbound, &server).await;
        outbound.finish_recovery(attempt, candidate, outcome);
        assert_eq!(live_connection(&outbound, peer).remote_address(), original);
        assert_eq!(controls.peers.borrow().peers[&peer], Some(stale));
        outbound.handle_outbound(OutboundMessage::consensus(
            Bytes::from_static(b"second hotswap vote"),
            outbound.local_pubkey,
            None,
        ));
        assert_eq!(
            timeout(Duration::from_secs(1), receiver.read_datagram())
                .await
                .unwrap()
                .unwrap(),
            Bytes::from_static(b"second hotswap vote")
        );
    }

    #[tokio::test]
    async fn recovery_backpressure_and_stalled_probes_do_not_delay_fresh_votes() {
        let (mut outbound, receiver, _server, peer, _proxy, controls) = reward_test_pair().await;
        let (worker, _) = outbound.recovery.attach(); // Simulate a worker stuck in RPC I/O.
        let address = controls.peers.borrow().peers[&peer].unwrap();
        let template = recovery_candidate(&outbound, peer, address, address);
        for _ in 0..worker.capacity().unwrap() {
            let request = RecoveryRequest {
                peer: Pubkey::new_unique(),
                ..template.request
            };
            outbound.recovery.invalid_identity(request, Instant::now());
            outbound.recovery.invalid_identity(request, Instant::now());
        }
        assert!(worker.is_full());
        while outbound.recovery.publish(template) {}
        // Both speculative QUIC slots stay pending for the entire test.
        for _ in 0..2 {
            outbound.recovery_probes.spawn(std::future::pending());
        }
        let identity = outbound.local_pubkey;
        for _ in 0..10 {
            controls
                .egress
                .send(EgressMessage::Consensus(OutboundMessage::consensus(
                    Bytes::from_static(b"fresh consensus"),
                    identity,
                    None,
                )))
                .await
                .unwrap();
        }
        let task = tokio::spawn(outbound.run());
        timeout(Duration::from_secs(1), async {
            for _ in 0..10 {
                assert_eq!(
                    receiver.read_datagram().await.unwrap(),
                    Bytes::from_static(b"fresh consensus")
                );
            }
        })
        .await
        .expect("fresh votes waited for stalled discovery or QUIC probes");
        assert!(worker.is_full());
        controls.cancel.cancel();
        task.await.unwrap();
    }

    fn reward_message(
        identity: Pubkey,
        peer: Pubkey,
        slot: u64,
        progress: Arc<std::sync::atomic::AtomicU64>,
    ) -> OutboundMessage {
        OutboundMessage::consensus(
            Bytes::from_static(b"persisted signed vote"),
            identity,
            Some(crate::delivery::RewardVote {
                slot,
                reward_slot: slot + 8,
                leader: peer,
                expires_at: Instant::now() + Duration::from_secs(2),
                finalized_slot: progress,
                retry_cancelled: Arc::default(),
            }),
        )
    }

    #[tokio::test]
    async fn reward_leader_first_and_loss_recovery_are_bounded() {
        use std::sync::atomic::AtomicU64;
        let (mut outbound, receiver, _server, peer, proxy, _controls) = reward_test_pair().await;
        // Even non-established peers in the broadcast set must follow the reward leader.
        let other = Pubkey::new_unique();
        outbound
            .peer_state
            .insert(other, PeerState::Connecting { attempt: 0 });
        let progress = Arc::new(AtomicU64::new(100));
        let now = Instant::now();
        proxy.drop_client_packets.store(true, Ordering::Relaxed);
        outbound.handle_outbound(reward_message(
            outbound.local_pubkey,
            peer,
            100,
            progress.clone(),
        ));
        assert_eq!(outbound.send_order, vec![peer, other]);
        let expected = Bytes::from_static(b"persisted signed vote");
        // Lose the initial datagram on the UDP path, before the remote QUIC stack.
        assert!(
            timeout(Duration::from_millis(50), receiver.read_datagram())
                .await
                .is_err()
        );
        proxy.drop_client_packets.store(false, Ordering::Relaxed);
        for step in 1..=3 {
            outbound.retry_reward_votes(now + Duration::from_millis(500 * step));
            assert_eq!(
                timeout(Duration::from_secs(1), receiver.read_datagram())
                    .await
                    .unwrap()
                    .unwrap(),
                expected
            );
        }
        assert_eq!(outbound.reward_votes[&100].sends, MAX_REWARD_SENDS);
        outbound.retry_reward_votes(now + Duration::from_millis(1600));
        // Duplicate producer messages must not reset the attempt cap.
        outbound.handle_outbound(reward_message(
            outbound.local_pubkey,
            peer,
            100,
            progress.clone(),
        ));
        assert!(
            timeout(Duration::from_millis(50), receiver.read_datagram())
                .await
                .is_err()
        );
        assert_eq!(
            outbound.stats.reward_retries_sent.load(Ordering::Relaxed),
            3
        );
        assert_eq!(outbound.stats.reward_retry_limit.load(Ordering::Relaxed), 1);
        // Finalizing s did not clear the cache. Finalizing the reward block does.
        progress.store(108, Ordering::Relaxed);
        outbound.retry_reward_votes(now + Duration::from_millis(1700));
        assert!(outbound.reward_votes.is_empty());
    }

    #[tokio::test]
    async fn live_retry_timer_recovers_udp_loss_without_dropping_fresh_consensus() {
        use std::sync::atomic::AtomicU64;
        for retries_enabled in [false, true] {
            let (outbound, receiver, _server, peer, proxy, controls) = reward_test_pair().await;
            let identity = outbound.local_pubkey;
            let now = Instant::now();
            proxy.drop_client_packets.store(true, Ordering::Relaxed);
            let task = tokio::spawn(outbound.run());
            let message = if retries_enabled {
                reward_message(identity, peer, 100, Arc::new(AtomicU64::new(100)))
            } else {
                OutboundMessage::consensus(
                    Bytes::from_static(b"persisted signed vote"),
                    identity,
                    None,
                )
            };
            controls
                .egress
                .send(EgressMessage::Consensus(message))
                .await
                .unwrap();
            // Blackhole more than one send, not just an in-memory queue entry.
            assert!(
                timeout(Duration::from_millis(250), receiver.read_datagram())
                    .await
                    .is_err()
            );
            proxy.drop_client_packets.store(false, Ordering::Relaxed);
            // A whole burst must survive even if retries already spent budget.
            for _ in 0..50 {
                controls
                    .egress
                    .send(EgressMessage::Consensus(OutboundMessage::consensus(
                        Bytes::from_static(b"fresh certificate"),
                        identity,
                        None,
                    )))
                    .await
                    .unwrap();
            }
            let deadline = now + Duration::from_millis(1400);
            let mut fresh = 0;
            let mut recovered = 0;
            while let Ok(Ok(data)) = timeout(
                deadline.saturating_duration_since(Instant::now()),
                receiver.read_datagram(),
            )
            .await
            {
                if data == Bytes::from_static(b"fresh certificate") {
                    fresh += 1;
                } else {
                    assert_eq!(data, Bytes::from_static(b"persisted signed vote"));
                    recovered += 1;
                }
            }
            controls.cancel.cancel();
            task.await.unwrap();
            assert_eq!(fresh, 50, "fresh consensus was dropped");
            if retries_enabled {
                assert!(
                    (1..=3).contains(&recovered),
                    "vote did not recover before reward deadline"
                );
            } else {
                assert_eq!(recovered, 0, "baseline QUIC datagrams must not retransmit");
            }
        }
    }

    #[tokio::test]
    async fn pending_identity_notification_does_not_drop_new_identity_vote() {
        use std::sync::atomic::AtomicU64;
        let (mut outbound, _receiver, _server, peer, _proxy, controls) = reward_test_pair().await;
        let old = outbound.local_pubkey;
        let new_key = Keypair::new();
        let new = new_key.pubkey();
        controls.identity.send(new_key).unwrap();
        // Dequeue the new vote before select! has processed the watch notification.
        outbound.handle_outbound(reward_message(
            new,
            peer,
            100,
            Arc::new(AtomicU64::new(100)),
        ));
        assert_eq!(outbound.local_pubkey, new);
        assert_eq!(outbound.reward_votes[&100].identity, new);
        assert_eq!(
            outbound
                .stats
                .stale_identity_dropped
                .load(Ordering::Relaxed),
            0
        );
        assert!(!outbound.key_updates.receiver.has_changed().unwrap());
        outbound.handle_outbound(reward_message(
            old,
            peer,
            101,
            Arc::new(AtomicU64::new(100)),
        ));
        assert_eq!(
            outbound
                .stats
                .stale_identity_dropped
                .load(Ordering::Relaxed),
            1
        );
        assert!(!outbound.reward_votes.contains_key(&101));
    }

    #[tokio::test]
    async fn delivery_counters_separate_preparation_and_queue_time() {
        use std::sync::atomic::AtomicU64;
        let (mut outbound, _receiver, _server, peer, _proxy, _controls) = reward_test_pair().await;
        let created_at = Instant::now() - Duration::from_millis(500);
        let queued_at = created_at + Duration::from_millis(400);
        let mut message = reward_message(
            outbound.local_pubkey,
            peer,
            100,
            Arc::new(AtomicU64::new(100)),
        );
        message.created_at = created_at;
        message.queued_at = queued_at;
        outbound.handle_outbound(message);
        assert!(outbound.stats.vote_prepare_us_max.load(Ordering::Relaxed) >= 400_000);
        assert!(outbound.stats.egress_queue_us_max.load(Ordering::Relaxed) >= 100_000);
    }

    #[tokio::test]
    async fn producer_delay_counts_toward_expiry_and_unsent_votes_are_visible() {
        use std::sync::atomic::AtomicU64;
        let (mut outbound, _receiver, _server, peer, _proxy, controls) = reward_test_pair().await;
        let mut old = reward_message(
            outbound.local_pubkey,
            peer,
            100,
            Arc::new(AtomicU64::new(100)),
        );
        old.created_at = Instant::now() - Duration::from_secs(5);
        outbound.handle_outbound(old);
        assert!(outbound.reward_votes.is_empty());
        assert_eq!(
            outbound.stats.reward_expired_unsent.load(Ordering::Relaxed),
            1
        );
        assert!(outbound.stats.reward_age_us_max.load(Ordering::Relaxed) >= 5_000_000);
        let peers = controls.peers.borrow().peers.clone();
        controls
            .peers
            .send(Arc::new(PeerList {
                peers,
                push_enabled: false,
                upcoming_reward_leaders: HashSet::new(),
            }))
            .unwrap();
        outbound.handle_outbound(reward_message(
            outbound.local_pubkey,
            peer,
            101,
            Arc::new(AtomicU64::new(100)),
        ));
        outbound.retry_reward_votes(Instant::now() + Duration::from_secs(3));
        assert!(outbound.reward_votes.is_empty());
        assert_eq!(
            outbound.stats.reward_expired_unsent.load(Ordering::Relaxed),
            2
        );
    }

    #[tokio::test]
    async fn admission_delay_holds_votes_without_sending_then_flushes_on_connection() {
        use std::sync::atomic::AtomicU64;
        let (mut outbound, receiver, server, peer, _proxy, controls) = reward_test_pair().await;
        let peers = controls.peers.borrow().peers.clone();
        controls
            .peers
            .send(Arc::new(PeerList {
                peers: peers.clone(),
                push_enabled: false,
                upcoming_reward_leaders: HashSet::new(),
            }))
            .unwrap();
        outbound.handle_outbound(reward_message(
            outbound.local_pubkey,
            peer,
            100,
            Arc::new(AtomicU64::new(100)),
        ));
        outbound.retry_reward_votes(Instant::now());
        assert_eq!(outbound.reward_votes[&100].sends, 0);
        assert!(
            timeout(Duration::from_millis(50), receiver.read_datagram())
                .await
                .is_err()
        );
        outbound.reconcile();
        assert_eq!(outbound.reward_votes.len(), 1);
        controls
            .peers
            .send(Arc::new(PeerList {
                peers,
                push_enabled: true,
                upcoming_reward_leaders: HashSet::new(),
            }))
            .unwrap();
        outbound.reconcile();
        let incoming = timeout(Duration::from_secs(1), server.accept())
            .await
            .unwrap()
            .unwrap();
        let (accepted, joined) = tokio::join!(incoming, outbound.in_flight_handshakes.join_next());
        let receiver = accepted.unwrap();
        outbound.handle_handshake_outcome(joined.unwrap().unwrap());
        assert_eq!(
            timeout(Duration::from_secs(1), receiver.read_datagram())
                .await
                .unwrap()
                .unwrap(),
            Bytes::from_static(b"persisted signed vote")
        );
        assert_eq!(outbound.reward_votes[&100].sends, 1);
        assert_eq!(
            outbound.stats.reward_initial_sent.load(Ordering::Relaxed),
            1
        );
    }

    #[tokio::test]
    async fn invalid_datagram_stops_retries_without_claiming_successful_submissions() {
        use std::sync::atomic::AtomicU64;
        let (mut outbound, _receiver, _server, peer, _proxy, _controls) = reward_test_pair().await;
        let mut message = reward_message(
            outbound.local_pubkey,
            peer,
            100,
            Arc::new(AtomicU64::new(100)),
        );
        message.data = Bytes::from(vec![0; 65_536]);
        outbound.handle_outbound(message);
        assert!(outbound.reward_votes[&100].retry_disabled);
        assert_eq!(outbound.reward_votes[&100].sends, 0);
        assert_eq!(outbound.stats.peer_config_error.load(Ordering::Relaxed), 1);
        outbound.retry_reward_votes(Instant::now() + Duration::from_millis(500));
        assert_eq!(outbound.stats.peer_config_error.load(Ordering::Relaxed), 1);
        assert_eq!(outbound.stats.reward_retry_limit.load(Ordering::Relaxed), 0);
        outbound.retry_reward_votes(Instant::now() + Duration::from_secs(3));
        assert_eq!(
            outbound.stats.reward_expired_unsent.load(Ordering::Relaxed),
            1
        );
    }

    #[tokio::test]
    async fn reconnect_flushes_cached_reward_vote_without_waiting_for_standstill() {
        use std::sync::atomic::AtomicU64;
        let (mut outbound, _old_receiver, server, peer, _proxy, _controls) =
            reward_test_pair().await;
        outbound.peer_state.remove(&peer);
        outbound.handle_outbound(reward_message(
            outbound.local_pubkey,
            peer,
            100,
            Arc::new(AtomicU64::new(100)),
        ));
        assert_eq!(outbound.reward_votes[&100].sends, 0);
        assert_eq!(
            outbound.stats.reward_no_connection.load(Ordering::Relaxed),
            1
        );
        let incoming = timeout(Duration::from_secs(1), server.accept())
            .await
            .unwrap()
            .unwrap();
        let (accepted, joined) = tokio::join!(incoming, outbound.in_flight_handshakes.join_next());
        let receiver = accepted.unwrap();
        outbound.handle_handshake_outcome(joined.unwrap().unwrap());
        assert_eq!(
            timeout(Duration::from_secs(1), receiver.read_datagram())
                .await
                .unwrap()
                .unwrap(),
            Bytes::from_static(b"persisted signed vote")
        );
        assert_eq!(outbound.reward_votes[&100].sends, 1);
    }

    #[tokio::test]
    async fn reward_cache_expires_and_identity_change_rejects_queued_old_votes() {
        use std::sync::atomic::AtomicU64;
        let (mut outbound, _receiver, _server, peer, _proxy, _controls) = reward_test_pair().await;
        let old = outbound.local_pubkey;
        let progress = Arc::new(AtomicU64::new(100));
        outbound.handle_outbound(reward_message(old, peer, 100, progress.clone()));
        outbound.retry_reward_votes(Instant::now() + Duration::from_secs(3));
        assert!(outbound.reward_votes.is_empty());
        outbound.handle_outbound(reward_message(old, peer, 101, progress.clone()));
        outbound.apply_identity_change(Keypair::new());
        assert!(outbound.reward_votes.is_empty());
        outbound.handle_outbound(reward_message(old, peer, 102, progress));
        assert!(outbound.reward_votes.is_empty());
        assert_eq!(
            outbound
                .stats
                .stale_identity_dropped
                .load(Ordering::Relaxed),
            1
        );
    }

    #[tokio::test]
    async fn reward_cache_is_bounded_and_peer_removal_cancels_retries() {
        use std::sync::atomic::AtomicU64;
        let (mut outbound, _receiver, _server, peer, _proxy, _controls) = reward_test_pair().await;
        for slot in 100..120 {
            outbound.handle_outbound(reward_message(
                outbound.local_pubkey,
                peer,
                slot,
                Arc::new(AtomicU64::new(100)),
            ));
        }
        assert_eq!(outbound.reward_votes.len(), MAX_PENDING_REWARDS);
        assert_eq!(
            outbound.stats.reward_cache_evicted.load(Ordering::Relaxed),
            4
        );
        let (_tx, rx) = watch::channel(Arc::new(PeerList {
            peers: HashMap::new(),
            push_enabled: true,
            upcoming_reward_leaders: HashSet::new(),
        }));
        outbound.peer_list_receiver = rx;
        outbound.retry_reward_votes(Instant::now());
        assert!(outbound.reward_votes.is_empty());
        assert_eq!(outbound.stats.reward_cancelled.load(Ordering::Relaxed), 16);
    }
}
