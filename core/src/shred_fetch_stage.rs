//! The `shred_fetch_stage` pulls shreds from UDP sockets and sends it to a channel.

use {
    crate::repair::{
        repair_service::OutstandingShredRepairs, serve_repair::PendingRepairPingRingBuffer,
    },
    ahash::RandomState,
    arc_swap::ArcSwap,
    crossbeam_channel::{RecvError, TryRecvError},
    solana_gossip::cluster_info::ClusterInfo,
    solana_ledger::shred::{
        self,
        filter::{ShredFilterContext, TurbineMode},
    },
    solana_net_utils::bind_to_unspecified,
    solana_perf::packet::{BytesPacket, PacketBatch, PacketFlags},
    solana_runtime::bank_forks::{BankForks, SharableBanks},
    solana_streamer::{
        evicting_sender::EvictingSender,
        sendmmsg::batch_send,
        streamer::{self, ChannelSend, PacketBatchReceiver, StreamerReceiveStats},
    },
    solana_turbine::ShredReceiverAddresses,
    std::{
        collections::HashSet,
        io,
        net::{SocketAddr, UdpSocket},
        sync::{Arc, RwLock, atomic::AtomicBool},
        thread::{self, Builder, JoinHandle},
        time::{Duration, Instant},
    },
};

const FETCH_DEDUPER_ROTATE_CYCLE: Duration = Duration::from_millis(250);
const FETCH_DEDUPER_RETENTION_CYCLE: Duration = Duration::from_millis(500);
const FETCH_DEDUPER_INITIAL_CAPACITY: usize = 16 * 1024;
const FETCH_DEDUPER_MAX_ENTRIES: usize = 1 << 20;

type ShredFetchFingerprint = (shred::ShredId, usize, u64);

pub(crate) struct ShredFetchStage {
    thread_hdls: Vec<JoinHandle<()>>,
}

struct FastShredForwarder {
    socket: UdpSocket,
    receiver_addresses: Arc<ArcSwap<ShredReceiverAddresses>>,
    send_targets: Vec<(usize, usize, SocketAddr)>,
    send_error_count: usize,
    last_error_report: Option<Instant>,
}

fn bind_fast_shred_sender_socket() -> io::Result<UdpSocket> {
    let socket = bind_to_unspecified()?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

impl FastShredForwarder {
    fn new(socket: UdpSocket, receiver_addresses: Arc<ArcSwap<ShredReceiverAddresses>>) -> Self {
        Self {
            socket,
            receiver_addresses,
            send_targets: Vec::new(),
            send_error_count: 0,
            last_error_report: None,
        }
    }

    fn record_send_error(&mut self, now: Instant) -> Option<usize> {
        self.send_error_count = self.send_error_count.saturating_add(1);
        let should_report = self
            .last_error_report
            .map(|last_report| now.saturating_duration_since(last_report) >= Duration::from_secs(1))
            .unwrap_or(true);
        if !should_report {
            return None;
        }
        let send_error_count = self.send_error_count;
        self.send_error_count = 0;
        self.last_error_report = Some(now);
        Some(send_error_count)
    }

    fn forward(&mut self, packets: &[BytesPacket]) {
        self.send_targets.clear();
        {
            let receiver_addresses = self.receiver_addresses.load();
            if receiver_addresses.is_empty() {
                return;
            }
            self.send_targets
                .reserve(packets.len().saturating_mul(receiver_addresses.len()));
            for (packet_index, packet) in packets.iter().enumerate() {
                let Some(shred) = shred::layout::get_shred(packet) else {
                    continue;
                };
                if !matches!(
                    shred::layout::get_shred_type(shred),
                    Ok(shred::ShredType::Data)
                ) {
                    continue;
                }
                self.send_targets.extend(
                    receiver_addresses
                        .iter()
                        .copied()
                        .map(|address| (packet_index, shred.len(), address)),
                );
            }
        }
        if self.send_targets.is_empty() {
            return;
        }

        let result = batch_send(
            &self.socket,
            self.send_targets
                .iter()
                .map(|(packet_index, size, address)| {
                    let packet = packets
                        .get(*packet_index)
                        .expect("fast shred send target must reference its input packet");
                    let shred = packet
                        .data(..*size)
                        .expect("fast shred send target must reference a parsed shred");
                    (shred, *address)
                }),
        );
        if let Err(err) = result
            && let Some(send_error_count) = self.record_send_error(Instant::now())
        {
            warn!(
                "fast shred retransmit failed {send_error_count} times since the last report; \
                 last error: {err}",
            );
        }
    }
}

/// Ingress limit for the shred fetch channel (in terms of packet _batches_).
///
/// The general case sees shred and repair ingress in the hundreds of packet batches per second.
/// However, in the case of catch-up, we may see upwards of 8k packet batches per second, which would
/// suggest a roughly 16k packet batch limit for ample headroom. We're setting it to 4x that amount
/// to future proof for increases of CU limits (e.g., a future 100k CU limit).
pub(crate) const SHRED_FETCH_CHANNEL_SIZE: usize = 1024 * 64;

/// Ingress limit for the repair-response fetch channel (in terms of packet _batches_).
///
/// Sized so that a full queue of requests always drains within ~400ms.
const REPAIR_FETCH_CHANNEL_SIZE: usize = 128;

struct RepairContext {
    repair_socket: Arc<UdpSocket>,
    cluster_info: Arc<ClusterInfo>,
    outstanding_repair_requests: Arc<RwLock<OutstandingShredRepairs>>,
}

enum ShredIngress {
    Turbine,
    Repair(RepairContext),
}

struct ShredFetchDeduper {
    current_fingerprints: HashSet<ShredFetchFingerprint, RandomState>,
    previous_fingerprints: HashSet<ShredFetchFingerprint, RandomState>,
    hasher: RandomState,
    last_rotate: Instant,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum ShredFetchDedupAction {
    Keep,
    PayloadDuplicate,
}

impl ShredFetchDedupAction {
    fn is_duplicate(self) -> bool {
        !matches!(self, Self::Keep)
    }
}

#[derive(Default)]
struct ShredFetchDedupStats {
    total: usize,
    payload: usize,
}

impl ShredFetchDedupStats {
    fn record(&mut self, action: ShredFetchDedupAction) {
        match action {
            ShredFetchDedupAction::Keep => {}
            ShredFetchDedupAction::PayloadDuplicate => {
                self.total += 1;
                self.payload += 1;
            }
        }
    }
}

impl Default for ShredFetchDeduper {
    fn default() -> Self {
        Self {
            current_fingerprints: HashSet::with_capacity_and_hasher(
                FETCH_DEDUPER_INITIAL_CAPACITY,
                RandomState::new(),
            ),
            previous_fingerprints: HashSet::with_capacity_and_hasher(
                FETCH_DEDUPER_INITIAL_CAPACITY,
                RandomState::new(),
            ),
            hasher: RandomState::new(),
            last_rotate: Instant::now(),
        }
    }
}

/// Drops packets whose payload was already seen within the retention window.
///
/// This runs before signature verification, so it must never drop a packet because of
/// a *different* packet: only byte-identical payloads are deduplicated (the same rule
/// upstream applies in `sigverify_shreds`). Keying on the merkle root, or capping the
/// number of distinct variants per shred id, would let unsigned junk shadow the
/// legitimate shred until the window rotates.
impl ShredFetchDeduper {
    fn maybe_reset(&mut self) -> bool {
        let saturated = self
            .current_fingerprints
            .len()
            .saturating_add(self.previous_fingerprints.len())
            >= FETCH_DEDUPER_MAX_ENTRIES;
        if saturated {
            self.current_fingerprints.clear();
            self.previous_fingerprints.clear();
            self.last_rotate = Instant::now();
            return true;
        }
        let elapsed = self.last_rotate.elapsed();
        if elapsed >= FETCH_DEDUPER_RETENTION_CYCLE {
            self.current_fingerprints.clear();
            self.previous_fingerprints.clear();
            self.last_rotate = Instant::now();
        } else if elapsed >= FETCH_DEDUPER_ROTATE_CYCLE {
            self.previous_fingerprints.clear();
            std::mem::swap(
                &mut self.current_fingerprints,
                &mut self.previous_fingerprints,
            );
            self.last_rotate = Instant::now();
        }
        false
    }

    fn dedup(&mut self, shred: &[u8]) -> ShredFetchDedupAction {
        let Some(shred_id) = shred::layout::get_shred_id(shred) else {
            return ShredFetchDedupAction::Keep;
        };
        let fingerprint = (shred_id, shred.len(), self.hasher.hash_one(shred));
        if self.current_fingerprints.insert(fingerprint)
            && !self.previous_fingerprints.contains(&fingerprint)
        {
            ShredFetchDedupAction::Keep
        } else {
            ShredFetchDedupAction::PayloadDuplicate
        }
    }
}

impl ShredFetchStage {
    // updates packets received on a channel and sends them on another channel
    fn modify_packets(
        recvr: PacketBatchReceiver,
        recvr_stats: Option<Arc<StreamerReceiveStats>>,
        sendr: EvictingSender<PacketBatch>,
        sharable_banks: &SharableBanks,
        shred_version: u16,
        name: &'static str,
        ingress: ShredIngress,
        turbine_mode: TurbineMode,
    ) {
        let (flags, repair_context) = match &ingress {
            ShredIngress::Turbine => (PacketFlags::empty(), None),
            ShredIngress::Repair(repair_context) => (PacketFlags::REPAIR, Some(repair_context)),
        };
        const STATS_SUBMIT_CADENCE: Duration = Duration::from_secs(1);
        let mut shred_filter_ctx = ShredFilterContext::new_with_turbine_mode(
            sharable_banks.root(),
            shred_version,
            Some(turbine_mode),
        );
        let mut turbine_deduper =
            (!flags.contains(PacketFlags::REPAIR)).then(ShredFetchDeduper::default);

        let mut pending_pings = PendingRepairPingRingBuffer::new();

        loop {
            // Pings are lower priority than shreds, so answer one per iteration.
            if let Some(repair_context) = repair_context {
                pending_pings.maybe_handle_oldest_ping(
                    &repair_context.repair_socket,
                    &repair_context.cluster_info.keypair(),
                    &mut shred_filter_ctx.stats,
                );
            }

            let mut packet_batch = if pending_pings.is_empty() {
                match recvr.recv() {
                    Ok(packet_batch) => packet_batch,
                    Err(RecvError) => break,
                }
            } else {
                match recvr.try_recv() {
                    Ok(packet_batch) => packet_batch,
                    Err(TryRecvError::Empty) => continue,
                    Err(TryRecvError::Disconnected) => break,
                }
            };
            if let Some(deduper) = turbine_deduper.as_mut()
                && deduper.maybe_reset()
            {
                shred_filter_ctx.stats.num_deduper_saturations += 1;
            }
            shred_filter_ctx.maybe_update(sharable_banks.root());
            shred_filter_ctx.stats.shred_count += packet_batch.len();

            if let Some(repair_context) = repair_context {
                pending_pings.take_pings_from_batch(&mut packet_batch, &mut shred_filter_ctx.stats);
                // Discard packets if repair nonce does not verify.
                let now = solana_time_utils::timestamp();
                let mut outstanding_repair_requests =
                    repair_context.outstanding_repair_requests.write().unwrap();
                packet_batch
                    .iter_mut()
                    .filter(|packet| !packet.meta().discard())
                    .for_each(|packet| {
                        // Have to set repair flag here so that the nonce is
                        // taken off the shred's payload.
                        packet.meta_mut().flags |= PacketFlags::REPAIR;
                        if !verify_repair_nonce(packet, now, &mut outstanding_repair_requests) {
                            packet.meta_mut().set_discard(true);
                        }
                    });
            }

            // Filter out shreds that are way too far in the future to avoid the
            // overhead of having to hold onto them.
            for packet in packet_batch.iter_mut().filter(|p| !p.meta().discard()) {
                if shred_filter_ctx.should_discard_packet(packet) {
                    packet.meta_mut().set_discard(true);
                } else {
                    packet.meta_mut().flags.insert(flags);
                }
            }
            if let Some(deduper) = turbine_deduper.as_mut() {
                let dedup_stats = Self::dedup_turbine_shreds(deduper, &mut packet_batch);
                shred_filter_ctx.stats.num_duplicate_shreds += dedup_stats.total;
                shred_filter_ctx.stats.num_duplicate_shreds_payload += dedup_stats.payload;
            }
            let empty =
                Self::compact_discarded_shreds(&mut packet_batch, &mut shred_filter_ctx.stats);
            if shred_filter_ctx.maybe_submit_stats(name, STATS_SUBMIT_CADENCE)
                && let Some(stats) = recvr_stats.as_ref()
            {
                stats.report();
            }
            if empty {
                continue;
            }
            if let Err(send_err) = sendr.try_send(packet_batch) {
                match send_err {
                    crossbeam_channel::TrySendError::Full(v) => {
                        shred_filter_ctx.stats.overflow_shreds += v.len();
                    }
                    _ => unreachable!("EvictingSender holds on to both ends of the channel"),
                }
            }
        }
    }

    fn compact_discarded_shreds(
        packet_batch: &mut PacketBatch,
        stats: &mut shred::ShredFetchStats,
    ) -> bool {
        let original_len = packet_batch.len();
        stats.num_removed_discarded_shreds += packet_batch.remove_discarded_packets();
        if packet_batch.is_empty() {
            if original_len != 0 {
                stats.num_discarded_batches += 1;
            }
            true
        } else {
            false
        }
    }

    fn dedup_turbine_shreds(
        deduper: &mut ShredFetchDeduper,
        packet_batch: &mut PacketBatch,
    ) -> ShredFetchDedupStats {
        let mut stats = ShredFetchDedupStats::default();
        for packet in packet_batch
            .iter_mut()
            .filter(|packet| !packet.meta().discard())
        {
            let action = shred::layout::get_shred(packet)
                .map(|shred| deduper.dedup(shred))
                .unwrap_or(ShredFetchDedupAction::Keep);
            if action.is_duplicate() {
                packet.meta_mut().set_discard(true);
                stats.record(action);
            }
        }
        stats
    }

    #[allow(clippy::too_many_arguments)]
    fn packet_modifier(
        receiver_thread_name: &'static str,
        modifier_thread_name: &'static str,
        sockets: Vec<Arc<UdpSocket>>,
        exit: Arc<AtomicBool>,
        sender: EvictingSender<PacketBatch>,
        bank_forks: Arc<RwLock<BankForks>>,
        shred_version: u16,
        name: &'static str,
        receiver_name: &'static str,
        ingress: ShredIngress,
        fast_receiver_addresses: Option<Arc<ArcSwap<ShredReceiverAddresses>>>,
        turbine_mode: TurbineMode,
    ) -> (Vec<JoinHandle<()>>, JoinHandle<()>) {
        let sharable_banks = bank_forks.read().unwrap().sharable_banks();
        let channel_size = match &ingress {
            ShredIngress::Turbine => SHRED_FETCH_CHANNEL_SIZE,
            ShredIngress::Repair(_) => REPAIR_FETCH_CHANNEL_SIZE,
        };
        let (packet_sender, packet_receiver) = EvictingSender::new_bounded(channel_size);
        let receiver_stats = Arc::new(StreamerReceiveStats::new(receiver_name));
        let streamers = sockets
            .into_iter()
            .enumerate()
            .map(|(i, socket)| {
                let receiver_args = (
                    format!("{receiver_thread_name}{i:02}"),
                    exit.clone(),
                    packet_sender.clone(),
                    receiver_stats.clone(),
                );
                if let Some(receiver_addresses) = fast_receiver_addresses.clone() {
                    let sender_socket = bind_fast_shred_sender_socket()
                        .expect("bind fast shred sender socket 0.0.0.0:0");
                    let mut forwarder = FastShredForwarder::new(sender_socket, receiver_addresses);
                    streamer::receiver_with_packet_chunk_handler(
                        receiver_args.0,
                        socket,
                        receiver_args.1,
                        receiver_args.2,
                        receiver_args.3,
                        Some(Duration::from_millis(5)), // coalesce
                        false,                          // is_staked_service
                        move |packets| forwarder.forward(packets),
                    )
                } else {
                    streamer::receiver(
                        receiver_args.0,
                        socket,
                        receiver_args.1,
                        receiver_args.2,
                        receiver_args.3,
                        Some(Duration::from_millis(5)), // coalesce
                        false,                          // is_staked_service
                    )
                }
            })
            .collect();
        let modifier_hdl = Builder::new()
            .name(modifier_thread_name.to_string())
            .spawn(move || {
                Self::modify_packets(
                    packet_receiver,
                    Some(receiver_stats),
                    sender,
                    &sharable_banks,
                    shred_version,
                    name,
                    ingress,
                    turbine_mode,
                )
            })
            .unwrap();
        (streamers, modifier_hdl)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        sockets: Vec<Arc<UdpSocket>>,
        repair_socket: Arc<UdpSocket>,
        sender: EvictingSender<PacketBatch>,
        fast_receiver_addresses: Arc<ArcSwap<ShredReceiverAddresses>>,
        shred_version: u16,
        bank_forks: Arc<RwLock<BankForks>>,
        cluster_info: Arc<ClusterInfo>,
        outstanding_repair_requests: Arc<RwLock<OutstandingShredRepairs>>,
        turbine_mode: TurbineMode,
        exit: Arc<AtomicBool>,
    ) -> Self {
        let repair_context = RepairContext {
            repair_socket: repair_socket.clone(),
            cluster_info,
            outstanding_repair_requests,
        };
        // Keep the callback installed even when the initial list is empty so that the admin RPC
        // can enable fast forwarding without restarting the validator.
        let fast_receiver_addresses = Some(fast_receiver_addresses);

        let (mut tvu_threads, tvu_filter) = Self::packet_modifier(
            "solRcvrShred",
            "solTvuPktMod",
            sockets,
            exit.clone(),
            sender.clone(),
            bank_forks.clone(),
            shred_version,
            "shred_fetch",
            "shred_fetch_receiver",
            ShredIngress::Turbine,
            fast_receiver_addresses,
            turbine_mode.clone(),
        );

        let (repair_receiver, repair_handler) = Self::packet_modifier(
            "solRcvrShredRep",
            "solTvuRepPktMod",
            vec![repair_socket],
            exit.clone(),
            sender.clone(),
            bank_forks.clone(),
            shred_version,
            "shred_fetch_repair",
            "shred_fetch_repair_receiver",
            ShredIngress::Repair(repair_context),
            None, // fast_receiver_addresses
            turbine_mode.clone(),
        );

        tvu_threads.extend(repair_receiver);
        tvu_threads.push(tvu_filter);
        tvu_threads.push(repair_handler);
        Self {
            thread_hdls: tvu_threads,
        }
    }

    pub(crate) fn join(self) -> thread::Result<()> {
        for thread_hdl in self.thread_hdls {
            thread_hdl.join()?;
        }
        Ok(())
    }
}

// Returns false if repair nonce is invalid and packet should be discarded.
#[must_use]
fn verify_repair_nonce(
    packet: &BytesPacket,
    now: u64, // solana_time_utils::timestamp()
    outstanding_repair_requests: &mut OutstandingShredRepairs,
) -> bool {
    debug_assert!(packet.meta().flags.contains(PacketFlags::REPAIR));
    let Some((shred, Some(nonce))) = shred::layout::get_shred_and_repair_nonce(packet) else {
        return false;
    };
    outstanding_repair_requests
        .register_response(nonce, shred, now, |_| ())
        .is_some()
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_clock::Slot,
        solana_entry::entry::create_ticks,
        solana_hash::Hash,
        solana_keypair::Keypair,
        solana_ledger::shred::{ProcessShredsStats, Shredder},
        solana_net_utils::sockets::bind_to_localhost_unique,
        solana_perf::packet::{BytesPacket, BytesPacketBatch, Meta, bytes::Bytes},
        solana_signature::{SIGNATURE_BYTES, Signature},
        std::io::ErrorKind,
    };

    fn make_packet_from_shred(payload: &[u8]) -> BytesPacket {
        let mut meta = Meta::default();
        meta.size = payload.len();
        BytesPacket::new(Bytes::copy_from_slice(payload), meta)
    }

    fn make_merkle_test_shred(slot: Slot, value: u8) -> Vec<u8> {
        let keypair = Keypair::new();
        let entries = create_ticks(1, 1, Hash::new_from_array([value; 32]));
        let shredder = Shredder::new(slot, slot.saturating_sub(1), 1, 0).unwrap();
        let (data_shreds, _) = shredder.entries_to_resigned_merkle_shreds_for_tests(
            &keypair,
            &entries,
            true,
            Hash::new_from_array([value.wrapping_add(1); 32]),
            0,
            0,
        );
        data_shreds
            .into_iter()
            .map(|shred| shred.payload().as_ref().to_vec())
            .find(|shred| shred::layout::get_retransmitter_signature(shred).is_ok())
            .unwrap()
    }

    fn set_retransmitter_signature(shred: &mut [u8], value: u8) {
        let signature = Signature::from([value; SIGNATURE_BYTES]);
        shred::layout::set_retransmitter_signature(shred, &signature).unwrap();
    }

    fn make_test_fallback_shred(slot: Slot, index: u32, value: u8) -> Vec<u8> {
        let mut shred = vec![0u8; 89];
        shred[64] = 0x90; // Valid Merkle data variant, but too short for Merkle root extraction.
        shred[65..73].copy_from_slice(&slot.to_le_bytes());
        shred[73..77].copy_from_slice(&index.to_le_bytes());
        shred[88] = value;
        shred
    }

    fn make_test_packet(size: usize, discard: bool) -> BytesPacket {
        let mut meta = Meta::default();
        meta.size = size;
        meta.set_discard(discard);
        BytesPacket::new(Bytes::from(vec![0u8; size]), meta)
    }

    #[test]
    fn test_fast_shred_forwarder_forwards_only_data_shreds_to_all_receivers() {
        let keypair = Keypair::new();
        let entries = create_ticks(1, 1, Hash::new_unique());
        let shredder = Shredder::new(42, 41, 1, 0).unwrap();
        let (data_shreds, code_shreds) = shredder.entries_to_merkle_shreds_for_tests(
            &keypair,
            &entries,
            true,
            Hash::new_unique(),
            0,
            0,
            &mut ProcessShredsStats::default(),
        );
        let data_payload = data_shreds.first().unwrap().payload().as_ref().to_vec();
        let code_payload = code_shreds.first().unwrap().payload().as_ref().to_vec();
        let packets = [
            make_packet_from_shred(&data_payload),
            make_packet_from_shred(&code_payload),
        ];

        let receivers = [
            bind_to_localhost_unique().unwrap(),
            bind_to_localhost_unique().unwrap(),
        ];
        for receiver in &receivers {
            receiver
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
        }
        let configured_addresses = receivers
            .iter()
            .map(|receiver| receiver.local_addr().unwrap())
            .collect::<ShredReceiverAddresses>();
        let receiver_addresses = Arc::new(ArcSwap::from_pointee(ShredReceiverAddresses::new()));
        let socket = bind_fast_shred_sender_socket().unwrap();
        let mut forwarder = FastShredForwarder::new(socket, receiver_addresses.clone());

        // Starting with no addresses must not prevent a later live update from taking effect.
        forwarder.forward(&packets);
        for receiver in &receivers {
            let mut buffer = [0u8; solana_packet::PACKET_DATA_SIZE];
            let err = receiver.recv(&mut buffer).unwrap_err();
            assert!(matches!(
                err.kind(),
                ErrorKind::WouldBlock | ErrorKind::TimedOut
            ));
        }

        receiver_addresses.store(Arc::new(configured_addresses));
        forwarder.forward(&packets);

        for receiver in &receivers {
            let mut buffer = [0u8; solana_packet::PACKET_DATA_SIZE];
            let size = receiver.recv(&mut buffer).unwrap();
            assert_eq!(&buffer[..size], data_payload);
            let err = receiver.recv(&mut buffer).unwrap_err();
            assert!(matches!(
                err.kind(),
                ErrorKind::WouldBlock | ErrorKind::TimedOut
            ));
        }

        // An empty live update must disable forwarding again.
        receiver_addresses.store(Arc::new(ShredReceiverAddresses::new()));
        forwarder.forward(&packets);
        for receiver in &receivers {
            let mut buffer = [0u8; solana_packet::PACKET_DATA_SIZE];
            let err = receiver.recv(&mut buffer).unwrap_err();
            assert!(matches!(
                err.kind(),
                ErrorKind::WouldBlock | ErrorKind::TimedOut
            ));
        }
    }

    #[test]
    fn test_fast_shred_sender_socket_is_nonblocking() {
        let socket = bind_fast_shred_sender_socket().unwrap();
        let mut buffer = [0u8; 1];
        assert_eq!(
            socket.recv(&mut buffer).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
    }

    #[test]
    fn test_fast_shred_send_error_reports_first_error_and_rate_limits() {
        let socket = bind_fast_shred_sender_socket().unwrap();
        let mut forwarder = FastShredForwarder::new(
            socket,
            Arc::new(ArcSwap::from_pointee(ShredReceiverAddresses::new())),
        );
        let start = Instant::now();

        assert_eq!(forwarder.record_send_error(start), Some(1));
        assert_eq!(
            forwarder.record_send_error(start + Duration::from_millis(500)),
            None,
        );
        assert_eq!(
            forwarder.record_send_error(start + Duration::from_secs(1)),
            Some(2),
        );
    }

    #[test]
    fn test_compact_discarded_shreds() {
        let mut stats = shred::ShredFetchStats::default();
        let mut packet_batch = PacketBatch::Bytes(BytesPacketBatch::from(vec![
            make_test_packet(1, false),
            make_test_packet(2, true),
            make_test_packet(3, false),
        ]));

        assert!(!ShredFetchStage::compact_discarded_shreds(
            &mut packet_batch,
            &mut stats
        ));
        assert_eq!(packet_batch.len(), 2);
        assert_eq!(packet_batch.get(0).unwrap().meta().size, 1);
        assert_eq!(packet_batch.get(1).unwrap().meta().size, 3);
        assert_eq!(stats.num_removed_discarded_shreds, 1);
        assert_eq!(stats.num_discarded_batches, 0);
    }

    #[test]
    fn test_compact_discarded_shreds_counts_empty_batches() {
        let mut stats = shred::ShredFetchStats::default();
        let mut packet_batch = PacketBatch::Bytes(BytesPacketBatch::from(vec![
            make_test_packet(1, true),
            make_test_packet(2, true),
        ]));

        assert!(ShredFetchStage::compact_discarded_shreds(
            &mut packet_batch,
            &mut stats
        ));
        assert!(packet_batch.is_empty());
        assert_eq!(stats.num_removed_discarded_shreds, 2);
        assert_eq!(stats.num_discarded_batches, 1);
    }

    #[test]
    fn test_shred_fetch_deduper_drops_identical_payloads_without_merkle_root() {
        let mut deduper = ShredFetchDeduper::default();
        let shred = make_test_fallback_shred(42, 7, 1);
        let duplicate = shred.clone();
        let conflicting = make_test_fallback_shred(42, 7, 2);

        assert_eq!(deduper.dedup(&shred), ShredFetchDedupAction::Keep);
        assert_eq!(
            deduper.dedup(&duplicate),
            ShredFetchDedupAction::PayloadDuplicate
        );
        assert_eq!(deduper.dedup(&conflicting), ShredFetchDedupAction::Keep);
        assert_eq!(
            deduper.dedup(&conflicting),
            ShredFetchDedupAction::PayloadDuplicate
        );
    }

    #[test]
    fn test_shred_fetch_deduper_keeps_same_merkle_root_with_different_retransmitter_signature() {
        let mut deduper = ShredFetchDeduper::default();
        let mut shred = make_merkle_test_shred(42, 1);
        let mut resigned = shred.clone();
        set_retransmitter_signature(&mut shred, 1);
        set_retransmitter_signature(&mut resigned, 2);

        assert_eq!(
            shred::layout::get_merkle_root(&shred),
            shred::layout::get_merkle_root(&resigned),
        );
        assert_ne!(shred, resigned);
        // Only byte-identical payloads are duplicates before sigverify: a corrupted copy
        // sharing the merkle root must not be able to shadow the legitimate shred.
        assert_eq!(deduper.dedup(&shred), ShredFetchDedupAction::Keep);
        assert_eq!(deduper.dedup(&resigned), ShredFetchDedupAction::Keep);
        assert_eq!(
            deduper.dedup(&resigned),
            ShredFetchDedupAction::PayloadDuplicate
        );
    }

    #[test]
    fn test_shred_fetch_deduper_does_not_cap_merkle_root_variants_per_shred_id() {
        let mut deduper = ShredFetchDeduper::default();
        let shred = make_merkle_test_shred(42, 1);
        let duplicate = shred.clone();
        let conflicting = make_merkle_test_shred(42, 2);
        let excess_conflicting = make_merkle_test_shred(42, 3);

        assert_ne!(
            shred::layout::get_merkle_root(&shred),
            shred::layout::get_merkle_root(&conflicting),
        );
        assert_ne!(
            shred::layout::get_merkle_root(&conflicting),
            shred::layout::get_merkle_root(&excess_conflicting),
        );
        assert_eq!(deduper.dedup(&shred), ShredFetchDedupAction::Keep);
        assert_eq!(
            deduper.dedup(&duplicate),
            ShredFetchDedupAction::PayloadDuplicate
        );
        assert_eq!(deduper.dedup(&conflicting), ShredFetchDedupAction::Keep);
        assert_eq!(
            deduper.dedup(&excess_conflicting),
            ShredFetchDedupAction::Keep
        );
    }

    #[test]
    fn test_shred_fetch_deduper_retains_previous_generation() {
        let mut deduper = ShredFetchDeduper::default();
        let shred = make_merkle_test_shred(42, 1);
        let other = make_merkle_test_shred(43, 1);

        assert_eq!(deduper.dedup(&shred), ShredFetchDedupAction::Keep);

        deduper.last_rotate = Instant::now()
            .checked_sub(FETCH_DEDUPER_ROTATE_CYCLE)
            .unwrap();
        assert!(!deduper.maybe_reset());
        assert_eq!(
            deduper.dedup(&shred),
            ShredFetchDedupAction::PayloadDuplicate
        );
        assert_eq!(
            deduper.dedup(&shred),
            ShredFetchDedupAction::PayloadDuplicate
        );
        assert_eq!(deduper.dedup(&other), ShredFetchDedupAction::Keep);

        // A payload that keeps arriving stays deduplicated across rotations...
        deduper.last_rotate = Instant::now()
            .checked_sub(FETCH_DEDUPER_ROTATE_CYCLE)
            .unwrap();
        assert!(!deduper.maybe_reset());
        assert_eq!(
            deduper.dedup(&shred),
            ShredFetchDedupAction::PayloadDuplicate
        );
        assert_eq!(
            deduper.dedup(&other),
            ShredFetchDedupAction::PayloadDuplicate
        );

        // ...and is forgotten once it has been absent for a whole rotation.
        deduper.last_rotate = Instant::now()
            .checked_sub(FETCH_DEDUPER_ROTATE_CYCLE)
            .unwrap();
        assert!(!deduper.maybe_reset());
        deduper.last_rotate = Instant::now()
            .checked_sub(FETCH_DEDUPER_ROTATE_CYCLE)
            .unwrap();
        assert!(!deduper.maybe_reset());
        assert_eq!(deduper.dedup(&shred), ShredFetchDedupAction::Keep);
    }

    #[test]
    fn test_shred_fetch_deduper_expires_after_retention_cycle() {
        let mut deduper = ShredFetchDeduper::default();
        let shred = make_merkle_test_shred(42, 1);

        assert_eq!(deduper.dedup(&shred), ShredFetchDedupAction::Keep);
        assert_eq!(
            deduper.dedup(&shred),
            ShredFetchDedupAction::PayloadDuplicate
        );
        assert_eq!(
            deduper.dedup(&shred),
            ShredFetchDedupAction::PayloadDuplicate
        );

        deduper.last_rotate = Instant::now()
            .checked_sub(FETCH_DEDUPER_RETENTION_CYCLE)
            .unwrap();
        assert!(!deduper.maybe_reset());
        assert_eq!(deduper.dedup(&shred), ShredFetchDedupAction::Keep);
    }
}
