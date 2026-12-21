use {
    super::{
        packing::MAX_NONCE_DWELL_US,
        transaction_priority_id::TransactionPriorityId,
        transaction_state::TransactionState,
        transaction_state_container::{
            StateContainer, TransactionViewState, TransactionViewStateContainer,
        },
    },
    crate::{
        bam_dependencies::BamConnectionState,
        banking_stage::{
            consumer::Consumer, decision_maker::BufferedPacketsDecision, packet_bytes,
            scheduler_messages::MaxAge,
        },
        transaction_priority::calculate_priority_and_cost,
    },
    agave_banking_stage_ingress_types::{BankingPacketBatch, BankingPacketReceiver},
    agave_transaction_view::{
        resolved_transaction_view::ResolvedTransactionView,
        transaction_version::TransactionVersion, transaction_view::SanitizedTransactionView,
    },
    ahash::HashSet as AHashSet,
    core::time::Duration,
    crossbeam_channel::{Receiver, RecvTimeoutError, Sender, TryRecvError, TrySendError},
    solana_accounts_db::account_locks::{TransactionAccountLockLimits, validate_account_locks},
    solana_address_lookup_table_interface::state::estimate_last_valid_slot,
    solana_clock::{BankId, Epoch, Slot},
    solana_ed25519_program as ed25519,
    solana_message::v0::LoadedAddresses,
    solana_perf::packet::bytes::Bytes,
    solana_pubkey::Pubkey,
    solana_runtime::bank::Bank,
    solana_runtime_transaction::{
        runtime_transaction::RuntimeTransaction, transaction_meta::TransactionMeta,
        transaction_with_meta::TransactionWithMeta,
    },
    solana_sdk_ids::{ed25519_program, secp256k1_program, secp256r1_program},
    solana_secp256k1_program as secp256k1, solana_secp256r1_program as secp256r1,
    solana_svm::transaction_error_metrics::TransactionErrorMetrics,
    solana_svm_transaction::svm_message::{SVMMessage, SVMStaticMessage},
    solana_transaction::sanitized::MessageHash,
    solana_transaction_error::TransactionError,
    std::{
        collections::HashSet,
        sync::{
            Arc,
            atomic::{AtomicU8, Ordering},
        },
        time::Instant,
    },
};

#[derive(Debug)]
pub(crate) enum IngressCheckError {
    PacketHandling(PacketHandlingError),
    Transaction(TransactionError),
    FeePayer,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PacketHandlingError {
    Sanitization,
    LockValidation,
    ComputeBudget,
    ALTResolution,
    FilterKey,
}

/// Check that each precompile instruction can hold the claimed signature offset table.
pub(crate) fn has_short_precompile_data(message: &impl SVMStaticMessage) -> bool {
    message.program_instructions_iter().any(|(program_id, ix)| {
        let (header_len, offset_len) = if *program_id == secp256k1_program::ID {
            (
                secp256k1::DATA_START - secp256k1::SIGNATURE_OFFSETS_SERIALIZED_SIZE,
                secp256k1::SIGNATURE_OFFSETS_SERIALIZED_SIZE,
            )
        } else if *program_id == ed25519_program::ID {
            (
                ed25519::SIGNATURE_OFFSETS_START,
                ed25519::SIGNATURE_OFFSETS_SERIALIZED_SIZE,
            )
        } else if *program_id == secp256r1_program::ID {
            (
                secp256r1::SIGNATURE_OFFSETS_START,
                secp256r1::SIGNATURE_OFFSETS_SERIALIZED_SIZE,
            )
        } else {
            return false;
        };
        let count = usize::from(ix.data.first().copied().unwrap_or_default());
        ix.data.len() < header_len + count * offset_len
    })
}

pub(crate) struct PrecheckedTransaction {
    pub(crate) state: TransactionViewState,
    pub(crate) validated_nonce_address: Option<Pubkey>,
    // Exact-bank provenance protects parked nonce replacement.
    check_bank_id: BankId,
}

pub(crate) type PrecheckResult = Result<PrecheckedTransaction, IngressCheckError>;

pub(crate) fn contains_blacklisted_account<'a>(
    account_keys: impl IntoIterator<Item = &'a Pubkey>,
    filter_keys: &AHashSet<Pubkey>,
) -> bool {
    !filter_keys.is_empty()
        && account_keys
            .into_iter()
            .any(|key| filter_keys.contains(key))
}

pub(crate) struct CheckWork {
    bytes: Bytes,
}

impl CheckWork {
    pub(crate) fn new(bytes: Bytes) -> Self {
        Self { bytes }
    }

    pub(crate) fn precheck(
        self,
        root_bank: &Bank,
        working_bank: &Bank,
        filter_keys: &HashSet<Pubkey>,
    ) -> PrecheckResult {
        precheck_transaction(self.bytes, root_bank, working_bank, filter_keys)
    }
}

pub(crate) fn precheck_transaction(
    bytes: Bytes,
    root_bank: &Bank,
    working_bank: &Bank,
    filter_keys: &HashSet<Pubkey>,
) -> PrecheckResult {
    let transaction_account_lock_limits = working_bank.get_transaction_account_lock_limits();
    // Buffered transactions may outlive the working bank; only drop locks after activation is rooted.
    let (view, deactivation_slot) = translate_to_runtime_view(
        bytes,
        root_bank,
        working_bank.vote_only_bank(),
        transaction_account_lock_limits,
        !root_bank
            .feature_set
            .snapshot()
            .loaderv3_programdata_size_floor,
    )
    .map_err(IngressCheckError::PacketHandling)?;

    if !filter_keys.is_empty()
        && view
            .account_keys()
            .iter()
            .any(|key| filter_keys.contains(key))
    {
        return Err(IngressCheckError::PacketHandling(
            PacketHandlingError::FilterKey,
        ));
    }

    let transaction_configuration = view
        .transaction_configuration(&working_bank.feature_set)
        .map_err(|_| IngressCheckError::PacketHandling(PacketHandlingError::ComputeBudget))?;
    let max_age = calculate_max_age(root_bank.epoch(), deactivation_slot, root_bank.slot());
    let (priority, cost) =
        calculate_priority_and_cost(working_bank, &view, &transaction_configuration);
    let state = TransactionState::new(view, max_age, priority, cost);

    let mut error_counters = TransactionErrorMetrics::default();
    let validated_nonce_address = working_bank
        .check_transaction_without_status_cache(
            state.transaction(),
            working_bank.max_processing_age(),
            &mut error_counters,
        )
        .map_err(IngressCheckError::Transaction)?;

    Consumer::check_fee_payer_unlocked(working_bank, state.transaction(), &mut error_counters)
        .map_err(|_| IngressCheckError::FeePayer)?;

    Ok(PrecheckedTransaction {
        state,
        validated_nonce_address,
        check_bank_id: u64::from(working_bank.bank_id()),
    })
}

/// Perform sanitization checks and transition from data to an executable
/// [`RuntimeTransaction`]. This additionally returns the minimum slot for
/// ALT deactivation, if any. If no minimum slot, Slot::MAX is returned.
pub(crate) fn translate_to_runtime_view<D: AsRef<[u8]>>(
    data: D,
    bank: &Bank,
    vote_only: bool,
    transaction_account_lock_limits: TransactionAccountLockLimits,
    enable_implicit_read_locks: bool,
) -> Result<(RuntimeTransaction<ResolvedTransactionView<D>>, u64), PacketHandlingError> {
    let Ok(view) = SanitizedTransactionView::try_new_sanitized(data) else {
        return Err(PacketHandlingError::Sanitization);
    };

    translate_sanitized_to_runtime_view(
        view,
        bank,
        vote_only,
        transaction_account_lock_limits,
        None,
        enable_implicit_read_locks,
    )
}

/// Load runtime metadata and addresses for an already sanitized transaction.
/// Returns the minimum ALT deactivation slot, or `Slot::MAX` if none.
/// Preloaded addresses, when supplied, must belong to this view and bank.
pub(crate) fn translate_sanitized_to_runtime_view<D: AsRef<[u8]>>(
    view: SanitizedTransactionView<D>,
    bank: &Bank,
    vote_only: bool,
    transaction_account_lock_limits: TransactionAccountLockLimits,
    preloaded_addresses: Option<(Option<LoadedAddresses>, Slot)>,
    enable_implicit_read_locks: bool,
) -> Result<(RuntimeTransaction<ResolvedTransactionView<D>>, Slot), PacketHandlingError> {
    let Ok(view) = RuntimeTransaction::<SanitizedTransactionView<_>>::try_new(
        view,
        MessageHash::Compute,
        None,
    ) else {
        return Err(PacketHandlingError::Sanitization);
    };

    if has_short_precompile_data(&view) {
        return Err(PacketHandlingError::Sanitization);
    }

    if vote_only && !view.is_simple_vote_transaction() {
        return Err(PacketHandlingError::Sanitization);
    }

    let transaction_account_lock_limit = transaction_account_lock_limits
        .for_version(view.version())
        .map_err(|_| PacketHandlingError::Sanitization)?;
    if usize::from(view.total_num_accounts()) > transaction_account_lock_limit {
        return Err(PacketHandlingError::LockValidation);
    }

    let (loaded_addresses, deactivation_slot) = match preloaded_addresses {
        Some(addresses) => addresses,
        None => load_addresses_for_view(&view, bank)?,
    };

    let Ok(mut view) = RuntimeTransaction::<ResolvedTransactionView<_>>::try_new(
        view,
        loaded_addresses,
        bank.get_reserved_account_keys(),
    ) else {
        return Err(PacketHandlingError::Sanitization);
    };

    if validate_account_locks(view.account_keys(), transaction_account_lock_limit).is_err() {
        return Err(PacketHandlingError::LockValidation);
    }

    if enable_implicit_read_locks {
        view.load_implicit_read_locks();
    }

    Ok((view, deactivation_slot))
}

fn load_addresses_for_view<D: AsRef<[u8]>>(
    view: &SanitizedTransactionView<D>,
    bank: &Bank,
) -> Result<(Option<LoadedAddresses>, Slot), PacketHandlingError> {
    match view.version() {
        TransactionVersion::Legacy | TransactionVersion::V1 => Ok((None, u64::MAX)),
        TransactionVersion::V0 => bank
            .load_addresses_from_ref(view.address_table_lookup_iter())
            .map(|(loaded_addresses, deactivation_slot)| {
                (Some(loaded_addresses), deactivation_slot)
            })
            .map_err(|_| PacketHandlingError::ALTResolution),
    }
}

pub(crate) fn calculate_max_age(
    sanitized_epoch: Epoch,
    deactivation_slot: Slot,
    current_slot: Slot,
) -> MaxAge {
    let alt_min_expire_slot = estimate_last_valid_slot(deactivation_slot.min(current_slot));
    MaxAge {
        sanitized_epoch,
        alt_invalidation_slot: alt_min_expire_slot,
    }
}

#[derive(Debug)]
pub(crate) enum DisconnectedError {
    Receiver,
    CheckWorker,
}

/// Stats/metrics returned by `receive_and_buffer_packets`.
#[derive(Debug, Default)]
pub(crate) struct ReceivingStats {
    pub num_received: usize,
    /// Count of packets that passed sigverify but were dropped
    /// without further checks because we were outside the holding
    /// window.
    pub num_dropped_without_parsing: usize,

    pub num_dropped_on_parsing_and_sanitization: usize,
    pub num_dropped_on_lock_validation: usize,
    pub num_dropped_on_compute_budget: usize,
    pub num_dropped_on_age: usize,
    pub num_dropped_on_already_processed: usize,
    pub num_dropped_on_fee_payer: usize,
    pub num_dropped_on_filter_key: usize,
    pub num_dropped_on_check_work_queue_full: usize,
    pub num_dropped_on_capacity: usize,
    pub num_dropped_on_nonce_dedup: usize,

    pub num_buffered: usize,
    pub num_evicted_on_nonce_dedup: usize,

    pub receive_time_us: u64,
    pub buffer_time_us: u64,
}

impl ReceivingStats {
    fn add_ingress_check_error(&mut self, err: &IngressCheckError) {
        match err {
            IngressCheckError::PacketHandling(err) => self.add_packet_handling_error(err),
            IngressCheckError::Transaction(err) => self.add_transaction_error(err),
            IngressCheckError::FeePayer => self.num_dropped_on_fee_payer += 1,
        }
    }

    fn add_packet_handling_error(&mut self, err: &PacketHandlingError) {
        match err {
            PacketHandlingError::Sanitization | PacketHandlingError::ALTResolution => {
                self.num_dropped_on_parsing_and_sanitization += 1;
            }
            PacketHandlingError::LockValidation => {
                self.num_dropped_on_lock_validation += 1;
            }
            PacketHandlingError::ComputeBudget => {
                self.num_dropped_on_compute_budget += 1;
            }
            PacketHandlingError::FilterKey => {
                self.num_dropped_on_filter_key += 1;
            }
        }
    }

    fn add_transaction_error(&mut self, err: &TransactionError) {
        match err {
            TransactionError::BlockhashNotFound => {
                self.num_dropped_on_age += 1;
            }
            TransactionError::AlreadyProcessed => {
                self.num_dropped_on_already_processed += 1;
            }
            _ => {}
        }
    }

    pub(crate) fn accumulate(&mut self, other: ReceivingStats) {
        self.num_received += other.num_received;
        self.num_dropped_without_parsing += other.num_dropped_without_parsing;
        self.num_dropped_on_parsing_and_sanitization +=
            other.num_dropped_on_parsing_and_sanitization;
        self.num_dropped_on_lock_validation += other.num_dropped_on_lock_validation;
        self.num_dropped_on_compute_budget += other.num_dropped_on_compute_budget;
        self.num_dropped_on_age += other.num_dropped_on_age;
        self.num_dropped_on_already_processed += other.num_dropped_on_already_processed;
        self.num_dropped_on_fee_payer += other.num_dropped_on_fee_payer;
        self.num_dropped_on_filter_key += other.num_dropped_on_filter_key;
        self.num_dropped_on_check_work_queue_full += other.num_dropped_on_check_work_queue_full;
        self.num_dropped_on_capacity += other.num_dropped_on_capacity;
        self.num_dropped_on_nonce_dedup += other.num_dropped_on_nonce_dedup;
        self.num_buffered += other.num_buffered;
        self.num_evicted_on_nonce_dedup += other.num_evicted_on_nonce_dedup;
        self.receive_time_us += other.receive_time_us;
        self.buffer_time_us += other.buffer_time_us;
    }
}

pub(crate) trait ReceiveAndBuffer {
    type Transaction: TransactionWithMeta + Send + Sync;
    type Container: StateContainer<Self::Transaction> + Send + Sync;

    /// Return Err if the receiver is disconnected AND no packets were
    /// received. Otherwise return Ok(num_received).
    fn receive_and_buffer_packets(
        &mut self,
        container: &mut Self::Container,
        decision: &BufferedPacketsDecision,
    ) -> Result<ReceivingStats, DisconnectedError>;

    /// TPU ingress can wait on an empty channel while BAM schedules, even with a leader bank.
    fn receive_and_buffer_with_idle_wait(
        &mut self,
        container: &mut Self::Container,
        decision: &BufferedPacketsDecision,
        _allow_idle_wait: bool,
    ) -> Result<ReceivingStats, DisconnectedError> {
        self.receive_and_buffer_packets(container, decision)
    }

    fn drain_check_results(
        &mut self,
        container: &mut Self::Container,
        decision: &BufferedPacketsDecision,
    ) -> ReceivingStats;
}

pub(crate) struct TransactionViewReceiveAndBuffer {
    receiver: BankingPacketReceiver,
    check_work_sender: Sender<CheckWork>,
    check_result_receiver: Receiver<PrecheckResult>,
    replace_parked_nonce: Option<Arc<AtomicU8>>,
    nonce_dwell: Option<(Arc<AtomicU8>, Duration)>,
}

impl TransactionViewReceiveAndBuffer {
    pub(crate) fn new(
        receiver: BankingPacketReceiver,
        check_work_sender: Sender<CheckWork>,
        check_result_receiver: Receiver<PrecheckResult>,
    ) -> Self {
        Self {
            receiver,
            check_work_sender,
            check_result_receiver,
            replace_parked_nonce: None,
            nonce_dwell: None,
        }
    }

    pub(crate) fn enable_replace_parked_nonce(&mut self, bam_state: Arc<AtomicU8>) {
        self.replace_parked_nonce = Some(bam_state);
    }

    pub(crate) fn enable_nonce_dwell(&mut self, bam_state: Arc<AtomicU8>, dwell: Duration) {
        let clamped = dwell.min(Duration::from_micros(MAX_NONCE_DWELL_US));
        self.nonce_dwell = (!clamped.is_zero()).then_some((bam_state, clamped));
    }
}

impl ReceiveAndBuffer for TransactionViewReceiveAndBuffer {
    type Transaction = RuntimeTransaction<ResolvedTransactionView<Bytes>>;
    type Container = TransactionViewStateContainer;

    fn receive_and_buffer_packets(
        &mut self,
        container: &mut Self::Container,
        decision: &BufferedPacketsDecision,
    ) -> Result<ReceivingStats, DisconnectedError> {
        self.receive_and_buffer_with_idle_wait(container, decision, false)
    }

    fn receive_and_buffer_with_idle_wait(
        &mut self,
        container: &mut Self::Container,
        decision: &BufferedPacketsDecision,
        allow_idle_wait: bool,
    ) -> Result<ReceivingStats, DisconnectedError> {
        const RECV_TIMEOUT: Duration = Duration::from_millis(10);
        const MAX_PACKET_RECEIVES: usize = 512;

        let mut received_message = false;
        let mut stats = ReceivingStats::default();
        let should_check = !matches!(decision, BufferedPacketsDecision::Forward);

        // If not leader/unknown, do a blocking-receive initially. This lets
        // the thread sleep until a message is received, or until the timeout.
        // Do not pop from ingress when the check-work queue is full.
        let mut timed_out = false;
        let should_block = match decision {
            BufferedPacketsDecision::Forward => true,
            BufferedPacketsDecision::ForwardAndHold => self.check_capacity() > 0,
            BufferedPacketsDecision::Consume(_) | BufferedPacketsDecision::Hold => {
                allow_idle_wait && self.check_capacity() > 0
            }
        };
        if container.is_empty() && should_block {
            // TODO: Is it better to manually sleep instead, avoiding the locking
            //       overhead for wakers? But then risk not waking up when message
            //       received - as long as sleep is somewhat short, this should be
            //       fine.
            match self.receiver.recv_timeout(RECV_TIMEOUT) {
                Ok(batch) => {
                    received_message = true;
                    self.process_packet_batch(batch, should_check, &mut stats)?;
                }
                Err(RecvTimeoutError::Timeout) => timed_out = true,
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(DisconnectedError::Receiver);
                }
            }
        }

        if !timed_out {
            // This is a soft limit: finish the current batch before checking it again.
            while stats.num_received < MAX_PACKET_RECEIVES {
                if should_check && self.check_capacity() == 0 {
                    break;
                }

                let receive_start = Instant::now();
                match self.receiver.try_recv() {
                    Ok(batch) => {
                        stats.receive_time_us += receive_start.elapsed().as_micros() as u64;
                        received_message = true;
                        self.process_packet_batch(batch, should_check, &mut stats)?;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        if !received_message && stats.num_received == 0 {
                            return Err(DisconnectedError::Receiver);
                        }
                        break;
                    }
                }
            }
        }

        Ok(stats)
    }

    fn drain_check_results(
        &mut self,
        container: &mut Self::Container,
        decision: &BufferedPacketsDecision,
    ) -> ReceivingStats {
        const MAX_CHECK_RESULTS: usize = 1024;

        let start = Instant::now();
        let mut stats = ReceivingStats::default();
        let should_buffer = !matches!(decision, BufferedPacketsDecision::Forward);

        for _ in 0..MAX_CHECK_RESULTS {
            let Ok(result) = self.check_result_receiver.try_recv() else {
                break;
            };
            if !should_buffer {
                stats.num_dropped_without_parsing += 1;
                continue;
            }

            match result {
                Ok(transaction) => {
                    let current_leader_bank = decision.bank().map(|b| u64::from(b.bank_id()));
                    let replace_parked_nonce_bank = self
                        .replace_parked_nonce
                        .as_ref()
                        .filter(|bam| {
                            bam.load(Ordering::Acquire) == BamConnectionState::Disconnected as u8
                        })
                        .and(current_leader_bank);
                    let active_nonce_dwell = self
                        .nonce_dwell
                        .as_ref()
                        .filter(|(bam, _)| {
                            bam.load(Ordering::Acquire) == BamConnectionState::Disconnected as u8
                        })
                        .map(|(_, dwell)| (*dwell, Instant::now()));
                    Self::admit_prechecked_transaction_with_nonce_policy(
                        transaction,
                        container,
                        &mut stats,
                        current_leader_bank,
                        replace_parked_nonce_bank,
                        active_nonce_dwell,
                    );
                }
                Err(err) => stats.add_ingress_check_error(&err),
            }
        }

        stats.buffer_time_us = start.elapsed().as_micros() as u64;
        stats
    }
}

impl TransactionViewReceiveAndBuffer {
    pub(crate) fn try_handle_packet(
        bytes: Bytes,
        root_bank: &Bank,
        working_bank: &Bank,
        transaction_account_lock_limits: TransactionAccountLockLimits,
        filter_keys: &AHashSet<Pubkey>,
    ) -> Result<TransactionViewState, PacketHandlingError> {
        let (view, deactivation_slot) = translate_to_runtime_view(
            bytes,
            root_bank,
            working_bank.vote_only_bank(),
            transaction_account_lock_limits,
            !root_bank
                .feature_set
                .snapshot()
                .loaderv3_programdata_size_floor,
        )?;

        if contains_blacklisted_account(view.account_keys().iter(), filter_keys) {
            return Err(PacketHandlingError::FilterKey);
        }

        let Ok(transaction_configuration) =
            view.transaction_configuration(&working_bank.feature_set)
        else {
            return Err(PacketHandlingError::ComputeBudget);
        };

        let max_age = calculate_max_age(root_bank.epoch(), deactivation_slot, root_bank.slot());
        let (priority, cost) =
            calculate_priority_and_cost(working_bank, &view, &transaction_configuration);

        Ok(TransactionState::new(view, max_age, priority, cost))
    }

    fn check_capacity(&self) -> usize {
        self.check_work_sender
            .capacity()
            .expect("check-work queue must be bounded")
            .saturating_sub(self.check_work_sender.len())
    }

    fn process_packet_batch(
        &mut self,
        batch: BankingPacketBatch,
        should_check: bool,
        stats: &mut ReceivingStats,
    ) -> Result<(), DisconnectedError> {
        for packet in batch.iter() {
            let Some(bytes) = packet_bytes(packet) else {
                continue;
            };

            stats.num_received += 1;
            if !should_check {
                stats.num_dropped_without_parsing += 1;
                continue;
            }

            let work = CheckWork::new(bytes);
            match self.check_work_sender.try_send(work) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    stats.num_dropped_on_check_work_queue_full += 1;
                }
                Err(TrySendError::Disconnected(_)) => {
                    return Err(DisconnectedError::CheckWorker);
                }
            }
        }

        Ok(())
    }

    #[cfg(test)]
    fn admit_prechecked_transaction(
        prechecked_transaction: PrecheckedTransaction,
        container: &mut TransactionViewStateContainer,
        stats: &mut ReceivingStats,
    ) -> Option<TransactionPriorityId> {
        Self::admit_prechecked_transaction_with_nonce_policy(
            prechecked_transaction,
            container,
            stats,
            None,
            None,
            None,
        )
    }

    fn admit_prechecked_transaction_with_nonce_policy(
        prechecked_transaction: PrecheckedTransaction,
        container: &mut TransactionViewStateContainer,
        stats: &mut ReceivingStats,
        current_leader_bank: Option<BankId>,
        replace_parked_nonce_bank: Option<BankId>,
        active_nonce_dwell: Option<(Duration, Instant)>,
    ) -> Option<TransactionPriorityId> {
        let PrecheckedTransaction {
            state,
            validated_nonce_address,
            check_bank_id,
            ..
        } = prechecked_transaction;
        let priority = state.priority();
        let should_drop_nonce = Self::should_drop_nonce(
            state
                .transaction()
                .get_durable_nonce(true)
                .map(|address| (*address, priority)),
            validated_nonce_address,
            check_bank_id,
            current_leader_bank,
            replace_parked_nonce_bank,
            container,
        );
        // Reject a nonce-like transaction if a higher-or-equal-priority conflict
        // is queued, or any conflict is already in flight.
        if should_drop_nonce {
            stats.num_dropped_on_nonce_dedup += 1;
            return None;
        }

        let priority_id = container.insert_map_only(state);

        // A validated nonce transaction is higher priority than any queued
        // conflict (or a replaceably parked conflict when exact-bank replacement
        // is enabled). Evict that conflict only after all ingress checks passed.
        if let Some(nonce_address) = validated_nonce_address {
            let mut inherited_nonce_dwell_until = None;
            if let Some(existing_nonce_priority_id) = container
                .get_nonce_transaction_priority_id(&nonce_address)
                .copied()
            {
                stats.num_evicted_on_nonce_dedup += 1;
                if let Some(incumbent) =
                    container.get_mut_transaction_state(existing_nonce_priority_id.id)
                {
                    inherited_nonce_dwell_until = incumbent.packing_nonce_dwell_until;
                }
                if container.is_replaceably_parked(&existing_nonce_priority_id) {
                    container.remove_parked_nonce_by_id(existing_nonce_priority_id.id);
                } else {
                    container.remove_by_id(existing_nonce_priority_id.id);
                }
            }
            if let Some(state) = container.get_mut_transaction_state(priority_id.id) {
                state.packing_nonce_dwell_until = inherited_nonce_dwell_until
                    .or_else(|| active_nonce_dwell.map(|(dwell, admit_now)| admit_now + dwell));
                state.packing_nonce_dwell_in_hold =
                    state.packing_nonce_dwell_until.is_some() && current_leader_bank.is_none();
            }
            container.set_nonce_transaction_priority_id(&nonce_address, priority_id);
        }

        stats.num_dropped_on_capacity +=
            container.push_ids_into_queue(std::iter::once(priority_id));
        stats.num_buffered += 1;
        Some(priority_id)
    }

    fn should_drop_nonce(
        nonce_priority: Option<(Pubkey, u64)>,
        validated_nonce_address: Option<Pubkey>,
        check_bank_id: BankId,
        current_leader_bank: Option<BankId>,
        replace_parked_nonce_bank: Option<BankId>,
        container: &TransactionViewStateContainer,
    ) -> bool {
        nonce_priority.is_some_and(|(address, priority)| {
            container
                .get_nonce_transaction_priority_id(&address)
                .is_some_and(|existing| {
                    if existing.priority >= priority {
                        return true;
                    }
                    if container.is_queued(existing) {
                        return validated_nonce_address == Some(address)
                            && container.requires_exact_bank_nonce_replacement(
                                existing,
                                current_leader_bank.is_some(),
                            )
                            && current_leader_bank != Some(check_bank_id);
                    }
                    !(replace_parked_nonce_bank == Some(check_bank_id)
                        && validated_nonce_address == Some(address)
                        && container.is_replaceably_parked(existing))
                })
        })
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::banking_stage::{
            tests::create_slow_genesis_config,
            transaction_scheduler::{
                check_worker::spawn_check_workers,
                transaction_state_container::RuntimeTransactionView,
            },
        },
        agave_banking_stage_ingress_types::{
            BankingPacketBatch, to_banking_packet_batch, to_single_banking_packet_batch,
        },
        agave_transaction_view::transaction_view::UnsanitizedTransactionView,
        crossbeam_channel::{Receiver, Sender, bounded},
        solana_account::{AccountSharedData, state_traits::StateMutWincode as _},
        solana_compute_budget_interface::ComputeBudgetInstruction,
        solana_fee_calculator::FeeRateGovernor,
        solana_hash::Hash,
        solana_keypair::Keypair,
        solana_ledger::genesis_utils::GenesisConfigInfo,
        solana_message::{
            AccountMeta, AddressLookupTableAccount, Instruction, Message, VersionedMessage, v0,
        },
        solana_nonce::{self as nonce, state::DurableNonce},
        solana_packet::PACKET_DATA_SIZE,
        solana_perf::packet::{BytesPacket, Meta, PacketBatch},
        solana_poh::poh_recorder::SharedLeaderState,
        solana_pubkey::Pubkey,
        solana_runtime::{bank::Bank, bank_forks::BankForks},
        solana_sdk_ids::{ed25519_program, secp256k1_program, secp256r1_program, system_program},
        solana_signer::Signer,
        solana_slot_hashes::get_entries,
        solana_system_interface::instruction as system_instruction,
        solana_system_transaction::transfer,
        solana_transaction::{
            Transaction, TransactionVerificationMode, versioned::VersionedTransaction,
        },
        std::{
            collections::HashSet,
            num::NonZeroUsize,
            sync::{Arc, RwLock},
        },
        test_case::test_case,
    };

    fn test_bank_forks() -> (Arc<RwLock<BankForks>>, Keypair) {
        _test_bank_forks(0)
    }

    fn test_bank_forks_with_fee() -> (Arc<RwLock<BankForks>>, Keypair) {
        _test_bank_forks(5_000)
    }

    fn _test_bank_forks(fee: u64) -> (Arc<RwLock<BankForks>>, Keypair) {
        let GenesisConfigInfo {
            mut genesis_config,
            mint_keypair,
            ..
        } = create_slow_genesis_config(u64::MAX);
        genesis_config.fee_rate_governor = FeeRateGovernor::new(fee, 0);

        let (_bank, bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        (bank_forks, mint_keypair)
    }

    #[test]
    fn test_calculate_max_age() {
        let current_slot = 100;
        let sanitized_epoch = 10;

        assert_eq!(
            calculate_max_age(sanitized_epoch, current_slot - 1, current_slot),
            MaxAge {
                sanitized_epoch,
                alt_invalidation_slot: current_slot - 1 + get_entries() as u64,
            }
        );
        assert_eq!(
            calculate_max_age(sanitized_epoch, u64::MAX, current_slot),
            MaxAge {
                sanitized_epoch,
                alt_invalidation_slot: current_slot + get_entries() as u64,
            }
        );
    }

    // Transactions from the TPU may be buffered past the working bank, so they keep their locks
    // until the floor is active on the root bank. Locks cover every resolved account key, including
    // a program reachable only through a lookup table.
    #[test_case(false, false, true; "root_inactive_keeps_locks")]
    #[test_case(false, true, true; "working_active_root_inactive_keeps_locks")]
    #[test_case(true, true, false; "root_active_drops_locks")]
    fn test_precheck_implicit_programdata_locks_follow_root_gate(
        root_active: bool,
        working_active: bool,
        expect_locks: bool,
    ) {
        use {
            solana_address_lookup_table_interface::{
                self as address_lookup_table,
                state::{AddressLookupTable, LookupTableMeta},
            },
            solana_leader_schedule::SlotLeader,
            solana_runtime_transaction::transaction_meta::TransactionMeta,
            std::borrow::Cow,
        };
        let set_floor = |bank: &mut Bank, active: bool| {
            let feature = agave_feature_set::loaderv3_programdata_size_floor::id();
            if active {
                bank.activate_feature(&feature);
            } else {
                bank.deactivate_feature(&feature);
            }
        };
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_slow_genesis_config(u64::MAX);
        let static_program = Pubkey::new_unique();
        let table_program = Pubkey::new_unique();
        let table_key = Pubkey::new_unique();
        let genesis_bank = Bank::new_for_tests(&genesis_config);
        let data = AddressLookupTable {
            meta: LookupTableMeta::default(),
            addresses: Cow::Owned(vec![table_program]),
        }
        .serialize_for_tests()
        .unwrap();
        let mut table_account =
            AccountSharedData::new(1, data.len(), &address_lookup_table::program::id());
        table_account.set_data_from_slice(&data);
        genesis_bank.store_account(&table_key, &table_account);
        let (genesis_bank, _bank_forks) = genesis_bank.wrap_with_bank_forks_for_tests();
        let mut root_bank = Bank::new_from_parent(genesis_bank, SlotLeader::new_unique(), 1);
        set_floor(&mut root_bank, root_active);
        let root_bank = Arc::new(root_bank);
        let mut working_bank =
            Bank::new_from_parent(root_bank.clone(), SlotLeader::new_unique(), 2);
        set_floor(&mut working_bank, working_active);

        let payer = mint_keypair.pubkey();
        let mut instruction = system_instruction::transfer(&payer, &Pubkey::new_unique(), 1);
        instruction.accounts.extend([
            AccountMeta::new_readonly(static_program, false),
            AccountMeta::new_readonly(table_program, false),
        ]);
        let message = v0::Message::try_compile(
            &payer,
            &[instruction],
            &[AddressLookupTableAccount {
                key: table_key,
                addresses: vec![table_program],
            }],
            root_bank.last_blockhash(),
        )
        .unwrap();
        assert!(!message.account_keys.contains(&table_program));
        let transaction =
            VersionedTransaction::try_new(VersionedMessage::V0(message), &[&mint_keypair]).unwrap();
        let bytes = BytesPacket::from_data(transaction)
            .unwrap()
            .buffer()
            .clone();

        let PrecheckedTransaction { state, .. } = CheckWork::new(bytes)
            .precheck(&root_bank, &working_bank, &HashSet::new())
            .unwrap();

        for program in [static_program, table_program] {
            let programdata = Pubkey::find_program_address(
                &[program.as_ref()],
                &solana_sdk_ids::bpf_loader_upgradeable::id(),
            )
            .0;
            assert_eq!(
                state
                    .transaction()
                    .implicit_read_locks()
                    .contains(&programdata),
                expect_locks,
            );
        }
    }

    fn assert_runtime_view(_: &RuntimeTransactionView) {}

    #[test]
    fn prechecked_transaction_owns_packet_bytes() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_slow_genesis_config(u64::MAX);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let transaction = transfer(
            &mint_keypair,
            &Pubkey::new_unique(),
            1,
            bank.last_blockhash(),
        );
        let packet = BytesPacket::from_data(transaction).unwrap();
        let bytes = packet.buffer().clone();
        let bytes_ptr = bytes.as_ptr();
        drop(packet);

        let PrecheckedTransaction {
            state,
            validated_nonce_address,
            check_bank_id,
            ..
        } = CheckWork::new(bytes)
            .precheck(&bank, &bank, &HashSet::new())
            .unwrap();

        assert_runtime_view(state.transaction());
        assert_eq!(state.transaction().data().as_ptr(), bytes_ptr);
        assert_eq!(state.transaction().get_durable_nonce(true), None);
        assert_eq!(validated_nonce_address, None);
        assert_eq!(state.nonce_address(), None);
        assert_eq!(check_bank_id, u64::from(bank.bank_id()));
    }

    #[test]
    fn test_precheck_drops_short_precompile_data() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_slow_genesis_config(u64::MAX);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);

        for program_id in [
            secp256k1_program::ID,
            ed25519_program::ID,
            secp256r1_program::ID,
        ] {
            let instruction = Instruction {
                program_id,
                accounts: vec![],
                data: vec![255],
            };
            let transaction = VersionedTransaction::try_new(
                VersionedMessage::Legacy(Message::new(
                    &[instruction],
                    Some(&mint_keypair.pubkey()),
                )),
                &[&mint_keypair],
            )
            .unwrap();
            let packet = BytesPacket::from_data(transaction).unwrap();

            assert!(matches!(
                CheckWork::new(packet.buffer().clone()).precheck(&bank, &bank, &HashSet::new()),
                Err(IngressCheckError::PacketHandling(
                    PacketHandlingError::Sanitization
                ))
            ));
        }
    }

    #[test_case(false, false; "before activation")]
    #[test_case(false, true; "activation not rooted")]
    #[test_case(true, true; "activation rooted")]
    fn test_implicit_locks_follow_root_for_production_and_bank_for_replay(
        root_active: bool,
        working_active: bool,
    ) {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_slow_genesis_config(u64::MAX);
        let feature = agave_feature_set::loaderv3_programdata_size_floor::id();
        let mut root = Bank::new_for_tests(&genesis_config);
        if !root_active {
            Arc::make_mut(&mut root.feature_set).deactivate(&feature);
        }
        let (root, _bank_forks) = root.wrap_with_bank_forks_for_tests();
        let mut working = Bank::new_from_parent(
            root.clone(),
            solana_leader_schedule::SlotLeader::new_unique(),
            1,
        );
        if working_active {
            Arc::make_mut(&mut working.feature_set).activate(&feature, 1);
        }
        let transaction = transfer(
            &mint_keypair,
            &Pubkey::new_unique(),
            1,
            working.last_blockhash(),
        );
        let bytes = BytesPacket::from_data(transaction)
            .unwrap()
            .buffer()
            .clone();
        let checked = CheckWork::new(bytes.clone())
            .precheck(&root, &working, &HashSet::new())
            .unwrap();
        assert_eq!(
            checked.state.transaction().implicit_read_locks().is_empty(),
            root_active
        );

        let replay = working
            .verify_transaction(
                UnsanitizedTransactionView::try_new_unsanitized(bytes).unwrap(),
                TransactionVerificationMode::FullVerification,
            )
            .unwrap();
        assert_eq!(replay.implicit_read_locks().is_empty(), working_active);
    }

    const TEST_CONTAINER_CAPACITY: usize = 100;

    fn setup_transaction_view_receive_and_buffer(
        receiver: Receiver<BankingPacketBatch>,
        bank_forks: Arc<RwLock<BankForks>>,
    ) -> (
        TransactionViewReceiveAndBuffer,
        TransactionViewStateContainer,
    ) {
        setup_transaction_view_receive_and_buffer_with_filter_keys(
            receiver,
            bank_forks,
            Arc::default(),
        )
    }

    fn setup_transaction_view_receive_and_buffer_with_filter_keys(
        receiver: Receiver<BankingPacketBatch>,
        bank_forks: Arc<RwLock<BankForks>>,
        filter_keys: Arc<HashSet<Pubkey>>,
    ) -> (
        TransactionViewReceiveAndBuffer,
        TransactionViewStateContainer,
    ) {
        let (check_work_sender, check_work_receiver) = bounded(10_000);
        let (check_result_sender, check_result_receiver) = bounded(10_000);
        let _check_worker_handles = spawn_check_workers(
            NonZeroUsize::new(1).unwrap(),
            check_work_receiver,
            check_result_sender,
            bank_forks.read().unwrap().sharable_banks(),
            SharedLeaderState::new(0, None, None),
            filter_keys,
        );
        let receive_and_buffer = TransactionViewReceiveAndBuffer::new(
            receiver,
            check_work_sender,
            check_result_receiver,
        );
        let container = TransactionViewStateContainer::with_capacity(TEST_CONTAINER_CAPACITY);
        (receive_and_buffer, container)
    }

    // verify container state makes sense:
    // 1. Number of transactions matches expectation
    // 2. All transactions IDs in priority queue exist in the map
    // 3. Nonce transactions have a matching nonces-in-use entry.
    #[track_caller]
    fn verify_container<Tx: TransactionWithMeta>(
        container: &mut impl StateContainer<Tx>,
        expected_length: usize,
    ) {
        let mut actual_length: usize = 0;
        while let Some(id) = container.pop() {
            if let Some(state) = container.get_mut_transaction_state(id.id) {
                if let Some(nonce) = state.nonce_address().cloned() {
                    assert_eq!(
                        id,
                        *container.get_nonce_transaction_priority_id(&nonce).unwrap()
                    );
                }
            } else {
                panic!(
                    "transaction in queue position {} with id {} must exist.",
                    actual_length, id.id
                );
            };
            actual_length += 1;
        }

        assert_eq!(actual_length, expected_length);
    }

    fn send_transactions(sender: &Sender<BankingPacketBatch>, transactions: &[Transaction]) {
        sender.send(to_banking_packet_batch(transactions)).unwrap();
    }

    fn num_check_results(stats: &ReceivingStats) -> usize {
        stats.num_dropped_without_parsing
            + stats.num_dropped_on_parsing_and_sanitization
            + stats.num_dropped_on_lock_validation
            + stats.num_dropped_on_compute_budget
            + stats.num_dropped_on_age
            + stats.num_dropped_on_already_processed
            + stats.num_dropped_on_fee_payer
            + stats.num_dropped_on_filter_key
            + stats.num_dropped_on_nonce_dedup
            + stats.num_buffered
    }

    fn receive(
        receive_and_buffer: &mut TransactionViewReceiveAndBuffer,
        container: &mut TransactionViewStateContainer,
    ) -> ReceivingStats {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stats = ReceivingStats::default();
        loop {
            stats.accumulate(
                receive_and_buffer.drain_check_results(container, &BufferedPacketsDecision::Hold),
            );
            stats.accumulate(
                receive_and_buffer
                    .receive_and_buffer_packets(container, &BufferedPacketsDecision::Hold)
                    .unwrap(),
            );

            if receive_and_buffer.receiver.is_empty()
                && num_check_results(&stats) == stats.num_received
            {
                return stats;
            }

            assert!(
                Instant::now() < deadline,
                "timed out waiting for check-worker results"
            );
            std::thread::yield_now();
        }
    }

    #[test]
    fn test_receive_and_buffer_disconnected_channel() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, _mint_keypair) = test_bank_forks();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks);

        drop(sender); // disconnect channel
        let r = receive_and_buffer
            .receive_and_buffer_packets(&mut container, &BufferedPacketsDecision::Hold);
        assert!(r.is_err());
    }

    #[test]
    fn full_check_queue_does_not_pop_ingress() {
        let (packet_sender, receiver) = bounded(1);
        packet_sender
            .send(to_single_banking_packet_batch(&Transaction::default()))
            .unwrap();
        let (work_sender, _work_receiver) = bounded(1);
        work_sender.send(CheckWork::new(Bytes::new())).unwrap();
        let (_result_sender, result_receiver) = bounded(1);
        let mut receive_and_buffer =
            TransactionViewReceiveAndBuffer::new(receiver, work_sender, result_receiver);
        let mut container = TransactionViewStateContainer::with_capacity(1);

        let stats = receive_and_buffer
            .receive_and_buffer_packets(&mut container, &BufferedPacketsDecision::Hold)
            .unwrap();

        assert_eq!(stats.num_received, 0);
        assert_eq!(receive_and_buffer.receiver.len(), 1);
    }

    #[test]
    fn partial_batch_tail_is_dropped_when_check_queue_fills() {
        let (packet_sender, receiver) = bounded(1);
        packet_sender
            .send(to_banking_packet_batch(&[
                Transaction::default(),
                Transaction::default(),
            ]))
            .unwrap();
        let (work_sender, work_receiver) = bounded(1);
        let (_result_sender, result_receiver) = bounded(1);
        let mut receive_and_buffer =
            TransactionViewReceiveAndBuffer::new(receiver, work_sender, result_receiver);
        let mut container = TransactionViewStateContainer::with_capacity(1);

        let first = receive_and_buffer
            .receive_and_buffer_packets(&mut container, &BufferedPacketsDecision::Hold)
            .unwrap();
        assert_eq!(first.num_received, 2);
        assert_eq!(first.num_dropped_on_check_work_queue_full, 1);
        assert_eq!(first.num_dropped_on_capacity, 0);
        assert!(receive_and_buffer.receiver.is_empty());
        assert_eq!(work_receiver.len(), 1);
    }

    #[test]
    fn test_receive_and_buffer_no_hold() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks.clone());

        let transaction = transfer(
            &mint_keypair,
            &Pubkey::new_unique(),
            1,
            bank_forks.read().unwrap().root_bank().last_blockhash(),
        );
        let packet_batch = to_single_banking_packet_batch(&transaction);
        sender.send(packet_batch).unwrap();

        let ReceivingStats {
            num_received,
            num_dropped_without_parsing,
            num_dropped_on_parsing_and_sanitization,
            num_dropped_on_lock_validation,
            num_dropped_on_compute_budget,
            num_dropped_on_age,
            num_dropped_on_already_processed,
            num_dropped_on_fee_payer,
            num_dropped_on_filter_key: _,
            num_dropped_on_check_work_queue_full: _,
            num_dropped_on_capacity,
            num_dropped_on_nonce_dedup,
            num_buffered,
            num_evicted_on_nonce_dedup,
            receive_time_us: _,
            buffer_time_us: _,
        } = receive_and_buffer
            .receive_and_buffer_packets(
                &mut container,
                &BufferedPacketsDecision::Forward, // no packets should be held
            )
            .unwrap();

        assert_eq!(num_received, 1);
        assert_eq!(num_dropped_without_parsing, 1);
        assert_eq!(num_dropped_on_parsing_and_sanitization, 0);
        assert_eq!(num_dropped_on_lock_validation, 0);
        assert_eq!(num_dropped_on_compute_budget, 0);
        assert_eq!(num_dropped_on_age, 0);
        assert_eq!(num_dropped_on_already_processed, 0);
        assert_eq!(num_dropped_on_fee_payer, 0);
        assert_eq!(num_dropped_on_capacity, 0);
        assert_eq!(num_dropped_on_nonce_dedup, 0);
        assert_eq!(num_buffered, 0);
        assert_eq!(num_evicted_on_nonce_dedup, 0);
        verify_container(&mut container, 0);
    }

    #[test]
    fn test_receive_and_buffer_discard() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks.clone());

        let transaction = transfer(
            &mint_keypair,
            &Pubkey::new_unique(),
            1,
            bank_forks.read().unwrap().root_bank().last_blockhash(),
        );
        let mut packet_batch = to_single_banking_packet_batch(&transaction);
        Arc::make_mut(&mut packet_batch)
            .first_mut()
            .unwrap()
            .meta_mut()
            .set_discard(true);
        sender.send(packet_batch).unwrap();

        let ReceivingStats {
            num_received,
            num_dropped_without_parsing,
            num_dropped_on_parsing_and_sanitization,
            num_dropped_on_lock_validation,
            num_dropped_on_compute_budget,
            num_dropped_on_age,
            num_dropped_on_already_processed,
            num_dropped_on_fee_payer,
            num_dropped_on_filter_key: _,
            num_dropped_on_check_work_queue_full: _,
            num_dropped_on_capacity,
            num_dropped_on_nonce_dedup,
            num_buffered,
            num_evicted_on_nonce_dedup,
            receive_time_us: _,
            buffer_time_us: _,
        } = receive(&mut receive_and_buffer, &mut container);

        assert_eq!(num_received, 0);
        assert_eq!(num_dropped_without_parsing, 0);
        assert_eq!(num_dropped_on_parsing_and_sanitization, 0);
        assert_eq!(num_dropped_on_lock_validation, 0);
        assert_eq!(num_dropped_on_compute_budget, 0);
        assert_eq!(num_dropped_on_age, 0);
        assert_eq!(num_dropped_on_already_processed, 0);
        assert_eq!(num_dropped_on_fee_payer, 0);
        assert_eq!(num_dropped_on_capacity, 0);
        assert_eq!(num_dropped_on_nonce_dedup, 0);
        assert_eq!(num_buffered, 0);
        assert_eq!(num_evicted_on_nonce_dedup, 0);

        verify_container(&mut container, 0);
    }

    #[test]
    fn test_receive_and_buffer_invalid_transaction_format() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, _mint_keypair) = test_bank_forks();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks);

        let packet_batch = Arc::new(PacketBatch::from(vec![BytesPacket::new(
            vec![1u8; PACKET_DATA_SIZE].into(),
            Meta::default(),
        )]));
        sender.send(packet_batch).unwrap();

        let ReceivingStats {
            num_received,
            num_dropped_without_parsing,
            num_dropped_on_parsing_and_sanitization,
            num_dropped_on_lock_validation,
            num_dropped_on_compute_budget,
            num_dropped_on_age,
            num_dropped_on_already_processed,
            num_dropped_on_fee_payer,
            num_dropped_on_filter_key: _,
            num_dropped_on_check_work_queue_full: _,
            num_dropped_on_capacity,
            num_dropped_on_nonce_dedup,
            num_buffered,
            num_evicted_on_nonce_dedup,
            receive_time_us: _,
            buffer_time_us: _,
        } = receive(&mut receive_and_buffer, &mut container);

        assert_eq!(num_received, 1);
        assert_eq!(num_dropped_without_parsing, 0);
        assert_eq!(num_dropped_on_parsing_and_sanitization, 1);
        assert_eq!(num_dropped_on_lock_validation, 0);
        assert_eq!(num_dropped_on_compute_budget, 0);
        assert_eq!(num_dropped_on_age, 0);
        assert_eq!(num_dropped_on_already_processed, 0);
        assert_eq!(num_dropped_on_fee_payer, 0);
        assert_eq!(num_dropped_on_capacity, 0);
        assert_eq!(num_dropped_on_nonce_dedup, 0);
        assert_eq!(num_buffered, 0);
        assert_eq!(num_evicted_on_nonce_dedup, 0);

        verify_container(&mut container, 0);
    }

    #[test]
    fn test_receive_and_buffer_invalid_blockhash() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks);

        let transaction = transfer(&mint_keypair, &Pubkey::new_unique(), 1, Hash::new_unique());
        let packet_batch = to_single_banking_packet_batch(&transaction);
        sender.send(packet_batch).unwrap();

        let ReceivingStats {
            num_received,
            num_dropped_without_parsing,
            num_dropped_on_parsing_and_sanitization,
            num_dropped_on_lock_validation,
            num_dropped_on_compute_budget,
            num_dropped_on_age,
            num_dropped_on_already_processed,
            num_dropped_on_fee_payer,
            num_dropped_on_filter_key: _,
            num_dropped_on_check_work_queue_full: _,
            num_dropped_on_capacity,
            num_dropped_on_nonce_dedup,
            num_buffered,
            num_evicted_on_nonce_dedup,
            receive_time_us: _,
            buffer_time_us: _,
        } = receive(&mut receive_and_buffer, &mut container);

        assert_eq!(num_received, 1);
        assert_eq!(num_dropped_without_parsing, 0);
        assert_eq!(num_dropped_on_parsing_and_sanitization, 0);
        assert_eq!(num_dropped_on_lock_validation, 0);
        assert_eq!(num_dropped_on_compute_budget, 0);
        assert_eq!(num_dropped_on_age, 1);
        assert_eq!(num_dropped_on_already_processed, 0);
        assert_eq!(num_dropped_on_fee_payer, 0);
        assert_eq!(num_dropped_on_capacity, 0);
        assert_eq!(num_dropped_on_nonce_dedup, 0);
        assert_eq!(num_buffered, 0);
        assert_eq!(num_evicted_on_nonce_dedup, 0);

        verify_container(&mut container, 0);
    }

    #[test]
    fn test_receive_and_buffer_simple_transfer_unfunded_fee_payer() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, _mint_keypair) = test_bank_forks();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks.clone());

        let transaction = transfer(
            &Keypair::new(),
            &Pubkey::new_unique(),
            1,
            bank_forks.read().unwrap().root_bank().last_blockhash(),
        );
        let packet_batch = to_single_banking_packet_batch(&transaction);
        sender.send(packet_batch).unwrap();

        let ReceivingStats {
            num_received,
            num_dropped_without_parsing,
            num_dropped_on_parsing_and_sanitization,
            num_dropped_on_lock_validation,
            num_dropped_on_compute_budget,
            num_dropped_on_age,
            num_dropped_on_already_processed,
            num_dropped_on_fee_payer,
            num_dropped_on_filter_key: _,
            num_dropped_on_check_work_queue_full: _,
            num_dropped_on_capacity,
            num_dropped_on_nonce_dedup,
            num_buffered,
            num_evicted_on_nonce_dedup,
            receive_time_us: _,
            buffer_time_us: _,
        } = receive(&mut receive_and_buffer, &mut container);

        assert_eq!(num_received, 1);
        assert_eq!(num_dropped_without_parsing, 0);
        assert_eq!(num_dropped_on_parsing_and_sanitization, 0);
        assert_eq!(num_dropped_on_lock_validation, 0);
        assert_eq!(num_dropped_on_compute_budget, 0);
        assert_eq!(num_dropped_on_age, 0);
        assert_eq!(num_dropped_on_already_processed, 0);
        assert_eq!(num_dropped_on_fee_payer, 1);
        assert_eq!(num_dropped_on_capacity, 0);
        assert_eq!(num_dropped_on_nonce_dedup, 0);
        assert_eq!(num_buffered, 0);
        assert_eq!(num_evicted_on_nonce_dedup, 0);

        verify_container(&mut container, 0);
    }

    #[test]
    fn test_receive_and_buffer_failed_alt_resolve() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks.clone());

        let to_pubkey = Pubkey::new_unique();
        let transaction = VersionedTransaction::try_new(
            VersionedMessage::V0(
                v0::Message::try_compile(
                    &mint_keypair.pubkey(),
                    &[system_instruction::transfer(
                        &mint_keypair.pubkey(),
                        &to_pubkey,
                        1,
                    )],
                    &[AddressLookupTableAccount {
                        key: Pubkey::new_unique(), // will fail if using **bank** to lookup
                        addresses: vec![to_pubkey],
                    }],
                    bank_forks.read().unwrap().root_bank().last_blockhash(),
                )
                .unwrap(),
            ),
            &[&mint_keypair],
        )
        .unwrap();
        let packet_batch = to_single_banking_packet_batch(&transaction);
        sender.send(packet_batch).unwrap();

        let ReceivingStats {
            num_received,
            num_dropped_without_parsing,
            num_dropped_on_parsing_and_sanitization,
            num_dropped_on_lock_validation,
            num_dropped_on_compute_budget,
            num_dropped_on_age,
            num_dropped_on_already_processed,
            num_dropped_on_fee_payer,
            num_dropped_on_filter_key: _,
            num_dropped_on_check_work_queue_full: _,
            num_dropped_on_capacity,
            num_dropped_on_nonce_dedup,
            num_buffered,
            num_evicted_on_nonce_dedup,
            receive_time_us: _,
            buffer_time_us: _,
        } = receive(&mut receive_and_buffer, &mut container);

        assert_eq!(num_received, 1);
        assert_eq!(num_dropped_without_parsing, 0);
        assert_eq!(num_dropped_on_parsing_and_sanitization, 1);
        assert_eq!(num_dropped_on_lock_validation, 0);
        assert_eq!(num_dropped_on_compute_budget, 0);
        assert_eq!(num_dropped_on_age, 0);
        assert_eq!(num_dropped_on_already_processed, 0);
        assert_eq!(num_dropped_on_fee_payer, 0);
        assert_eq!(num_dropped_on_capacity, 0);
        assert_eq!(num_dropped_on_nonce_dedup, 0);
        assert_eq!(num_buffered, 0);
        assert_eq!(num_evicted_on_nonce_dedup, 0);

        verify_container(&mut container, 0);
    }

    #[test]
    fn test_receive_and_buffer_simple_transfer() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks.clone());

        let transaction = transfer(
            &mint_keypair,
            &Pubkey::new_unique(),
            1,
            bank_forks.read().unwrap().root_bank().last_blockhash(),
        );
        let packet_batch = to_single_banking_packet_batch(&transaction);
        sender.send(packet_batch).unwrap();

        let ReceivingStats {
            num_received,
            num_dropped_without_parsing,
            num_dropped_on_parsing_and_sanitization,
            num_dropped_on_lock_validation,
            num_dropped_on_compute_budget,
            num_dropped_on_age,
            num_dropped_on_already_processed,
            num_dropped_on_fee_payer,
            num_dropped_on_filter_key: _,
            num_dropped_on_check_work_queue_full: _,
            num_dropped_on_capacity,
            num_dropped_on_nonce_dedup,
            num_buffered,
            num_evicted_on_nonce_dedup,
            receive_time_us: _,
            buffer_time_us: _,
        } = receive(&mut receive_and_buffer, &mut container);

        assert_eq!(num_received, 1);
        assert_eq!(num_dropped_without_parsing, 0);
        assert_eq!(num_dropped_on_parsing_and_sanitization, 0);
        assert_eq!(num_dropped_on_lock_validation, 0);
        assert_eq!(num_dropped_on_compute_budget, 0);
        assert_eq!(num_dropped_on_age, 0);
        assert_eq!(num_dropped_on_already_processed, 0);
        assert_eq!(num_dropped_on_fee_payer, 0);
        assert_eq!(num_dropped_on_capacity, 0);
        assert_eq!(num_dropped_on_nonce_dedup, 0);
        assert_eq!(num_buffered, 1);
        assert_eq!(num_evicted_on_nonce_dedup, 0);

        verify_container(&mut container, 1);
    }

    #[test]
    fn test_receive_and_buffer_bytes_batch() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks.clone());

        let transaction = transfer(
            &mint_keypair,
            &Pubkey::new_unique(),
            1,
            bank_forks.read().unwrap().root_bank().last_blockhash(),
        );
        let packet = BytesPacket::from_data(transaction).unwrap();
        sender
            .send(Arc::new(PacketBatch::from(vec![packet])))
            .unwrap();

        let stats = receive(&mut receive_and_buffer, &mut container);
        assert_eq!(stats.num_received, 1);
        assert_eq!(stats.num_buffered, 1);
        verify_container(&mut container, 1);
    }

    #[test]
    fn test_receive_and_buffer_buffers_already_processed() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks.clone());

        let bank = bank_forks.read().unwrap().root_bank();
        let transaction = transfer(
            &mint_keypair,
            &Pubkey::new_unique(),
            1,
            bank.last_blockhash(),
        );
        bank.process_transaction(&transaction).unwrap();
        drop(bank);

        let packet_batch = to_single_banking_packet_batch(&transaction);
        sender.send(packet_batch).unwrap();

        let stats = receive(&mut receive_and_buffer, &mut container);

        assert_eq!(stats.num_received, 1);
        assert_eq!(stats.num_dropped_on_age, 0);
        assert_eq!(stats.num_dropped_on_already_processed, 0);
        assert_eq!(stats.num_buffered, 1);
        verify_container(&mut container, 1);
    }

    #[test]
    fn test_receive_and_buffer_filters_fee_payer() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer_with_filter_keys(
                receiver,
                bank_forks.clone(),
                Arc::new(HashSet::from([mint_keypair.pubkey()])),
            );

        let transaction = transfer(
            &mint_keypair,
            &Pubkey::new_unique(),
            1,
            bank_forks.read().unwrap().root_bank().last_blockhash(),
        );
        let packet_batch = to_single_banking_packet_batch(&transaction);
        sender.send(packet_batch).unwrap();

        let stats = receive(&mut receive_and_buffer, &mut container);

        assert_eq!(stats.num_received, 1);
        assert_eq!(stats.num_dropped_on_filter_key, 1);
        assert_eq!(stats.num_buffered, 0);
        verify_container(&mut container, 0);
    }

    #[test]
    fn test_receive_and_buffer_filters_account_key() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks();
        let filtered_key = Pubkey::new_unique();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer_with_filter_keys(
                receiver,
                bank_forks.clone(),
                Arc::new(HashSet::from([filtered_key])),
            );

        let transaction = transfer(
            &mint_keypair,
            &filtered_key,
            1,
            bank_forks.read().unwrap().root_bank().last_blockhash(),
        );
        let packet_batch = to_single_banking_packet_batch(&transaction);
        sender.send(packet_batch).unwrap();

        let stats = receive(&mut receive_and_buffer, &mut container);

        assert_eq!(stats.num_received, 1);
        assert_eq!(stats.num_dropped_on_filter_key, 1);
        assert_eq!(stats.num_buffered, 0);
        verify_container(&mut container, 0);
    }

    #[test]
    fn test_receive_and_buffer_does_not_filter_unmatched_keys() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer_with_filter_keys(
                receiver,
                bank_forks.clone(),
                Arc::new(HashSet::from([Pubkey::new_unique()])),
            );

        let transaction = transfer(
            &mint_keypair,
            &Pubkey::new_unique(),
            1,
            bank_forks.read().unwrap().root_bank().last_blockhash(),
        );
        let packet_batch = to_single_banking_packet_batch(&transaction);
        sender.send(packet_batch).unwrap();

        let stats = receive(&mut receive_and_buffer, &mut container);

        assert_eq!(stats.num_received, 1);
        assert_eq!(stats.num_dropped_on_filter_key, 0);
        assert_eq!(stats.num_buffered, 1);
        verify_container(&mut container, 1);
    }

    #[test]
    fn test_receive_and_buffer_overfull() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks.clone());

        let num_transactions = 3 * TEST_CONTAINER_CAPACITY;
        let transactions = Vec::from_iter((0..num_transactions).map(|_| {
            transfer(
                &mint_keypair,
                &Pubkey::new_unique(),
                1,
                bank_forks.read().unwrap().root_bank().last_blockhash(),
            )
        }));

        let packet_batch = to_banking_packet_batch(&transactions);
        sender.send(packet_batch).unwrap();

        let ReceivingStats {
            num_received,
            num_dropped_without_parsing,
            num_dropped_on_parsing_and_sanitization,
            num_dropped_on_lock_validation,
            num_dropped_on_compute_budget,
            num_dropped_on_age,
            num_dropped_on_already_processed,
            num_dropped_on_fee_payer,
            num_dropped_on_filter_key: _,
            num_dropped_on_check_work_queue_full: _,
            num_dropped_on_capacity,
            num_dropped_on_nonce_dedup,
            num_buffered,
            num_evicted_on_nonce_dedup,
            receive_time_us: _,
            buffer_time_us: _,
        } = receive(&mut receive_and_buffer, &mut container);

        assert_eq!(num_received, num_transactions);
        assert_eq!(num_dropped_without_parsing, 0);
        assert_eq!(num_dropped_on_parsing_and_sanitization, 0);
        assert_eq!(num_dropped_on_lock_validation, 0);
        assert_eq!(num_dropped_on_compute_budget, 0);
        assert_eq!(num_dropped_on_age, 0);
        assert_eq!(num_dropped_on_already_processed, 0);
        assert_eq!(num_dropped_on_fee_payer, 0);
        assert!(num_dropped_on_capacity > 0);
        assert_eq!(num_dropped_on_nonce_dedup, 0);
        assert_eq!(num_buffered, num_transactions);
        assert_eq!(num_evicted_on_nonce_dedup, 0);

        verify_container(&mut container, TEST_CONTAINER_CAPACITY);
    }

    #[test]
    fn test_receive_and_buffer_too_many_keys() {
        fn create_tx_with_n_keys(payer: &Keypair, n: usize) -> VersionedTransaction {
            let alt_keys = (0..n - 2).map(|_| Pubkey::new_unique()).collect::<Vec<_>>();
            VersionedTransaction::try_new(
                VersionedMessage::V0(
                    v0::Message::try_compile(
                        &payer.pubkey(),
                        &[Instruction::new_with_bytes(
                            Pubkey::new_unique(),
                            &[],
                            alt_keys
                                .iter()
                                .map(|k| AccountMeta::new(*k, false))
                                .collect::<Vec<_>>(),
                        )],
                        &[AddressLookupTableAccount {
                            key: Pubkey::new_unique(),
                            addresses: alt_keys,
                        }],
                        Hash::new_unique(),
                    )
                    .unwrap(),
                ),
                &[payer],
            )
            .unwrap()
        }

        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks.clone());

        let transaction_account_lock_limit = bank_forks
            .read()
            .unwrap()
            .root_bank()
            .get_transaction_account_lock_limits()
            .v0;

        // ALTs do not actually exist in the bank for this transaction - sanitization would cause failure if
        // lock validation was not done first.
        let bad_tx = create_tx_with_n_keys(&mint_keypair, transaction_account_lock_limit + 1);
        let transactions = [bad_tx];

        let packet_batch = to_banking_packet_batch(&transactions);
        sender.send(packet_batch).unwrap();

        let ReceivingStats {
            num_received,
            num_dropped_without_parsing,
            num_dropped_on_parsing_and_sanitization,
            num_dropped_on_lock_validation,
            num_dropped_on_compute_budget,
            num_dropped_on_age,
            num_dropped_on_already_processed,
            num_dropped_on_fee_payer,
            num_dropped_on_filter_key: _,
            num_dropped_on_check_work_queue_full: _,
            num_dropped_on_capacity,
            num_dropped_on_nonce_dedup,
            num_buffered,
            num_evicted_on_nonce_dedup,
            receive_time_us: _,
            buffer_time_us: _,
        } = receive(&mut receive_and_buffer, &mut container);

        assert_eq!(num_received, 1);
        assert_eq!(num_dropped_without_parsing, 0);
        assert_eq!(num_dropped_on_parsing_and_sanitization, 0);
        assert_eq!(num_dropped_on_lock_validation, 1);
        assert_eq!(num_dropped_on_compute_budget, 0);
        assert_eq!(num_dropped_on_age, 0);
        assert_eq!(num_dropped_on_already_processed, 0);
        assert_eq!(num_dropped_on_fee_payer, 0);
        assert_eq!(num_dropped_on_capacity, 0);
        assert_eq!(num_dropped_on_nonce_dedup, 0);
        assert_eq!(num_buffered, 0);
        assert_eq!(num_evicted_on_nonce_dedup, 0);

        verify_container(&mut container, 0);
    }

    const LOW_FEE: u64 = 1;
    const HIGH_FEE: u64 = 1_000_000;

    #[test]
    fn successor_nonce_fails_receipt_bank_and_passes_next_child_without_mutating_it() {
        let (forks, mint) = test_bank_forks_with_fee();
        let root = forks.read().unwrap().root_bank();
        let (nonce, original) = create_nonce_identity(&forks, &mint.pubkey());
        let leader = Arc::new(Bank::new_from_parent(root.clone(), *root.leader(), 1));
        let successor = *DurableNonce::from_blockhash(&leader.last_blockhash()).as_hash();
        let advance = create_nonce_transaction(&mint, &nonce, 0, original);
        leader.process_transaction(&advance).unwrap();
        let tx = create_nonce_transaction(&mint, &nonce, 2_000_000_000, successor);
        let bytes = Bytes::from(wincode::serialize(&tx).unwrap());
        let work = CheckWork::new(bytes.clone());
        assert!(matches!(
            work.precheck(&root, &leader, &HashSet::new()),
            Err(IngressCheckError::Transaction(
                TransactionError::BlockhashNotFound
            ))
        ));

        leader.fill_bank_with_ticks_for_tests();
        let child = Arc::new(Bank::new_from_parent(leader, *root.leader(), 2));
        let original_balance = child.get_balance(&mint.pubkey());
        let checked = precheck_transaction(bytes, &root, &child, &HashSet::new()).unwrap();
        assert_eq!(checked.validated_nonce_address, Some(nonce));
        assert_eq!(child.get_balance(&mint.pubkey()), original_balance);
    }

    // sets up a nonce account in the bank for a true nonce transaction
    fn create_nonce_identity(
        bank_forks: &RwLock<BankForks>,
        nonce_authority: &Pubkey,
    ) -> (Pubkey, Hash) {
        let nonce_pubkey = Pubkey::new_unique();
        let bank = bank_forks.read().unwrap().root_bank();
        let nonce_data = nonce::state::Data::new(
            *nonce_authority,
            DurableNonce::from_blockhash(&Hash::new_unique()),
            5_000,
        );
        let nonce_account = AccountSharedData::new_data(
            bank.get_minimum_balance_for_rent_exemption(nonce::state::State::size()),
            &nonce::versions::Versions::new(nonce::state::State::Initialized(nonce_data.clone())),
            &system_program::id(),
        )
        .unwrap();
        bank.store_account(&nonce_pubkey, &nonce_account);
        (nonce_pubkey, nonce_data.blockhash())
    }

    // build a nonce-like transaction, which may be nonce- or blockhash-based, depending
    // on the value of `lifetime`
    fn create_nonce_transaction(
        fee_payer: &Keypair,
        nonce_pubkey: &Pubkey,
        compute_unit_price: u64,
        lifetime: Hash,
    ) -> Transaction {
        let ixs = [
            system_instruction::advance_nonce_account(nonce_pubkey, &fee_payer.pubkey()),
            ComputeBudgetInstruction::set_compute_unit_price(compute_unit_price),
            system_instruction::transfer(&fee_payer.pubkey(), &Pubkey::new_unique(), 1),
        ];
        let message = Message::new(&ixs, Some(&fee_payer.pubkey()));
        Transaction::new(&[fee_payer], message, lifetime)
    }

    // adding nonce transactions works normally. different nonces dont conflict,
    // removing a nonce transaction removes its nonces-in-use entry
    #[test]
    fn test_receive_and_buffer_nonce_tracked() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks_with_fee();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks.clone());
        let (nonce_pubkey1, durable1) = create_nonce_identity(&bank_forks, &mint_keypair.pubkey());
        let (nonce_pubkey2, durable2) = create_nonce_identity(&bank_forks, &mint_keypair.pubkey());

        send_transactions(
            &sender,
            &[
                create_nonce_transaction(&mint_keypair, &nonce_pubkey1, LOW_FEE, durable1),
                create_nonce_transaction(&mint_keypair, &nonce_pubkey2, HIGH_FEE, durable2),
            ],
        );

        let stats = receive(&mut receive_and_buffer, &mut container);
        assert_eq!(stats.num_buffered, 2);
        assert_eq!(stats.num_dropped_on_nonce_dedup, 0);
        assert_eq!(stats.num_evicted_on_nonce_dedup, 0);

        let nonce_entry1 = *container
            .get_nonce_transaction_priority_id(&nonce_pubkey1)
            .unwrap();
        let nonce_entry2 = *container
            .get_nonce_transaction_priority_id(&nonce_pubkey2)
            .unwrap();

        assert!(container.is_queued(&nonce_entry1));
        assert!(container.is_queued(&nonce_entry2));

        container.remove_by_id(nonce_entry1.id);
        assert!(!container.is_queued(&nonce_entry1));
        assert!(container.is_queued(&nonce_entry2));
        assert!(
            container
                .get_nonce_transaction_priority_id(&nonce_pubkey1)
                .is_none()
        );

        container.remove_by_id(nonce_entry2.id);
        assert!(!container.is_queued(&nonce_entry1));
        assert!(!container.is_queued(&nonce_entry2));
        assert!(
            container
                .get_nonce_transaction_priority_id(&nonce_pubkey2)
                .is_none()
        );

        verify_container(&mut container, 0);
    }

    // a higher priority incoming nonce transaction evicts the existing transaction,
    // a lower or equal priority incoming nonce transaction is dropped
    #[test_case(HIGH_FEE, LOW_FEE; "hilo_drop")]
    #[test_case(HIGH_FEE, HIGH_FEE; "hihi_drop")]
    #[test_case(LOW_FEE, HIGH_FEE; "lohi_evict")]
    fn test_receive_and_buffer_nonce_dedup_drop_evict(old_fee: u64, new_fee: u64) {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks_with_fee();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks.clone());
        let (nonce_pubkey, durable) = create_nonce_identity(&bank_forks, &mint_keypair.pubkey());
        let new_has_priority = new_fee > old_fee;

        send_transactions(
            &sender,
            &[create_nonce_transaction(
                &mint_keypair,
                &nonce_pubkey,
                old_fee,
                durable,
            )],
        );
        assert_eq!(
            receive(&mut receive_and_buffer, &mut container).num_buffered,
            1
        );
        let prior_nonce_entry = *container
            .get_nonce_transaction_priority_id(&nonce_pubkey)
            .unwrap();

        send_transactions(
            &sender,
            &[create_nonce_transaction(
                &mint_keypair,
                &nonce_pubkey,
                new_fee,
                durable,
            )],
        );

        let stats = receive(&mut receive_and_buffer, &mut container);
        let current_nonce_entry = *container
            .get_nonce_transaction_priority_id(&nonce_pubkey)
            .unwrap();

        if new_has_priority {
            assert_eq!(stats.num_dropped_on_nonce_dedup, 0);
            assert_eq!(stats.num_evicted_on_nonce_dedup, 1);
            assert_eq!(stats.num_buffered, 1);

            assert_ne!(prior_nonce_entry, current_nonce_entry);
            assert!(current_nonce_entry.priority > prior_nonce_entry.priority);
            assert!(
                container
                    .get_mut_transaction_state(prior_nonce_entry.id)
                    .is_none()
            );
        } else {
            assert_eq!(stats.num_dropped_on_nonce_dedup, 1);
            assert_eq!(stats.num_evicted_on_nonce_dedup, 0);
            assert_eq!(stats.num_buffered, 0);
            assert_eq!(prior_nonce_entry, current_nonce_entry);
        }

        assert!(container.is_queued(&current_nonce_entry));

        verify_container(&mut container, 1);
    }

    // Workers validate the blockhash/nonce before scheduler-side nonce deduplication.
    #[test]
    fn test_receive_and_buffer_bank_validation_precedes_nonce_dedup() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks_with_fee();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks.clone());
        let (nonce_pubkey, durable) = create_nonce_identity(&bank_forks, &mint_keypair.pubkey());

        send_transactions(
            &sender,
            &[create_nonce_transaction(
                &mint_keypair,
                &nonce_pubkey,
                HIGH_FEE,
                durable,
            )],
        );
        assert_eq!(
            receive(&mut receive_and_buffer, &mut container).num_buffered,
            1
        );

        send_transactions(
            &sender,
            &[create_nonce_transaction(
                &mint_keypair,
                &nonce_pubkey,
                LOW_FEE,
                Hash::new_unique(),
            )],
        );
        let stats = receive(&mut receive_and_buffer, &mut container);

        assert_eq!(stats.num_dropped_on_nonce_dedup, 0);
        assert_eq!(stats.num_dropped_on_age, 1);
        assert_eq!(stats.num_dropped_on_fee_payer, 0);
        assert_eq!(stats.num_buffered, 0);
        verify_container(&mut container, 1);
    }

    // a scheduled or held nonce transaction is never evicted regardless of priority
    #[test_case(false; "held")]
    #[test_case(true; "scheduled")]
    fn test_receive_and_buffer_nonce_dedup_preserves_in_flight(is_scheduled: bool) {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks_with_fee();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks.clone());
        let (nonce_pubkey, durable) = create_nonce_identity(&bank_forks, &mint_keypair.pubkey());

        send_transactions(
            &sender,
            &[create_nonce_transaction(
                &mint_keypair,
                &nonce_pubkey,
                LOW_FEE,
                durable,
            )],
        );
        assert_eq!(
            receive(&mut receive_and_buffer, &mut container).num_buffered,
            1
        );

        let queue_entry = container.pop().unwrap();
        if is_scheduled {
            container
                .get_mut_transaction_state(queue_entry.id)
                .unwrap()
                .take_transaction_for_scheduling();
        } else {
            container.hold_transaction(queue_entry);
        }

        send_transactions(
            &sender,
            &[create_nonce_transaction(
                &mint_keypair,
                &nonce_pubkey,
                HIGH_FEE,
                durable,
            )],
        );
        let stats = receive(&mut receive_and_buffer, &mut container);
        assert_eq!(stats.num_dropped_on_nonce_dedup, 1);
        assert_eq!(stats.num_evicted_on_nonce_dedup, 0);
        assert_eq!(stats.num_buffered, 0);

        let nonce_entry = *container
            .get_nonce_transaction_priority_id(&nonce_pubkey)
            .unwrap();
        assert_eq!(queue_entry, nonce_entry);
        assert!(
            container
                .get_mut_transaction_state(nonce_entry.id)
                .is_some()
        );
    }

    // a higher priority nonce transaction that fails validation does not evict the existing one,
    // and does not affect its nonces-in-use entry
    #[test]
    fn test_receive_and_buffer_nonce_dedup_validation_failure() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks_with_fee();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks.clone());
        let (nonce_pubkey, durable) = create_nonce_identity(&bank_forks, &mint_keypair.pubkey());

        send_transactions(
            &sender,
            &[create_nonce_transaction(
                &mint_keypair,
                &nonce_pubkey,
                LOW_FEE,
                durable,
            )],
        );
        assert_eq!(
            receive(&mut receive_and_buffer, &mut container).num_buffered,
            1
        );
        let prior_nonce_entry = *container
            .get_nonce_transaction_priority_id(&nonce_pubkey)
            .unwrap();

        // bad blockhash
        send_transactions(
            &sender,
            &[create_nonce_transaction(
                &mint_keypair,
                &nonce_pubkey,
                HIGH_FEE,
                Hash::new_unique(),
            )],
        );
        let stats = receive(&mut receive_and_buffer, &mut container);
        assert_eq!(stats.num_dropped_on_age, 1);
        assert_eq!(stats.num_evicted_on_nonce_dedup, 0);
        assert_eq!(stats.num_dropped_on_nonce_dedup, 0);
        assert_eq!(stats.num_buffered, 0);

        let current_nonce_entry = *container
            .get_nonce_transaction_priority_id(&nonce_pubkey)
            .unwrap();
        assert_eq!(prior_nonce_entry, current_nonce_entry);
        assert!(container.is_queued(&current_nonce_entry));

        // bad authority
        let bad_authority = Keypair::new();
        let message = Message::new(
            &[
                system_instruction::advance_nonce_account(&nonce_pubkey, &bad_authority.pubkey()),
                ComputeBudgetInstruction::set_compute_unit_price(HIGH_FEE),
                system_instruction::transfer(&mint_keypair.pubkey(), &Pubkey::new_unique(), 1),
            ],
            Some(&mint_keypair.pubkey()),
        );
        let transaction = Transaction::new(&[&mint_keypair, &bad_authority], message, durable);
        send_transactions(&sender, &[transaction]);
        let stats = receive(&mut receive_and_buffer, &mut container);
        assert_eq!(stats.num_dropped_on_age, 1);
        assert_eq!(stats.num_evicted_on_nonce_dedup, 0);
        assert_eq!(stats.num_dropped_on_nonce_dedup, 0);
        assert_eq!(stats.num_buffered, 0);

        let current_nonce_entry = *container
            .get_nonce_transaction_priority_id(&nonce_pubkey)
            .unwrap();
        assert_eq!(prior_nonce_entry, current_nonce_entry);
        assert!(container.is_queued(&current_nonce_entry));

        // bad feepayer
        let bad_payer = Keypair::new();
        let message = Message::new(
            &[
                system_instruction::advance_nonce_account(&nonce_pubkey, &mint_keypair.pubkey()),
                ComputeBudgetInstruction::set_compute_unit_price(HIGH_FEE),
                system_instruction::transfer(&mint_keypair.pubkey(), &Pubkey::new_unique(), 1),
            ],
            Some(&bad_payer.pubkey()),
        );
        let transaction = Transaction::new(&[&bad_payer, &mint_keypair], message, durable);
        send_transactions(&sender, &[transaction]);
        let stats = receive(&mut receive_and_buffer, &mut container);
        assert_eq!(stats.num_dropped_on_fee_payer, 1);
        assert_eq!(stats.num_evicted_on_nonce_dedup, 0);
        assert_eq!(stats.num_dropped_on_nonce_dedup, 0);
        assert_eq!(stats.num_buffered, 0);

        let current_nonce_entry = *container
            .get_nonce_transaction_priority_id(&nonce_pubkey)
            .unwrap();
        assert_eq!(prior_nonce_entry, current_nonce_entry);
        assert!(container.is_queued(&current_nonce_entry));

        verify_container(&mut container, 1);
    }

    // when a nonce transaction is bumped for capacity, its nonce map entry is cleared
    #[test]
    fn test_receive_and_buffer_nonce_capacity_eviction() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks_with_fee();
        let (mut receive_and_buffer, _container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks.clone());
        let mut container = TransactionViewStateContainer::with_capacity(1);
        let (nonce_pubkey, durable) = create_nonce_identity(&bank_forks, &mint_keypair.pubkey());

        send_transactions(
            &sender,
            &[create_nonce_transaction(
                &mint_keypair,
                &nonce_pubkey,
                0,
                durable,
            )],
        );
        assert_eq!(
            receive(&mut receive_and_buffer, &mut container).num_buffered,
            1
        );

        let nonce_entry = container
            .get_nonce_transaction_priority_id(&nonce_pubkey)
            .cloned()
            .unwrap();

        // the previous txn is 0 priority, so this evicts it, even with 0 priority
        let transaction = transfer(
            &mint_keypair,
            &Pubkey::new_unique(),
            1,
            bank_forks.read().unwrap().root_bank().last_blockhash(),
        );

        send_transactions(&sender, &[transaction]);
        let stats = receive(&mut receive_and_buffer, &mut container);
        assert_eq!(stats.num_buffered, 1);
        assert_eq!(stats.num_dropped_on_capacity, 1);
        assert_eq!(stats.num_evicted_on_nonce_dedup, 0);

        assert!(
            container
                .get_nonce_transaction_priority_id(&nonce_pubkey)
                .is_none()
        );
        assert!(!container.is_queued(&nonce_entry));

        verify_container(&mut container, 1);
    }

    // nonce-like blockhash transactions are queued but not tracked
    #[test]
    fn test_receive_and_buffer_pseudo_nonce_untracked() {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks_with_fee();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks.clone());
        let (nonce_pubkey, durable) = create_nonce_identity(&bank_forks, &mint_keypair.pubkey());
        let blockhash = bank_forks.read().unwrap().root_bank().last_blockhash();

        send_transactions(
            &sender,
            &[create_nonce_transaction(
                &mint_keypair,
                &nonce_pubkey,
                HIGH_FEE,
                blockhash,
            )],
        );
        assert_eq!(
            receive(&mut receive_and_buffer, &mut container).num_buffered,
            1
        );
        assert!(
            container
                .get_nonce_transaction_priority_id(&nonce_pubkey)
                .is_none()
        );

        // a real nonce for the same account is still admitted and tracked
        send_transactions(
            &sender,
            &[create_nonce_transaction(
                &mint_keypair,
                &nonce_pubkey,
                LOW_FEE,
                durable,
            )],
        );
        let stats = receive(&mut receive_and_buffer, &mut container);
        assert_eq!(stats.num_buffered, 1);
        assert_eq!(stats.num_evicted_on_nonce_dedup, 0);
        assert!(
            container
                .get_nonce_transaction_priority_id(&nonce_pubkey)
                .is_some()
        );

        verify_container(&mut container, 2);
    }

    // nonce-like blockhash transactions never evict real nonce transactions
    #[test_case(LOW_FEE, HIGH_FEE; "lohi_coexist")]
    #[test_case(HIGH_FEE, LOW_FEE; "hilo_drop")]
    #[test_case(HIGH_FEE, HIGH_FEE; "hihi_drop")]
    fn test_receive_and_buffer_pseudo_nonce_never_evicts(real_fee: u64, pseudo_fee: u64) {
        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks_with_fee();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks.clone());
        let (nonce_pubkey, durable) = create_nonce_identity(&bank_forks, &mint_keypair.pubkey());
        let blockhash = bank_forks.read().unwrap().root_bank().last_blockhash();
        let pseudo_has_priority = pseudo_fee > real_fee;

        send_transactions(
            &sender,
            &[create_nonce_transaction(
                &mint_keypair,
                &nonce_pubkey,
                real_fee,
                durable,
            )],
        );
        assert_eq!(
            receive(&mut receive_and_buffer, &mut container).num_buffered,
            1
        );
        let nonce_entry = *container
            .get_nonce_transaction_priority_id(&nonce_pubkey)
            .unwrap();

        send_transactions(
            &sender,
            &[create_nonce_transaction(
                &mint_keypair,
                &nonce_pubkey,
                pseudo_fee,
                blockhash,
            )],
        );
        let stats = receive(&mut receive_and_buffer, &mut container);
        assert_eq!(stats.num_evicted_on_nonce_dedup, 0);
        let expected_len = if pseudo_has_priority {
            assert_eq!(stats.num_dropped_on_nonce_dedup, 0);
            assert_eq!(stats.num_buffered, 1);
            2
        } else {
            assert_eq!(stats.num_dropped_on_nonce_dedup, 1);
            assert_eq!(stats.num_buffered, 0);
            1
        };

        // the real nonce transaction still holds the nonce and is queued
        assert_eq!(
            *container
                .get_nonce_transaction_priority_id(&nonce_pubkey)
                .unwrap(),
            nonce_entry
        );
        assert!(container.is_queued(&nonce_entry));

        verify_container(&mut container, expected_len);
    }

    #[test]
    fn test_replace_parked_nonce_exact_bank_and_guards() {
        for case in [
            "replace_parked_full_capacity",
            "flag_disabled",
            "stale_bank",
            "pseudo_nonce",
            "equal_priority",
            "lower_priority",
            "inflight",
            "processed_hold",
            "processed_hold_defense",
            "held",
        ] {
            let (forks, mint) = test_bank_forks_with_fee();
            let (nonce, durable) = create_nonce_identity(&forks, &mint.pubkey());
            let bank = forks.read().unwrap().working_bank();
            let bank_id = u64::from(bank.bank_id());
            let precheck = |tx: &Transaction| {
                CheckWork {
                    bytes: Bytes::from(wincode::serialize(tx).unwrap()),
                }
                .precheck(&bank, &bank, &HashSet::new())
                .unwrap()
            };
            let capacity = if case == "replace_parked_full_capacity" {
                1
            } else {
                8
            };
            let mut container = TransactionViewStateContainer::with_capacity(capacity);
            let mut stats = ReceivingStats::default();
            let incumbent_fee = if case == "lower_priority" {
                HIGH_FEE
            } else {
                LOW_FEE
            };
            let incumbent_tx = create_nonce_transaction(&mint, &nonce, incumbent_fee, durable);
            let incumbent = precheck(&incumbent_tx);
            let incumbent_id = TransactionViewReceiveAndBuffer::admit_prechecked_transaction(
                incumbent,
                &mut container,
                &mut stats,
            )
            .unwrap();
            assert_eq!(container.pop(), Some(incumbent_id));
            match case {
                "held" => container.hold_transaction(incumbent_id),
                "processed_hold" => container.hold_processed_transaction(incumbent_id),
                "processed_hold_defense" => {
                    container
                        .get_mut_transaction_state(incumbent_id.id)
                        .unwrap()
                        .packing_parked = true;
                    container.hold_processed_transaction(incumbent_id);
                }
                "inflight" => {
                    let state = container
                        .get_mut_transaction_state(incumbent_id.id)
                        .unwrap();
                    state.packing_parked = true;
                    state.take_transaction_for_scheduling();
                }
                _ => {
                    let state = container
                        .get_mut_transaction_state(incumbent_id.id)
                        .unwrap();
                    state.packing_parked = true;
                    state.packing_lock_indexed = true;
                }
            }

            let challenger_fee = match case {
                "equal_priority" | "lower_priority" => LOW_FEE,
                _ => HIGH_FEE,
            };
            let challenger_blockhash = if case == "pseudo_nonce" {
                bank.last_blockhash()
            } else {
                durable
            };
            let challenger_tx =
                create_nonce_transaction(&mint, &nonce, challenger_fee, challenger_blockhash);
            let challenger = precheck(&challenger_tx);
            let replace_bank = match case {
                "flag_disabled" => None,
                "stale_bank" => Some(bank_id.wrapping_add(1)),
                _ => Some(bank_id),
            };
            let admitted =
                TransactionViewReceiveAndBuffer::admit_prechecked_transaction_with_nonce_policy(
                    challenger,
                    &mut container,
                    &mut stats,
                    Some(bank_id),
                    replace_bank,
                    None,
                );

            if case == "replace_parked_full_capacity" {
                let challenger_id = admitted.expect("expected parked replacement");
                assert_eq!(stats.num_evicted_on_nonce_dedup, 1);
                assert_eq!(stats.num_dropped_on_nonce_dedup, 0);
                assert_eq!(stats.num_dropped_on_capacity, 0);
                assert_eq!(container.parked_nonce_evictions(), 1);
                assert_eq!(container.indexed_lock_waiter_removals(), 0);
                assert!(container.is_queued(&challenger_id));
                assert_eq!(
                    container.get_nonce_transaction_priority_id(&nonce),
                    Some(&challenger_id)
                );
            } else {
                assert!(admitted.is_none(), "case={case}");
                assert_eq!(stats.num_evicted_on_nonce_dedup, 0, "case={case}");
                assert_eq!(stats.num_dropped_on_nonce_dedup, 1, "case={case}");
                assert_eq!(container.parked_nonce_evictions(), 0, "case={case}");
                assert_eq!(
                    container.get_nonce_transaction_priority_id(&nonce),
                    Some(&incumbent_id),
                    "case={case}"
                );
            }
        }
    }

    #[test]
    fn test_receive_and_buffer_replace_parked_nonce_fences_bam_and_hold() {
        let receive_with = |rx: &mut TransactionViewReceiveAndBuffer,
                            container: &mut TransactionViewStateContainer,
                            decision: &BufferedPacketsDecision| {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut stats = ReceivingStats::default();
            loop {
                stats.accumulate(rx.drain_check_results(container, decision));
                stats.accumulate(rx.receive_and_buffer_packets(container, decision).unwrap());
                if rx.receiver.is_empty() && num_check_results(&stats) == stats.num_received {
                    return stats;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for check results"
                );
                std::thread::yield_now();
            }
        };

        let (sender, receiver) = bounded(1024);
        let (bank_forks, mint_keypair) = test_bank_forks_with_fee();
        let (mut receive_and_buffer, mut container) =
            setup_transaction_view_receive_and_buffer(receiver, bank_forks.clone());
        let bam = Arc::new(AtomicU8::new(BamConnectionState::Disconnected as u8));
        receive_and_buffer.enable_replace_parked_nonce(bam.clone());
        let (nonce_pubkey, durable) = create_nonce_identity(&bank_forks, &mint_keypair.pubkey());
        let bank = bank_forks.read().unwrap().working_bank();
        let consume = BufferedPacketsDecision::Consume(bank);

        send_transactions(
            &sender,
            &[create_nonce_transaction(
                &mint_keypair,
                &nonce_pubkey,
                LOW_FEE,
                durable,
            )],
        );
        assert_eq!(
            receive_with(&mut receive_and_buffer, &mut container, &consume).num_buffered,
            1
        );
        let incumbent = *container
            .get_nonce_transaction_priority_id(&nonce_pubkey)
            .unwrap();
        assert_eq!(container.pop(), Some(incumbent));
        container
            .get_mut_transaction_state(incumbent.id)
            .unwrap()
            .packing_parked = true;

        // Hold decision has no active consume bank.
        send_transactions(
            &sender,
            &[create_nonce_transaction(
                &mint_keypair,
                &nonce_pubkey,
                HIGH_FEE,
                durable,
            )],
        );
        let hold_stats = receive_with(
            &mut receive_and_buffer,
            &mut container,
            &BufferedPacketsDecision::Hold,
        );
        assert_eq!(hold_stats.num_dropped_on_nonce_dedup, 1);
        assert_eq!(hold_stats.num_evicted_on_nonce_dedup, 0);

        // Non-disconnected BAM states must fence replacement even on active Consume.
        for state in [
            BamConnectionState::Connecting,
            BamConnectionState::DrainingBlockEngine,
            BamConnectionState::BlockEngineDrained,
            BamConnectionState::Connected,
        ] {
            bam.store(state as u8, Ordering::Release);
            send_transactions(
                &sender,
                &[create_nonce_transaction(
                    &mint_keypair,
                    &nonce_pubkey,
                    HIGH_FEE,
                    durable,
                )],
            );
            let stats = receive_with(&mut receive_and_buffer, &mut container, &consume);
            assert_eq!(stats.num_dropped_on_nonce_dedup, 1, "state={state:?}");
            assert_eq!(stats.num_evicted_on_nonce_dedup, 0, "state={state:?}");
        }

        // Disconnected + active Consume replaces the parked incumbent.
        bam.store(BamConnectionState::Disconnected as u8, Ordering::Release);
        send_transactions(
            &sender,
            &[create_nonce_transaction(
                &mint_keypair,
                &nonce_pubkey,
                HIGH_FEE,
                durable,
            )],
        );
        let stats = receive_with(&mut receive_and_buffer, &mut container, &consume);
        assert_eq!(stats.num_buffered, 1);
        assert_eq!(stats.num_evicted_on_nonce_dedup, 1);
        assert_eq!(stats.num_dropped_on_nonce_dedup, 0);
        assert_eq!(container.parked_nonce_evictions(), 1);
        let current = *container
            .get_nonce_transaction_priority_id(&nonce_pubkey)
            .unwrap();
        assert_ne!(current, incumbent);
        assert!(container.is_queued(&current));
    }

    #[test]
    fn test_queued_nonce_replacement_inherits_dwell_deadline() {
        let (forks, mint) = test_bank_forks_with_fee();
        let (nonce, durable) = create_nonce_identity(&forks, &mint.pubkey());
        let bank = forks.read().unwrap().working_bank();
        let precheck = |fee: u64| {
            let tx = create_nonce_transaction(&mint, &nonce, fee, durable);
            CheckWork {
                bytes: Bytes::from(wincode::serialize(&tx).unwrap()),
            }
            .precheck(&bank, &bank, &HashSet::new())
            .unwrap()
        };
        let mut container = TransactionViewStateContainer::with_capacity(8);
        let mut stats = ReceivingStats::default();
        let incumbent_id = TransactionViewReceiveAndBuffer::admit_prechecked_transaction(
            precheck(LOW_FEE),
            &mut container,
            &mut stats,
        )
        .unwrap();
        let anchor = Instant::now() + Duration::from_millis(1);
        container
            .get_mut_transaction_state(incumbent_id.id)
            .unwrap()
            .packing_nonce_dwell_until = Some(anchor);

        let challenger_id =
            TransactionViewReceiveAndBuffer::admit_prechecked_transaction_with_nonce_policy(
                precheck(HIGH_FEE),
                &mut container,
                &mut stats,
                Some(u64::from(bank.bank_id())),
                None,
                None,
            )
            .unwrap();
        assert_ne!(challenger_id, incumbent_id);
        assert_eq!(
            container
                .get_mut_transaction_state(challenger_id.id)
                .unwrap()
                .packing_nonce_dwell_until,
            Some(anchor)
        );
    }

    #[test]
    fn test_dwelling_nonce_requires_exact_bank_and_anchors_at_admission() {
        let (forks, mint) = test_bank_forks_with_fee();
        let (nonce, durable) = create_nonce_identity(&forks, &mint.pubkey());
        let (hold_nonce, hold_durable) = create_nonce_identity(&forks, &mint.pubkey());
        let parent = forks.read().unwrap().working_bank();
        // Two sibling banks at the same slot with distinct bank IDs and nonce values.
        let retired_bank = Arc::new(Bank::new_from_parent(
            parent.clone(),
            solana_leader_schedule::SlotLeader::new_unique(),
            parent.slot() + 1,
        ));
        let current_bank = Arc::new(Bank::new_from_parent(
            parent,
            solana_leader_schedule::SlotLeader::new_unique(),
            retired_bank.slot(),
        ));
        assert_eq!(retired_bank.slot(), current_bank.slot());
        assert_ne!(retired_bank.bank_id(), current_bank.bank_id());

        // Store a distinct nonce value in `current_bank` so `retired_bank` and `current_bank`
        // validate different durable nonce blockhashes at the same slot.
        let current_nonce_data = nonce::state::Data::new(
            mint.pubkey(),
            DurableNonce::from_blockhash(&Hash::new_unique()),
            5_000,
        );
        let current_nonce_hash = current_nonce_data.blockhash();
        let current_nonce_account = AccountSharedData::new_data(
            current_bank.get_minimum_balance_for_rent_exemption(nonce::state::State::size()),
            &nonce::versions::Versions::new(nonce::state::State::Initialized(current_nonce_data)),
            &system_program::id(),
        )
        .unwrap();
        current_bank.store_account(&nonce, &current_nonce_account);
        assert_ne!(current_nonce_hash, durable);

        let precheck_on = |bank: &Arc<Bank>, fee: u64, blockhash: Hash| {
            let tx = create_nonce_transaction(&mint, &nonce, fee, blockhash);
            CheckWork {
                bytes: Bytes::from(wincode::serialize(&tx).unwrap()),
            }
            .precheck(bank, bank, &HashSet::new())
            .unwrap()
        };

        let mut container = TransactionViewStateContainer::with_capacity(8);
        let mut stats = ReceivingStats::default();
        let current_bank_id = u64::from(current_bank.bank_id());
        let t0 = Instant::now();
        let dwell = Duration::from_millis(1);

        // Fresh validated nonce gets anchored immediately at admission.
        let incumbent_id =
            TransactionViewReceiveAndBuffer::admit_prechecked_transaction_with_nonce_policy(
                precheck_on(&current_bank, LOW_FEE, current_nonce_hash),
                &mut container,
                &mut stats,
                Some(current_bank_id),
                None,
                Some((dwell, t0)),
            )
            .unwrap();
        assert_eq!(
            container
                .get_mut_transaction_state(incumbent_id.id)
                .unwrap()
                .packing_nonce_dwell_until,
            Some(t0 + dwell)
        );

        // Higher-priority challenger checked on the retired same-slot bank is rejected.
        let stale = TransactionViewReceiveAndBuffer::admit_prechecked_transaction_with_nonce_policy(
            precheck_on(&retired_bank, HIGH_FEE, durable),
            &mut container,
            &mut stats,
            Some(current_bank_id),
            None,
            Some((dwell, t0 + Duration::from_micros(200))),
        );
        assert!(stale.is_none());
        assert_eq!(stats.num_dropped_on_nonce_dedup, 1);
        assert_eq!(
            container.get_nonce_transaction_priority_id(&nonce),
            Some(&incumbent_id)
        );

        // Without a current leader bank (`None`), the Consume-dwelling incumbent is still guarded.
        let no_leader =
            TransactionViewReceiveAndBuffer::admit_prechecked_transaction_with_nonce_policy(
                precheck_on(&current_bank, HIGH_FEE, current_nonce_hash),
                &mut container,
                &mut stats,
                None,
                None,
                Some((dwell, t0 + Duration::from_micros(250))),
            );
        assert!(no_leader.is_none());
        assert_eq!(
            container.get_nonce_transaction_priority_id(&nonce),
            Some(&incumbent_id)
        );

        // Exact-bank higher-priority challenger replaces it and inherits the admission anchor.
        let exact =
            TransactionViewReceiveAndBuffer::admit_prechecked_transaction_with_nonce_policy(
                precheck_on(&current_bank, HIGH_FEE, current_nonce_hash),
                &mut container,
                &mut stats,
                Some(current_bank_id),
                None,
                Some((dwell, t0 + Duration::from_micros(400))),
            )
            .unwrap();
        assert_ne!(exact, incumbent_id);
        assert_eq!(
            container
                .get_mut_transaction_state(exact.id)
                .unwrap()
                .packing_nonce_dwell_until,
            Some(t0 + dwell)
        );

        // Hold admissions still allow queued replacement while preserving the admission anchor,
        // and switch to exact-bank protection once a leader bank opens.
        let hold_bank = current_bank.clone();
        let hold_precheck = |fee: u64| {
            let tx = create_nonce_transaction(&mint, &hold_nonce, fee, hold_durable);
            CheckWork {
                bytes: Bytes::from(wincode::serialize(&tx).unwrap()),
            }
            .precheck(&hold_bank, &hold_bank, &HashSet::new())
            .unwrap()
        };
        let hold_inc =
            TransactionViewReceiveAndBuffer::admit_prechecked_transaction_with_nonce_policy(
                hold_precheck(LOW_FEE),
                &mut container,
                &mut stats,
                None,
                None,
                Some((dwell, t0)),
            )
            .unwrap();
        let hold_rep =
            TransactionViewReceiveAndBuffer::admit_prechecked_transaction_with_nonce_policy(
                hold_precheck(HIGH_FEE),
                &mut container,
                &mut stats,
                None,
                None,
                Some((dwell, t0 + Duration::from_micros(300))),
            )
            .unwrap();
        assert_ne!(hold_rep, hold_inc);
        assert_eq!(
            container
                .get_mut_transaction_state(hold_rep.id)
                .unwrap()
                .packing_nonce_dwell_until,
            Some(t0 + dwell)
        );
        // Once a different leader bank opens, the Hold-anchored nonce requires exact-bank check.
        let hold_stale =
            TransactionViewReceiveAndBuffer::admit_prechecked_transaction_with_nonce_policy(
                hold_precheck(HIGH_FEE + 1_000),
                &mut container,
                &mut stats,
                Some(u64::from(hold_bank.bank_id()).wrapping_add(1)),
                None,
                Some((dwell, t0 + Duration::from_micros(500))),
            );
        assert!(hold_stale.is_none());
    }
}
