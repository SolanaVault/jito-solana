//! Release adapter: keep fee, reservation and recorder contracts together.
//! Re-run the conformance tests after every upstream upgrade; matching signatures
//! alone does not establish compatible cost settlement or deadline semantics.
use {
    crate::{
        bam_dependencies::BamConnectionState,
        banking_stage::consumer::ProcessTransactionBatchOutput,
    },
    agave_votor::slot_clock::SharedAlpenglowSlotClock,
    agave_votor_messages::migration::MigrationStatus,
    solana_clock::Slot,
    solana_cost_model::{cost_model::CostModel, transaction_cost::TransactionCost},
    solana_poh::poh_recorder::SharedLeaderState,
    solana_runtime::bank::{Bank, CollectorFeeDetails},
    solana_runtime_transaction::{
        transaction_meta::TransactionConfiguration, transaction_with_meta::TransactionWithMeta,
    },
    std::{
        sync::atomic::{AtomicU8, Ordering},
        time::{Duration, Instant},
    },
};

pub(super) fn worker_timings(output: &ProcessTransactionBatchOutput) -> (u64, u64) {
    let timings = &output
        .execute_and_commit_transactions_output
        .execute_and_commit_timings;
    (timings.load_execute_us, timings.record_us)
}

pub(super) fn can_schedule(bank: &Bank) -> bool {
    !bank.is_complete() && !bank.freeze_started()
}

pub(super) fn bam_disconnected(state: &AtomicU8) -> bool {
    state.load(Ordering::Acquire) == BamConnectionState::Disconnected as u8
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StatusProbe {
    NotChecked,
    CacheBusy,
    Unseen,
    Processed { slot: Slot, rooted: bool },
}

/// Match the runtime message-status check without waiting for the cache.
/// Read rootedness under the same guard as the matching status.
pub(super) fn try_processed_status(bank: &Bank, tx: &impl TransactionWithMeta) -> StatusProbe {
    let Ok(cache) = bank.status_cache.try_read() else {
        return StatusProbe::CacheBusy;
    };
    let Some((slot, _)) =
        cache.get_status(tx.message_hash(), tx.recent_blockhash(), &bank.ancestors)
    else {
        return StatusProbe::Unseen;
    };
    StatusProbe::Processed {
        slot,
        rooted: cache.roots().contains(&slot),
    }
}

/// Must exactly match QosService::compute_transaction_costs, which the Consumer
/// recomputes when settling preadmitted work. Learned costs never enter this path.
pub(super) fn reservation_cost(bank: &Bank, tx: &impl TransactionWithMeta) -> TransactionCost {
    let mut cost = CostModel::calculate_cost(tx, &bank.feature_set);
    cost.loaded_accounts_data_size_cost = cost
        .loaded_accounts_data_size_cost
        .max(CostModel::calculate_pages_cost(1));
    cost
}

/// Match the current leader fee policy without modifying stock priority selection.
pub(super) fn transaction_reward(
    bank: &Bank,
    tx: &impl TransactionWithMeta,
    configuration: &TransactionConfiguration,
) -> u64 {
    let fees = solana_fee::calculate_fee_details(
        tx,
        bank.fee_structure().lamports_per_signature,
        configuration.priority_fee_lamports,
        bank.fee_features(),
    );
    bank.calculate_reward_and_burn_fee_details(&CollectorFeeDetails::from(fees))
        .get_deposit()
}

/// Recorder identity wins over clock estimates. Callers retain the earliest
/// deadline observed for a bank so clock stalls cannot extend its lifetime.
pub(crate) fn scheduling_deadline(
    bank: &Bank,
    now: Instant,
    leader_state: &SharedLeaderState,
    migration: &MigrationStatus,
    clock: &SharedAlpenglowSlotClock,
) -> Instant {
    if let Some(deadline) = clock.recording_deadline(u64::from(bank.bank_id())) {
        return deadline;
    }
    let duration = Duration::from_nanos_u128(bank.ns_per_slot);
    if migration.is_alpenglow_enabled() {
        if let Some(clock) = clock.load()
            && let Some(offset) = bank.slot().checked_sub(clock.slot)
            && offset < 4
        {
            return clock.started_at + clock.slot_duration * (offset as u32 + 1);
        }
        return now + duration;
    }
    let ticks = bank
        .max_tick_height()
        .saturating_sub(leader_state.load().tick_height());
    let ticks_per_slot = bank.ticks_per_slot().max(1);
    let remaining = Duration::from_nanos_u128(
        bank.ns_per_slot
            .saturating_mul(u128::from(ticks.min(ticks_per_slot)))
            / u128::from(ticks_per_slot),
    );
    now + remaining
}

#[cfg(test)]
mod tests {
    use {
        super::*, crate::banking_stage::decision_maker::DecisionMaker,
        solana_ledger::genesis_utils::create_genesis_config, solana_poh::poh_recorder::LeaderState,
        std::sync::Arc,
    };

    #[test]
    fn reservation_and_fee_contracts_match_stock_qos_and_priority() {
        use {
            crate::{
                banking_stage::qos_service::QosService,
                transaction_priority::calculate_priority_and_cost,
            },
            solana_compute_budget_interface::ComputeBudgetInstruction,
            solana_fee_calculator::FeeRateGovernor,
            solana_keypair::Keypair,
            solana_message::Message,
            solana_pubkey::Pubkey,
            solana_runtime_transaction::{
                runtime_transaction::RuntimeTransaction, transaction_meta::TransactionMeta,
            },
            solana_signer::Signer,
            solana_system_interface::instruction::transfer,
            solana_transaction::Transaction,
        };
        for signature_fee in [0, 5000] {
            let mut genesis = create_genesis_config(1_000_000).genesis_config;
            genesis.fee_rate_governor = FeeRateGovernor::new(signature_fee, 0);
            let (bank, _forks) = Bank::new_with_bank_forks_for_tests(&genesis);
            let payer = Keypair::new();
            for limit in [1000, 200_000, 1_400_000] {
                for loaded in [1, 64 * 1024, 64 * 1024 * 1024] {
                    for price in [0, 1_000_000, u64::MAX / 2] {
                        let tx = RuntimeTransaction::from_transaction_for_tests(Transaction::new(
                            &[&payer],
                            Message::new(
                                &[
                                    transfer(&payer.pubkey(), &Pubkey::new_unique(), 1),
                                    ComputeBudgetInstruction::set_compute_unit_limit(limit),
                                    ComputeBudgetInstruction::set_loaded_accounts_data_size_limit(
                                        loaded,
                                    ),
                                    ComputeBudgetInstruction::set_compute_unit_price(price),
                                ],
                                Some(&payer.pubkey()),
                            ),
                            bank.last_blockhash(),
                        ));
                        let configuration =
                            tx.transaction_configuration(&bank.feature_set).unwrap();
                        let actual = reservation_cost(&bank, &tx);
                        let expected = QosService::compute_transaction_costs(
                            &bank.feature_set,
                            std::iter::once(&tx),
                            std::iter::once(Ok(())),
                        )
                        .pop()
                        .unwrap()
                        .unwrap();
                        assert_eq!(actual.sum(), expected.sum());
                        assert_eq!(
                            actual.programs_execution_cost(),
                            expected.programs_execution_cost()
                        );
                        assert_eq!(
                            actual.loaded_accounts_data_size_cost(),
                            expected.loaded_accounts_data_size_cost()
                        );
                        assert_eq!(
                            actual.allocated_accounts_data_size(),
                            expected.allocated_accounts_data_size()
                        );
                        let reward = transaction_reward(&bank, &tx, &configuration);
                        let (priority, cost) =
                            calculate_priority_and_cost(&bank, &tx, &configuration);
                        assert_eq!(
                            priority,
                            reward.saturating_mul(1_000_000) / cost.saturating_add(1)
                        );
                    }
                }
            }
        }
    }
    #[test]
    fn scheduling_deadline_uses_matching_recorder_then_window_clock() {
        let bank = Bank::default_for_tests();
        let now = Instant::now();
        let clock = SharedAlpenglowSlotClock::default();
        let decision = DecisionMaker::new(
            SharedLeaderState::new(0, None, None),
            Arc::new(MigrationStatus::post_migration_status()),
            clock.clone(),
        );
        let duration = Duration::from_millis(200);
        clock.update(bank.slot(), now, duration);
        assert_eq!(decision.scheduling_deadline(&bank, now), now + duration);
        clock.update_recording_deadline(u64::from(bank.bank_id()) + 1, now);
        assert_eq!(decision.scheduling_deadline(&bank, now), now + duration);
        clock.update_recording_deadline(u64::from(bank.bank_id()), now + duration / 2);
        assert_eq!(decision.scheduling_deadline(&bank, now), now + duration / 2);
    }

    #[test]
    fn scheduling_deadline_respects_window_offset_and_legacy_tick_budget() {
        let genesis = create_genesis_config(1_000_000).genesis_config;
        let (parent, _forks) = Bank::new_with_bank_forks_for_tests(&genesis);
        let bank =
            Bank::new_from_parent(parent, solana_leader_schedule::SlotLeader::new_unique(), 6);
        let now = Instant::now();
        let duration = Duration::from_millis(200);
        let clock = SharedAlpenglowSlotClock::default();
        clock.update(4, now, duration);
        let decision = DecisionMaker::new(
            SharedLeaderState::new(0, None, None),
            Arc::new(MigrationStatus::post_migration_status()),
            clock,
        );
        assert_eq!(decision.scheduling_deadline(&bank, now), now + duration * 3);

        let ticks = bank.ticks_per_slot();
        let mut state = SharedLeaderState::new(bank.max_tick_height() - ticks / 2, None, None);
        let legacy = DecisionMaker::new(
            state.clone(),
            Arc::new(MigrationStatus::default()),
            SharedAlpenglowSlotClock::default(),
        );
        assert_eq!(
            legacy.scheduling_deadline(&bank, now),
            now + Duration::from_nanos_u128(bank.ns_per_slot / 2)
        );
        state.store(Arc::new(LeaderState::new(
            None,
            bank.max_tick_height(),
            None,
            None,
        )));
        assert_eq!(legacy.scheduling_deadline(&bank, now), now);
    }
}
