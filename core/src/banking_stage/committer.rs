use {
    super::leader_slot_timing_metrics::LeaderExecuteAndCommitTimings,
    itertools::Itertools,
    solana_cost_model::cost_model::CostModel,
    solana_ledger::blockstore_processor::{
        TransactionAccountInfo, TransactionLeaderStatus, TransactionStatusBatch,
        TransactionStatusSender, TransactionWithAccountsBatch, TxWithAccountsProducerSource,
        collect_writable_account_infos, next_tx_with_accounts_source_batch_seq,
        send_transaction_with_accounts_batch,
    },
    solana_measure::measure_us,
    solana_runtime::{
        bank::{Bank, ProcessedTransactionCounts},
        bank_utils,
        prioritization_fee_cache::PrioritizationFeeCache,
        transaction_balances::compile_collected_balances,
        transaction_batch::TransactionBatch,
        vote_sender_types::{ReplayVoteSendType, ReplayVoteSender},
    },
    solana_runtime_transaction::transaction_with_meta::TransactionWithMeta,
    solana_svm::{
        transaction_balances::BalanceCollector,
        transaction_commit_result::{TransactionCommitResult, TransactionCommitResultExtensions},
        transaction_processing_result::TransactionProcessingResult,
    },
    solana_time_utils::timestamp,
    solana_transaction::sanitized::SanitizedTransaction,
    solana_transaction_error::TransactionError,
    std::{num::Saturating, sync::Arc},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitTransactionDetails {
    Committed {
        compute_units: u64,
        loaded_accounts_data_size: u32,
        fee_payer_post_balance: Option<u64>,
        result: Result<(), TransactionError>,
    },
    NotCommitted(TransactionError),
}

#[derive(Clone)]
pub struct Committer {
    transaction_status_sender: Option<TransactionStatusSender>,
    replay_vote_sender: ReplayVoteSender,
    prioritization_fee_cache: Option<Arc<PrioritizationFeeCache>>,
}

impl Committer {
    pub fn new(
        transaction_status_sender: Option<TransactionStatusSender>,
        replay_vote_sender: ReplayVoteSender,
        prioritization_fee_cache: Option<Arc<PrioritizationFeeCache>>,
    ) -> Self {
        Self {
            transaction_status_sender,
            replay_vote_sender,
            prioritization_fee_cache,
        }
    }

    pub fn transaction_status_sender_enabled(&self) -> bool {
        self.transaction_status_sender.is_some()
    }

    #[allow(clippy::too_many_arguments)] // Commit metadata also carries the Vault notification context.
    pub fn commit_transactions(
        &self,
        batch: &TransactionBatch<impl TransactionWithMeta>,
        processing_results: Vec<TransactionProcessingResult>,
        starting_transaction_index: Option<usize>,
        bank: &Bank,
        balance_collector: Option<BalanceCollector>,
        execute_and_commit_timings: &mut LeaderExecuteAndCommitTimings,
        processed_counts: &ProcessedTransactionCounts,
        bundle_id: Option<&str>,
        is_last_in_bundle: bool,
        send_transaction_with_accounts: bool,
        account_filter_version: u64,
        producer_recorded_at_ms: Option<u64>,
    ) -> (u64, Vec<CommitTransactionDetails>) {
        // Collect writable accounts BEFORE commit_transactions consumes processing_results
        let mut writable_accounts = send_transaction_with_accounts.then(|| {
            batch
                .sanitized_transactions()
                .iter()
                .zip(processing_results.iter())
                .map(|(tx, result)| {
                    collect_writable_account_infos(
                        tx.as_sanitized_transaction().as_ref(),
                        result.as_ref().ok(),
                        account_filter_version,
                    )
                })
                .collect()
        });
        let ((commit_results, status_transactions), commit_time_us) = measure_us!({
            let status_transactions = self.transaction_status_sender.as_ref().map(|_| {
                batch
                    .sanitized_transactions()
                    .iter()
                    .map(|tx| tx.as_sanitized_transaction().into_owned())
                    .collect_vec()
            });
            let commit_results = bank.commit_transactions_with_transaction_refs(
                batch.sanitized_transactions(),
                processing_results,
                processed_counts,
                &mut execute_and_commit_timings.execute_timings,
                status_transactions.as_deref(),
            );
            (commit_results, status_transactions)
        });
        execute_and_commit_timings.commit_us = commit_time_us;

        let commit_transaction_statuses = Self::transaction_details(&commit_results);

        if send_transaction_with_accounts {
            let transactions = batch
                .sanitized_transactions()
                .iter()
                .map(|tx| tx.as_sanitized_transaction().into_owned())
                .collect();
            let mut next_index = starting_transaction_index.unwrap_or_default();
            let transaction_index = commit_results
                .iter()
                .map(|result| {
                    result.was_committed().then(|| {
                        let index = next_index;
                        next_index = next_index.saturating_add(1);
                        index
                    })
                })
                .collect();
            let is_bundle = bundle_id.is_some();
            let tx_with_accounts_batch = TransactionWithAccountsBatch {
                bank: Some(
                    solana_ledger::blockstore_processor::TransactionWithAccountsBank::from_bank(
                        bank,
                    ),
                ),
                slot: bank.slot(),
                unix_timestamp: bank.clock().unix_timestamp,
                transactions,
                commit_results: commit_results.clone(),
                writable_accounts: writable_accounts
                    .take()
                    .expect("writable accounts must be collected when notifications are enabled"),
                account_filter_version,
                transaction_index,
                is_leader: if is_bundle {
                    TransactionLeaderStatus::LeaderBundle
                } else {
                    TransactionLeaderStatus::LeaderBanking
                },
                bundle_id: bundle_id.map(str::to_owned),
                is_last_in_bundle,
                source_batch_seq: next_tx_with_accounts_source_batch_seq(),
                producer_source: if is_bundle {
                    TxWithAccountsProducerSource::LeaderBundleCommitter
                } else {
                    TxWithAccountsProducerSource::LeaderBankingCommitter
                },
                producer_recorded_at_ms: producer_recorded_at_ms.unwrap_or_else(timestamp),
                producer_sent_at_ms: timestamp(),
                replay_commit_to_cost_gate_us: None,
                replay_cost_gate_to_notifier_us: None,
                replay_entry_index: None,
                unified_scheduler_task_id: None,
                unified_scheduler_thread_id: None,
            };
            send_transaction_with_accounts_batch(tx_with_accounts_batch);
        }

        let ((), find_and_send_votes_us) = measure_us!({
            bank_utils::find_and_send_votes(
                batch.sanitized_transactions(),
                &commit_results,
                Some(&self.replay_vote_sender),
                ReplayVoteSendType::VerifiedExecuted,
            );

            if let Some(prioritization_fee_cache) = self.prioritization_fee_cache.as_ref() {
                let fee_paying_transactions = commit_results
                    .iter()
                    .zip(batch.sanitized_transactions())
                    .filter_map(|(commit_result, tx)| commit_result.was_fee_paying().then_some(tx));
                prioritization_fee_cache.update(bank, fee_paying_transactions);
            }
        });
        execute_and_commit_timings.find_and_send_votes_us = find_and_send_votes_us;

        if let (Some(sender), Some(transactions)) =
            (&self.transaction_status_sender, status_transactions)
        {
            let transaction_count = transactions.len();
            sender.send_transaction_status_batch_with_batch(
                Self::collect_balances_and_build_status_batch(
                    commit_results,
                    bank,
                    batch,
                    balance_collector,
                    starting_transaction_index,
                    transactions,
                    vec![Vec::new(); transaction_count],
                    bundle_id,
                    is_last_in_bundle,
                ),
            );
        }
        (commit_time_us, commit_transaction_statuses)
    }

    pub(super) fn transaction_details(
        commit_results: &[TransactionCommitResult],
    ) -> Vec<CommitTransactionDetails> {
        commit_results
            .iter()
            .map(|commit_result| match commit_result {
                // Report actual execution CUs and loaded account size to the scheduler.
                Ok(committed_tx) => CommitTransactionDetails::Committed {
                    compute_units: committed_tx.executed_units,
                    loaded_accounts_data_size: committed_tx
                        .loaded_account_stats
                        .loaded_accounts_data_size,
                    result: committed_tx.status.clone(),
                    fee_payer_post_balance: committed_tx.fee_payer_post_balance,
                },
                Err(err) => CommitTransactionDetails::NotCommitted(err.clone()),
            })
            .collect()
    }

    /// Build the transaction-status batch for committed leader transactions. Associated, not a
    /// method, so the tx-submit API (which commits without a `Committer`) writes the same
    /// statuses the banking stage does.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn collect_balances_and_build_status_batch(
        commit_results: Vec<TransactionCommitResult>,
        bank: &Bank,
        batch: &TransactionBatch<impl TransactionWithMeta>,
        balance_collector: Option<BalanceCollector>,
        starting_transaction_index: Option<usize>,
        txs: Vec<SanitizedTransaction>,
        writable_accounts: Vec<Vec<TransactionAccountInfo>>,
        bundle_id: Option<&str>,
        is_last_in_bundle: bool,
    ) -> TransactionStatusBatch {
        let sanitized_transactions = batch.sanitized_transactions();

        let mut transaction_index = Saturating(starting_transaction_index.unwrap_or_default());
        let (batch_transaction_indexes, tx_costs): (Vec<_>, Vec<_>) = commit_results
            .iter()
            .zip(sanitized_transactions.iter())
            .map(|(commit_result, tx)| {
                if let Ok(committed_tx) = commit_result {
                    let Saturating(this_transaction_index) = transaction_index;
                    transaction_index += 1;

                    let tx_cost = Some(
                        CostModel::calculate_cost_for_executed_transaction(
                            tx,
                            committed_tx.executed_units,
                            committed_tx.loaded_account_stats.loaded_accounts_data_size,
                            &bank.feature_set,
                        )
                        .sum(),
                    );

                    (this_transaction_index, tx_cost)
                } else {
                    (0, Some(0))
                }
            })
            .unzip();

        // There are two cases where balance_collector could be None:
        // * Balance recording is disabled. If that were the case, there would
        //   be no TransactionStatusSender, and we would not be in this branch.
        // * The batch was aborted in its entirety in SVM. In that case, there
        //   would be zero processed transactions, and commit_transactions()
        //   would not have been called at all.
        // Therefore this should always be true.
        debug_assert!(balance_collector.is_some());

        let (balances, token_balances) =
            compile_collected_balances(balance_collector.unwrap_or_default());

        TransactionStatusBatch {
            slot: bank.slot(),
            bank_id: bank.bank_id(),
            transactions: txs,
            commit_results,
            balances,
            token_balances,
            costs: tx_costs,
            transaction_indexes: batch_transaction_indexes,
            writable_accounts,
            is_leader: if bundle_id.is_some() {
                TransactionLeaderStatus::LeaderBundle
            } else {
                TransactionLeaderStatus::LeaderBanking
            },
            bundle_id: bundle_id.map(|id| id.to_string()),
            is_last_in_bundle,
        }
    }
}
