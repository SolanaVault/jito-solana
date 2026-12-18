use super::*;

impl Bank {
    /// Simulates transactions against a potentially unfrozen bank with pre-execution accounts
    pub fn simulate_transactions_unchecked_with_pre_accounts<Tx: TransactionWithMeta>(
        &self,
        transactions: &[Tx],
        pre_accounts: &Vec<Vec<Pubkey>>,
        post_accounts: &Vec<Vec<Pubkey>>,
        log_messages_bytes_limit: Option<usize>,
    ) -> Vec<(
        Vec<KeyedAccountSharedData>, /* pre-accounts */
        TransactionSimulationResult, /* post-simulation result, which also contains the accounts */
        Vec<KeyedAccountSharedData>, /* post-accounts; results are stored in the simulation result, but there's no requirement for the tx being present*/
    )> {
        self.simulate_transactions_unchecked_with_pre_accounts_internal(
            transactions,
            pre_accounts,
            post_accounts,
            log_messages_bytes_limit,
            None,
        )
    }

    /// Simulates transactions with a caller-owned, isolated compiled-program cache.
    /// The cache is consulted only after the Bank's global program cache misses.
    pub fn simulate_transactions_unchecked_with_pre_accounts_and_simulation_program_cache<
        Tx: TransactionWithMeta,
    >(
        &self,
        transactions: &[Tx],
        pre_accounts: &Vec<Vec<Pubkey>>,
        post_accounts: &Vec<Vec<Pubkey>>,
        log_messages_bytes_limit: Option<usize>,
        simulation_program_cache: &mut SimulationProgramCache,
    ) -> Vec<(
        Vec<KeyedAccountSharedData>,
        TransactionSimulationResult,
        Vec<KeyedAccountSharedData>,
    )> {
        self.simulate_transactions_unchecked_with_pre_accounts_internal(
            transactions,
            pre_accounts,
            post_accounts,
            log_messages_bytes_limit,
            Some(simulation_program_cache),
        )
    }

    /// Simulate one transaction for admission classification. This preserves
    /// execution status, fee/CU metadata, and authenticated failure provenance
    /// while avoiding the allocations required by the general RPC simulation
    /// result.
    pub fn simulate_transaction_unchecked_lean_with_simulation_program_cache<
        Tx: TransactionWithMeta,
    >(
        &self,
        transaction: &Tx,
        simulation_program_cache: &mut SimulationProgramCache,
    ) -> LeanTransactionSimulationResult {
        let account_snapshot_start = Instant::now();
        let account_keys = transaction.account_keys();
        let mut account_overrides = AccountOverrides::default();
        account_overrides.merge(self.get_account_overrides_for_simulation(&account_keys));
        for account in account_keys.iter() {
            if !account_overrides.accounts().contains_key(account)
                && let Some(account_shared_data) = self.get_account_shared_data(account)
            {
                account_overrides.set_account(account, Some(account_shared_data));
            }
        }
        let account_snapshot_us = account_snapshot_start.elapsed().as_micros() as u64;

        let prepare_batch_start = Instant::now();
        let batch = self.prepare_unlocked_batch_from_single_tx(transaction);
        let prepare_batch_us = prepare_batch_start.elapsed().as_micros() as u64;
        let mut program_cache_for_tx_batch = ProgramCacheForTxBatch::new(self.slot);
        let mut execute_timings = ExecuteTimings::default();
        let LoadAndExecuteTransactionsOutput {
            mut processing_results,
            ..
        } = self.load_and_execute_transactions_with_simulation_program_cache(
            &batch,
            self.max_processing_age()
                .saturating_sub(MAX_TRANSACTION_FORWARDING_DELAY),
            &mut execute_timings,
            &mut TransactionErrorMetrics::default(),
            TransactionProcessingConfig {
                account_overrides: Some(&account_overrides),
                log_messages_bytes_limit: None,
                limit_to_load_programs: true,
                strict_nonce_size_check: true,
                drop_noop_transactions: true,
                drop_bail_out_transactions: true,
                recording_config: ExecutionRecordingConfig {
                    enable_cpi_recording: false,
                    enable_log_recording: false,
                    enable_return_data_recording: false,
                    enable_transaction_balance_recording: false,
                    enable_failure_provenance_recording: true,
                },
                // Keep failed execution details long enough to reduce their
                // compact stable log to structured provenance below.
                drop_on_failure: false,
                all_or_nothing: false,
            },
            &mut program_cache_for_tx_batch,
            simulation_program_cache,
        );

        let result_start = Instant::now();
        let processing_result = processing_results
            .pop()
            .unwrap_or(Err(TransactionError::InvalidProgramForExecution));
        let (result, fee, logs, units_consumed, loaded_accounts_data_size) = match processing_result
        {
            Ok(processed_tx) => {
                let units_consumed = processed_tx.executed_units();
                let loaded_accounts_data_size = processed_tx.loaded_accounts_data_size();
                match processed_tx {
                    ProcessedTransaction::Executed(executed_tx) => {
                        let details = executed_tx.execution_details;
                        (
                            details.status,
                            Some(executed_tx.loaded_transaction.fee_details.total_fee()),
                            details.log_messages.unwrap_or_default(),
                            units_consumed,
                            loaded_accounts_data_size,
                        )
                    }
                    ProcessedTransaction::FeesOnly(fees_only_tx) => (
                        Err(fees_only_tx.load_error),
                        Some(fees_only_tx.fee_details.total_fee()),
                        Vec::new(),
                        units_consumed,
                        loaded_accounts_data_size,
                    ),
                    ProcessedTransaction::NoOp(no_op_tx) => (
                        Err(no_op_tx.validation_error),
                        None,
                        Vec::new(),
                        units_consumed,
                        loaded_accounts_data_size,
                    ),
                }
            }
            Err(error) => (Err(error), None, Vec::new(), 0, 0),
        };
        let failure_provenance = simulation_failure_provenance(&result, &logs);
        let result_us = result_start.elapsed().as_micros() as u64;
        let metric = |timing_type| execute_timings.metrics[timing_type].0;
        let timings = LeanSimulationTimings {
            account_snapshot_us,
            prepare_batch_us,
            check_us: metric(ExecuteTimingType::CheckUs),
            validate_fees_us: metric(ExecuteTimingType::ValidateFeesUs),
            load_us: metric(ExecuteTimingType::LoadUs),
            execute_us: metric(ExecuteTimingType::ExecuteUs),
            filter_executable_us: metric(ExecuteTimingType::FilterExecutableUs),
            program_cache_us: metric(ExecuteTimingType::ProgramCacheUs),
            collect_balances_us: metric(ExecuteTimingType::CollectBalancesUs),
            collect_logs_us: metric(ExecuteTimingType::CollectLogsUs),
            process_message_us: execute_timings.execute_accessories.process_message_us.0,
            result_us,
        };

        LeanTransactionSimulationResult {
            result,
            units_consumed,
            loaded_accounts_data_size,
            fee,
            failure_provenance,
            timings,
        }
    }

    fn simulate_transactions_unchecked_with_pre_accounts_internal<Tx: TransactionWithMeta>(
        &self,
        transactions: &[Tx],
        pre_accounts: &Vec<Vec<Pubkey>>,
        post_accounts: &Vec<Vec<Pubkey>>,
        log_messages_bytes_limit: Option<usize>,
        mut simulation_program_cache: Option<&mut SimulationProgramCache>,
    ) -> Vec<(
        Vec<KeyedAccountSharedData>, /* pre-accounts */
        TransactionSimulationResult, /* post-simulation result, which also contains the accounts */
        Vec<KeyedAccountSharedData>, /* post-accounts; results are stored in the simulation result, but there's no requirement for the tx being present*/
    )> {
        if transactions.is_empty() {
            return vec![];
        }
        let mut simulation_results = Vec::with_capacity(transactions.len());

        let mut account_overrides = AccountOverrides::default();
        let mut program_cache_for_tx_batch = ProgramCacheForTxBatch::new(self.slot);

        // Pre-load all the account state into account overrides
        for transaction in transactions {
            let account_keys = transaction.account_keys();
            account_overrides.merge(self.get_account_overrides_for_simulation(&account_keys));
            for account in account_keys.iter() {
                if !account_overrides.accounts().contains_key(account)
                    && let Some(account_shared_data) = self.get_account_shared_data(account)
                {
                    account_overrides.set_account(account, Some(account_shared_data));
                }
            }
        }

        // execute each transaction (this could be faster, but the dumb pre-execution accounts logic makes it difficult)
        for (transaction, pre_accounts, post_accounts) in
            izip!(transactions, pre_accounts, post_accounts)
        {
            let mut accounts_pre_loaded = Vec::with_capacity(pre_accounts.len());

            // fill out the pre-accounts from the account overrides or bank
            // shouldn't need to hit the bank unless pre_account isn't in transaction keys
            for pubkey in pre_accounts {
                if let Some(account) = account_overrides.get(pubkey) {
                    accounts_pre_loaded.push((*pubkey, account.clone()));
                } else if let Some(account_shared_data) = self.get_account_shared_data(pubkey) {
                    accounts_pre_loaded.push((*pubkey, account_shared_data));
                } else {
                    accounts_pre_loaded.push((*pubkey, AccountSharedData::default()));
                }
            }

            let number_of_accounts = transaction.account_keys().len();

            let batch = self.prepare_unlocked_batch_from_single_tx(transaction);
            program_cache_for_tx_batch.hit_max_limit = false;
            program_cache_for_tx_batch.loaded_missing = false;
            program_cache_for_tx_batch.merged_modified = false;

            let processing_config = TransactionProcessingConfig {
                account_overrides: Some(&account_overrides),
                log_messages_bytes_limit,
                limit_to_load_programs: true,
                strict_nonce_size_check: true,
                drop_noop_transactions: true,
                drop_bail_out_transactions: true,
                recording_config: ExecutionRecordingConfig {
                    enable_cpi_recording: false,
                    enable_log_recording: true,
                    enable_return_data_recording: true,
                    enable_transaction_balance_recording: true,
                    enable_failure_provenance_recording: false,
                },
                drop_on_failure: true,
                all_or_nothing: true,
            };
            let LoadAndExecuteTransactionsOutput {
                processing_results,
                balance_collector,
                ..
            } = if let Some(cache) = simulation_program_cache.as_deref_mut() {
                self.load_and_execute_transactions_with_simulation_program_cache(
                    &batch,
                    self.max_processing_age()
                        .saturating_sub(MAX_TRANSACTION_FORWARDING_DELAY),
                    &mut ExecuteTimings::default(),
                    &mut TransactionErrorMetrics::default(),
                    processing_config,
                    &mut program_cache_for_tx_batch,
                    cache,
                )
            } else {
                self.load_and_execute_transactions_with_program_cache(
                    &batch,
                    self.max_processing_age()
                        .saturating_sub(MAX_TRANSACTION_FORWARDING_DELAY),
                    &mut ExecuteTimings::default(),
                    &mut TransactionErrorMetrics::default(),
                    processing_config,
                    &mut program_cache_for_tx_batch,
                )
            };

            // Later transactions read these overrides, so write them before the result is consumed.
            match processing_results.last() {
                Some(Ok(ProcessedTransaction::Executed(executed_tx))) => {
                    for (pubkey, account) in executed_tx.loaded_transaction.accounts.iter() {
                        account_overrides.set_account(pubkey, Some(account.clone()));
                    }
                }
                Some(Ok(ProcessedTransaction::FeesOnly(fees_only_tx))) => {
                    for (pubkey, account) in fees_only_tx.rollback_accounts.iter() {
                        account_overrides.set_account(pubkey, Some(account.clone()));
                    }
                }
                Some(Ok(ProcessedTransaction::NoOp(_)) | Err(_)) | None => {}
            }
            let simulation_result =
                Self::simulation_result(processing_results, balance_collector, number_of_accounts);

            let mut accounts_post_loaded = Vec::with_capacity(post_accounts.len());
            for pubkey in post_accounts {
                if let Some(account) = account_overrides.get(pubkey) {
                    accounts_post_loaded.push((*pubkey, account.clone()));
                } else if let Some(account_shared_data) = self.get_account_shared_data(pubkey) {
                    accounts_post_loaded.push((*pubkey, account_shared_data));
                } else {
                    accounts_post_loaded.push((*pubkey, AccountSharedData::default()));
                }
            }

            let is_execution_result_err = simulation_result.result.is_err();
            simulation_results.push((accounts_pre_loaded, simulation_result, accounts_post_loaded));

            // bail out early if the execution result is an error
            if is_execution_result_err {
                break;
            }
        }

        simulation_results
    }
}
