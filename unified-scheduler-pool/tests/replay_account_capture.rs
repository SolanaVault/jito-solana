use {
    solana_cost_model::cost_tracker::CostTrackerLimits,
    solana_ledger::blockstore_processor::{
        TransactionWithAccountsHooks, install_transaction_with_accounts_hooks,
    },
    solana_pubkey::Pubkey,
    solana_runtime::{
        bank::Bank,
        genesis_utils::create_genesis_config,
        installed_scheduler_pool::{BankWithScheduler, InstalledSchedulerPool, SchedulingContext},
    },
    solana_runtime_transaction::runtime_transaction::ReplayTransaction,
    solana_system_transaction::transfer,
    solana_transaction_error::TransactionError,
    solana_unified_scheduler_pool::DefaultSchedulerPool,
};

// The ledger hooks are process-wide and can only be installed once.
#[test]
fn replay_publishes_captured_accounts_only_after_cost_acceptance() {
    let (sender, receiver) = crossbeam_channel::unbounded();
    install_transaction_with_accounts_hooks(TransactionWithAccountsHooks {
        notifier: Box::new(move |batch| sender.send(batch).unwrap()),
        should_notify: Box::new(|| true),
        filter_version: Box::new(|| 1),
        account_filter: Box::new(|_, _, _| true),
    })
    .unwrap();

    let genesis = create_genesis_config(10_000);
    let pool = DefaultSchedulerPool::new_for_verification(Some(1), None, None, None, None);
    for (block_limit, expected) in [
        (1, Err(TransactionError::WouldExceedMaxBlockCostLimit)),
        (u64::MAX, Ok(())),
    ] {
        let (bank, _forks) = Bank::new_with_bank_forks_for_tests(&genesis.genesis_config);
        bank.write_cost_tracker()
            .unwrap()
            .set_limits(CostTrackerLimits::new(u64::MAX, block_limit, u64::MAX));
        let recipient = Pubkey::new_unique();
        let tx = ReplayTransaction::from(transfer(
            &genesis.mint_keypair,
            &recipient,
            2,
            bank.last_blockhash(),
        ));
        let scheduler = pool
            .take_scheduler(SchedulingContext::new(bank.clone()))
            .unwrap();
        scheduler.schedule_execution(tx, 7).unwrap();
        let bank = BankWithScheduler::new(bank, Some(scheduler));
        assert_eq!(bank.wait_for_completed_scheduler().unwrap().0, expected);

        let coverage = receiver.try_recv().unwrap();
        assert!(coverage.transactions.is_empty());
        assert_eq!(coverage.transaction_index, [Some(7)]);
        if expected.is_ok() {
            let captured = receiver.try_recv().unwrap();
            assert_eq!(captured.transaction_index, [Some(7)]);
            assert_eq!(captured.transactions.len(), 1);
            assert!(
                captured.writable_accounts[0]
                    .iter()
                    .any(|account| account.pubkey == recipient)
            );
            assert!(captured.replay_commit_to_cost_gate_us.is_some());
        }
        assert!(receiver.try_recv().is_err());
    }
}
