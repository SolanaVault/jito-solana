use {
    super::*,
    crate::tx_submit_api::entry_bytes_tests::{status_channel, with_leader_fixture},
    solana_account::AccountSharedData,
    solana_cost_model::cost_model::CostModel,
    solana_entry::entry::{Entry, next_versioned_entry},
    solana_instruction::{AccountMeta, Instruction},
    solana_ledger::blockstore_processor::{TransactionStatusMessage, process_entries_for_tests},
    solana_program_runtime::{
        declare_process_instruction, program_cache_entry::ProgramCacheEntry,
        solana_sbpf::program::BuiltinFunctionDefinition,
    },
    solana_runtime::installed_scheduler_pool::{
        BankWithScheduler, InstalledSchedulerPool, SchedulingContext,
    },
    solana_unified_scheduler_pool::DefaultSchedulerPool,
};

// Model the final native credit after the client has unwrapped the gain. Keeping a
// writable WSOL account in the message exercises the production profit snapshot.
declare_process_instruction!(MockArb, 150, |ctx| {
    let ix = ctx.transaction_context.get_current_instruction_context()?;
    let amount = u64::from_le_bytes(ix.get_instruction_data()[..8].try_into().unwrap());
    ix.try_borrow_instruction_account(1)?
        .checked_sub_lamports(amount)?;
    let recipient = if ix.get_number_of_instruction_accounts() == 4 {
        3
    } else {
        0
    };
    ix.try_borrow_instruction_account(recipient)?
        .checked_add_lamports(amount)?;
    Ok(())
});

struct Route {
    payment: Arc<Keypair>,
    vault: Pubkey,
    wsol: Pubkey,
}

impl Route {
    fn new() -> Self {
        Self {
            payment: Arc::new(Keypair::new()),
            vault: Pubkey::new_unique(),
            wsol: Pubkey::new_unique(),
        }
    }

    fn install(&self, bank: &Bank, payer: &Keypair) {
        bank.store_account(
            &self.payment.pubkey(),
            &AccountSharedData::new(
                bank.get_minimum_balance_for_rent_exemption(0),
                0,
                &solana_sdk_ids::system_program::id(),
            ),
        );
        bank.add_builtin(
            VAULT_MEV_ARBER_PROGRAM_ID,
            "mock_arb",
            ProgramCacheEntry::new_builtin(MockArb::register),
        );
        bank.store_account(
            &self.vault,
            &AccountSharedData::new(1_000_000_000_000, 0, &VAULT_MEV_ARBER_PROGRAM_ID),
        );
        let mut data = vec![0; 165];
        data[..32].copy_from_slice(spl_token_interface::native_mint::id().as_ref());
        data[32..64].copy_from_slice(payer.pubkey().as_ref());
        data[108] = 1;
        data[109] = 1;
        data[113..121].copy_from_slice(&2_039_280u64.to_le_bytes());
        bank.store_account(
            &self.wsol,
            &AccountSharedData::from(solana_account::Account {
                lamports: 2_039_280,
                data,
                owner: spl_token_interface::id(),
                ..solana_account::Account::default()
            }),
        );
    }

    fn arb(&self, bank: &Bank, payer: &Keypair, gain: u64, id: u64) -> VersionedTransaction {
        self.native_arb(bank, payer, gain, id, true)
    }

    fn native_arb(
        &self,
        bank: &Bank,
        payer: &Keypair,
        gain: u64,
        id: u64,
        paired: bool,
    ) -> VersionedTransaction {
        let mut accounts = vec![
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new(self.vault, false),
            AccountMeta::new(self.wsol, false),
        ];
        if paired {
            accounts.push(AccountMeta::new(self.payment.pubkey(), false));
        }
        let mut config = v1::TransactionConfig::empty();
        config.priority_fee = Some(0);
        config.compute_unit_limit = Some(200_000);
        config.loaded_accounts_data_size_limit = Some(2 * 1024 * 1024);
        let message = v1::Message::try_compile_with_config(
            &payer.pubkey(),
            &[Instruction {
                program_id: VAULT_MEV_ARBER_PROGRAM_ID,
                accounts,
                data: [gain.to_le_bytes(), id.to_le_bytes()].concat(),
            }],
            bank.last_blockhash(),
            config,
        )
        .unwrap();
        VersionedTransaction::try_new(VersionedMessage::V1(message), &[payer]).unwrap()
    }

    fn spl_arb(
        &self,
        bank: &Bank,
        payer: &Keypair,
        gain: u64,
        sequence: u64,
        unwrap: Option<u64>,
    ) -> VersionedTransaction {
        use spl_token_interface::{
            id,
            instruction::{sync_native, unwrap_lamports},
        };
        // Credit the WSOL account and run the actual token program for both
        // SyncNative and the final unwrap. Only the swap is mocked.
        let mut instructions = vec![
            Instruction {
                program_id: VAULT_MEV_ARBER_PROGRAM_ID,
                accounts: vec![
                    AccountMeta::new(self.wsol, false),
                    AccountMeta::new(self.vault, false),
                ],
                data: [gain.to_le_bytes(), sequence.to_le_bytes()].concat(),
            },
            sync_native(&id(), &self.wsol).unwrap(),
        ];
        if let Some(amount) = unwrap {
            instructions.push(
                unwrap_lamports(
                    &id(),
                    &self.wsol,
                    &self.payment.pubkey(),
                    &payer.pubkey(),
                    &[],
                    Some(amount),
                )
                .unwrap(),
            );
        }
        solana_transaction::Transaction::new_signed_with_payer(
            &instructions,
            Some(&payer.pubkey()),
            &[payer],
            bank.last_blockhash(),
        )
        .into()
    }
}

fn run(
    context: &TxApiContext,
    tx: &VersionedTransaction,
    paired: bool,
    simulate: bool,
) -> LeaderSubmitTransactionResult {
    process_tx_with_context(
        context,
        None,
        Some(tx),
        false,
        simulate,
        0,
        None,
        None,
        InternalOptions {
            pay_profit_as_priority_fee: paired,
            quiet: true,
            ..InternalOptions::standard()
        },
    )
    .into_result()
}

#[test]
fn payment_programdata_lock_is_covered_before_execution() {
    let (genesis, payer) = solana_genesis_config::create_genesis_config(10_000_000);
    let mut bank = Bank::new_for_tests(&genesis);
    let feature = agave_feature_set::loaderv3_programdata_size_floor::id();
    Arc::make_mut(&mut bank.feature_set).deactivate(&feature);
    let route = Route::new();
    let mut arb = sanitize_transaction(&bank, route.arb(&bank, &payer, 100_000, 1)).unwrap();
    let payment =
        payment_transaction(&bank, &route.payment, &payer.pubkey(), 5_000, 90_000).unwrap();
    assert!(!payment_locks_covered(&arb, &payment));
    let before = arb.implicit_read_locks().len();
    include_payment_locks(&bank, &mut arb);
    include_payment_locks(&bank, &mut arb);
    assert_eq!(arb.implicit_read_locks().len(), before + 1);
    assert!(payment_locks_covered(&arb, &payment));
    let lock =
        solana_loader_v3_interface::get_program_data_address(&solana_sdk_ids::system_program::id());
    assert!(
        submission_account_locks(&bank, &arb)
            .unwrap()
            .readonly
            .contains(&&lock)
    );
}

#[test]
fn rejects_partial_unwrap_and_withdrawal_of_existing_wsol() {
    for wsol_lamports in [-1, 1, 100_000] {
        let profit = observability::VaultProfit {
            wsol_lamports,
            net_lamports: 100_000,
        };
        assert!(
            payment_amounts(Some(&profit), 100_000, 5_000, 5_000)
                .unwrap_err()
                .contains("unwrap")
        );
    }
}

#[test]
fn rejects_unexplained_trader_delta() {
    for net_lamports in [-5_001, -4_999, 0, 100_000] {
        let profit = observability::VaultProfit {
            wsol_lamports: 0,
            net_lamports,
        };
        assert!(
            payment_amounts(Some(&profit), 100_000, 5_000, 5_000)
                .unwrap_err()
                .contains("debit")
        );
    }
}

#[test]
fn requires_exact_unwrap_with_spl_token() {
    with_leader_fixture(None, true, |mut context, bank, payer, records, _| {
        let route = Route::new();
        route.install(bank, payer);
        context.priority_fee_keypair = Some(route.payment.clone());
        let initial = bank.get_balance(&payer.pubkey());
        let gain = initial * 3;
        let wsol_before = bank.get_account(&route.wsol).unwrap();
        for unwrap in [None, Some(gain - 1), Some(gain)] {
            let tx = route.spl_arb(bank, payer, gain, 0, unwrap);
            let result = run(&context, &tx, true, false);
            if unwrap == Some(gain) {
                assert_eq!(
                    result.status,
                    SubmitTransactionStatus::Success,
                    "{result:?}"
                );
                assert_eq!(
                    result.priority_fee_payment.unwrap().priority_fee_lamports,
                    gain - 10_000
                );
                assert_eq!(records.try_recv().unwrap().transactions.len(), 2);
            } else {
                assert!(
                    result
                        .err
                        .as_deref()
                        .is_some_and(|err| err.contains(if unwrap.is_none() {
                            "separate writable"
                        } else {
                            "unwrap"
                        })),
                    "{result:?}"
                );
                assert!(records.try_recv().is_err());
            }
            assert_eq!(bank.get_balance(&payer.pubkey()), initial);
            assert_eq!(
                bank.get_account(&route.wsol).unwrap().data(),
                wsol_before.data()
            );
        }
    });
}

#[test]
fn post_arb_funding_equal_profits_history_and_replay() {
    let (sender, statuses) = status_channel();
    with_leader_fixture(
        Some(sender),
        true,
        |mut context, bank, payer, records, genesis| {
            let (root, forks) = Bank::new_with_bank_forks_for_tests(genesis);
            let replay =
                Bank::new_from_parent_with_bank_forks(&forks, root.clone(), *root.leader(), 1);
            let reserve = bank.get_minimum_balance_for_rent_exemption(0);
            let route = Route::new();
            route.install(bank, payer);
            route.install(&replay, payer);
            context.priority_fee_keypair = Some(route.payment.clone());
            let initial = bank.get_balance(&payer.pubkey());
            let base = bank.fee_structure().lamports_per_signature;
            let gain = initial * 3;
            assert!(base > 0);
            let mut previous = None;
            let pool = DefaultSchedulerPool::new_for_verification(Some(2), None, None, None, None);
            let mut previous_hash = replay.last_blockhash();
            for id in 0..2 {
                let tx = route.arb(bank, payer, gain, id);
                let before = bank.entry_bytes_budget().consumed();
                let result = run(&context, &tx, true, false);
                assert_eq!(
                    result.status,
                    SubmitTransactionStatus::Success,
                    "{result:?}"
                );
                let payment = result.priority_fee_payment.unwrap();
                assert_eq!(payment.priority_fee_lamports, gain - 2 * base);
                assert_eq!(result.net_profit_lamports, Some((gain - base) as i64));
                assert_ne!(previous.replace(payment.signature), Some(payment.signature));
                let record = records.try_recv().unwrap();
                assert!(records.try_recv().is_err());
                assert!(!record.reschedule_on_sad_handover);
                assert_eq!(record.transactions.len(), 2);
                assert_eq!(record.transactions[0], tx);
                assert_eq!(record.transactions[1].signatures, vec![payment.signature]);
                for tx in &record.transactions {
                    verify_versioned_transaction(&replay, tx).unwrap();
                }
                let size = wincode::serialized_size(&vec![Entry {
                    num_hashes: 1,
                    hash: record.mixin,
                    transactions: record.transactions.clone(),
                }])
                .unwrap();
                assert_eq!(bank.entry_bytes_budget().consumed() - before, size);
                let Ok(TransactionStatusMessage::Batch((status, _))) = statuses.try_recv() else {
                    panic!("missing paired status");
                };
                assert_eq!(
                    status.transaction_indexes,
                    vec![2 * id as usize, 2 * id as usize + 1]
                );
                assert_eq!(status.transactions.len(), 2);
                assert_eq!(status.transactions[1].signature(), &payment.signature);
                let credit = reserve + gain;
                let index = tx
                    .message
                    .static_account_keys()
                    .iter()
                    .position(|k| k == &route.payment.pubkey())
                    .unwrap();
                assert_eq!(status.balances.post_balances[0][0], initial - base);
                assert_eq!(status.balances.post_balances[0][index], credit);
                assert_eq!(
                    status.balances.pre_balances[1][..2],
                    [credit, initial - base]
                );
                assert_eq!(status.balances.post_balances[1][..2], [reserve, initial]);
                assert_eq!(
                    status.commit_results[0]
                        .as_ref()
                        .unwrap()
                        .fee_details
                        .prioritization_fee(),
                    0
                );
                assert_eq!(bank.get_balance(&route.payment.pubkey()), reserve);
                assert_eq!(
                    status.commit_results[1]
                        .as_ref()
                        .unwrap()
                        .fee_details
                        .prioritization_fee(),
                    payment.priority_fee_lamports
                );
                // Both transactions write the same wallets. Replay must preserve their order.
                let entry = next_versioned_entry(&previous_hash, 1, record.transactions);
                previous_hash = entry.hash;
                let scheduler = pool
                    .take_scheduler(SchedulingContext::new(replay.clone()))
                    .unwrap();
                let scheduled = BankWithScheduler::new(replay.clone(), Some(scheduler));
                process_entries_for_tests(&scheduled, vec![entry]).unwrap();
                for signature in [&tx.signatures[0], &payment.signature] {
                    assert_eq!(replay.get_signature_status(signature), Some(Ok(())));
                }
                assert_eq!(bank.get_balance(&payer.pubkey()), initial);
                for key in [
                    payer.pubkey(),
                    route.vault,
                    route.wsol,
                    route.payment.pubkey(),
                ] {
                    assert_eq!(bank.get_account(&key), replay.get_account(&key));
                }
                let fees = bank.get_collector_fee_details();
                assert_eq!(fees.total_transaction_fee(), (id + 1) * gain);
                assert_eq!(fees.total_priority_fee(), (id + 1) * (gain - 2 * base));
                assert_eq!(fees, replay.get_collector_fee_details());
                assert_eq!(bank.signature_count(), replay.signature_count());
                assert_eq!(bank.transaction_count(), replay.transaction_count());
                assert_eq!(
                    bank.read_cost_tracker().unwrap().transaction_count(),
                    2 * (id + 1)
                );
            }
            let duplicate = route.arb(bank, payer, gain, 0);
            let result = run(&context, &duplicate, true, false);
            assert_ne!(result.status, SubmitTransactionStatus::Success);
            assert!(result.priority_fee_payment.is_none());
            assert!(records.try_recv().is_err());
            assert!(statuses.try_recv().is_err());
            bank.freeze();
            replay.freeze();
            assert_eq!(bank.hash(), replay.hash());
        },
    );
}

#[test]
fn signed_payments_fail_without_the_arb_and_exact_drain_is_never_recorded() {
    with_leader_fixture(None, true, |mut context, bank, payer, records, genesis| {
        let (root, forks) = Bank::new_with_bank_forks_for_tests(genesis);
        let other = Bank::new_from_parent_with_bank_forks(&forks, root.clone(), *root.leader(), 1);
        let route = Route::new();
        route.install(bank, payer);
        route.install(&other, payer);
        let wallet = route.payment.pubkey();
        context.priority_fee_keypair = Some(route.payment.clone());
        let reserve = bank.get_minimum_balance_for_rent_exemption(0);
        let base = bank.fee_structure().lamports_per_signature;
        let tx = |net| route.arb(bank, payer, net + base, net);
        for net in [base + 1, reserve - 1, reserve + 1, 30_000_000] {
            let result = run(&context, &tx(net), true, false);
            assert_eq!(
                result.status,
                SubmitTransactionStatus::Success,
                "{result:?}"
            );
            let payment = records.try_recv().unwrap().transactions.pop().unwrap();
            assert_eq!(
                payment.signatures,
                vec![result.priority_fee_payment.unwrap().signature]
            );
            assert_eq!(
                payment.message.static_account_keys(),
                &[wallet, payer.pubkey(), solana_sdk_ids::system_program::id()]
            );
            verify_versioned_transaction(&other, &payment).unwrap();
            let err = if net < reserve {
                TransactionError::InsufficientFundsForRent { account_index: 0 }
            } else {
                TransactionError::InsufficientFundsForFee
            };
            assert_eq!(
                other.try_process_entry_transactions([payment]).unwrap(),
                vec![Err(err)]
            );
            assert_eq!(other.get_balance(&wallet), reserve);
            assert_eq!(other.get_collector_fee_details().total_transaction_fee(), 0);
            assert_eq!(bank.get_balance(&wallet), reserve);
        }
        let before = bank.get_balance(&route.vault);
        let result = run(&context, &tx(reserve), true, false);
        assert!(result.err.unwrap().contains("independently"));
        assert!(result.priority_fee_payment.is_none());
        assert_eq!(bank.get_balance(&route.vault), before);
        assert!(records.try_recv().is_err());

        // The fee can drain a system account to zero. A subsequent failed
        // reimbursement does not roll back that debit.
        let drain = payment_transaction(
            &other,
            &route.payment,
            &payer.pubkey(),
            base,
            reserve - base,
        )
        .unwrap();
        let outcomes = other
            .try_process_entry_transactions([drain.to_versioned_transaction()])
            .unwrap();
        assert!(
            matches!(
                outcomes.as_slice(),
                [Err(TransactionError::InstructionError(0, _))]
            ),
            "{outcomes:?}"
        );
        assert_eq!(other.get_balance(&wallet), 0);
        assert_eq!(
            other.get_collector_fee_details().total_transaction_fee(),
            reserve
        );
    });
}

#[test]
fn payment_wallet_requires_exact_rent_and_plain_system_ownership() {
    with_leader_fixture(None, true, |mut context, bank, payer, records, _| {
        let route = Route::new();
        route.install(bank, payer);
        context.priority_fee_keypair = Some(route.payment.clone());
        let wallet = route.payment.pubkey();
        let reserve = bank.get_minimum_balance_for_rent_exemption(0);
        let system = solana_sdk_ids::system_program::id();
        let tx = route.arb(bank, payer, 1_000_000, 1);
        for (lamports, owner) in [
            (reserve + 1, system),
            (reserve - 1, system),
            (reserve, Pubkey::new_unique()),
            (0, system),
        ] {
            bank.store_account(&wallet, &AccountSharedData::new(lamports, 0, &owner));
            let result = run(&context, &tx, true, false);
            assert_eq!(
                result.status,
                SubmitTransactionStatus::ExecutionFailed,
                "{result:?}"
            );
            assert!(result.priority_fee_payment.is_none());
            assert!(records.try_recv().is_err());
            assert_eq!(bank.get_balance(&wallet), lamports);
            assert_eq!(bank.get_collector_fee_details().total_transaction_fee(), 0);
        }
    });
}

#[test]
fn failures_leave_no_arb_payment_status_or_cost() {
    let (sender, statuses) = status_channel();
    with_leader_fixture(
        Some(sender),
        true,
        |mut context, bank, payer, mut records, _| {
            let route = Route::new();
            route.install(bank, payer);
            let base = bank.fee_structure().lamports_per_signature;
            let tx = route.arb(bank, payer, 1_000_000, 1);
            let payer_before = bank.get_balance(&payer.pubkey());
            let vault_before = bank.get_balance(&route.vault);
            let rejected = |context: &TxApiContext, tx: &VersionedTransaction, reason: &str| {
                let result = run(context, tx, true, false);
                assert_ne!(result.status, SubmitTransactionStatus::Success);
                assert!(
                    result.err.as_deref().is_some_and(|s| s.contains(reason)),
                    "{result:?}"
                );
                assert!(result.priority_fee_payment.is_none());
                assert_eq!(bank.get_balance(&payer.pubkey()), payer_before);
                assert_eq!(bank.get_collector_fee_details().total_transaction_fee(), 0);
                assert_eq!(bank.get_balance(&route.vault), vault_before);
                assert_eq!(bank.read_cost_tracker().unwrap().block_cost(), 0);
                assert_eq!(bank.read_cost_tracker().unwrap().transaction_count(), 0);
                assert!(bank.get_signature_status(&tx.signatures[0]).is_none());
                assert!(statuses.try_recv().is_err());
            };
            rejected(&context, &tx, "not configured");
            context.priority_fee_keypair = Some(Arc::new(Keypair::new()));
            rejected(&context, &tx, "separate writable");
            context.priority_fee_keypair = Some(Arc::new(payer.insecure_clone()));
            rejected(&context, &tx, "separate writable");
            context.priority_fee_keypair = Some(route.payment.clone());
            rejected(&context, &route.arb(bank, payer, base * 2, 2), "base fee");
            rejected(&context, &route.arb(bank, payer, 0, 3), "reimburse");
            let mut priced = tx.message.clone();
            let VersionedMessage::V1(msg) = &mut priced else {
                unreachable!()
            };
            msg.config.priority_fee = Some(123);
            let priced = VersionedTransaction::try_new(priced, &[payer]).unwrap();
            rejected(&context, &priced, "leave all priority");
            let other = solana_system_transaction::transfer(
                payer,
                &route.payment.pubkey(),
                100,
                bank.last_blockhash(),
            );
            rejected(&context, &other.into(), "unknown Vault arb profit");
            let simulated = run(&context, &tx, true, true);
            assert_eq!(simulated.status, SubmitTransactionStatus::Success);
            assert!(simulated.priority_fee_payment.is_none());
            assert_eq!(bank.entry_bytes_budget().consumed(), 0);
            let arb = sanitize_transaction(bank, tx.clone()).unwrap();
            let cost = CostModel::calculate_cost(&arb, &bank.feature_set).sum();
            let limits = bank.read_cost_tracker().unwrap().get_limits();
            let mut tight = limits;
            tight.block_cost = cost;
            bank.write_cost_tracker().unwrap().set_limits(tight);
            rejected(&context, &tx, "payment admission");
            bank.write_cost_tracker().unwrap().set_limits(limits);
            assert_eq!(bank.entry_bytes_budget().consumed(), 0);
            assert!(records.try_recv().is_err());
            records.shutdown();
            rejected(&context, &tx, "recorder");
            assert!(records.try_recv().is_err());
        },
    );
}

#[test]
fn pair_must_fit_even_if_arb_alone_fits() {
    with_leader_fixture(None, true, |mut context, bank, payer, records, _| {
        let route = Route::new();
        route.install(bank, payer);
        context.priority_fee_keypair = Some(route.payment.clone());
        let tx = route.arb(bank, payer, 1_000_000, 1);
        let size = SERIALIZED_ENTRIES_OVERHEAD + wincode::serialized_size(&tx).unwrap();
        let budget = bank.entry_bytes_budget();
        budget.reserve(budget.slot_limit() - size).unwrap();
        let result = run(&context, &tx, true, false);
        assert_eq!(
            result.status,
            SubmitTransactionStatus::EntryBytesLimitExceeded
        );
        assert!(records.try_recv().is_err());
        assert_eq!(bank.read_cost_tracker().unwrap().block_cost(), 0);
        let result = run(&context, &tx, false, false);
        assert_eq!(result.status, SubmitTransactionStatus::Success);
        assert!(result.priority_fee_payment.is_none());
        let record = records.try_recv().unwrap();
        assert_eq!(record.transactions, vec![tx]);
        assert!(record.reschedule_on_sad_handover);
    });
}

#[test]
#[ignore = "release microbenchmark"]
fn benchmark_vault_priority_fee_latency() {
    const WARMUP: u64 = 100;
    const SAMPLES: u64 = 1000;
    for (with_unwrap, prepared, history) in [
        (false, false, false),
        (false, false, true),
        (false, true, false),
        (false, true, true),
        (true, false, true),
        (true, true, true),
    ] {
        let (sender, statuses) = status_channel();
        with_leader_fixture(
            history.then_some(sender),
            true,
            |mut context, bank, payer, records, _| {
                let route = Route::new();
                route.install(bank, payer);
                context.priority_fee_keypair = Some(route.payment.clone());
                let mut timings = [Vec::new(), Vec::new()];
                for id in 0..(WARMUP + SAMPLES) {
                    for paired in [id % 2 == 0, id % 2 != 0] {
                        let sequence = id * 2 + u64::from(paired);
                        let tx = if with_unwrap {
                            route.spl_arb(
                                bank,
                                payer,
                                1_000_000,
                                sequence,
                                paired.then_some(1_000_000),
                            )
                        } else {
                            route.native_arb(bank, payer, 1_000_000, sequence, paired)
                        };
                        let wire = wincode::serialize(&tx).unwrap();
                        let start = Instant::now();
                        let result = process_tx_with_context(
                            &context,
                            (!prepared).then_some(wire.as_slice()),
                            prepared.then_some(&tx),
                            prepared,
                            false,
                            0,
                            None,
                            None,
                            InternalOptions {
                                pay_profit_as_priority_fee: paired,
                                quiet: prepared,
                                ..InternalOptions::standard()
                            },
                        )
                        .into_result();
                        let duration = start.elapsed();
                        assert_eq!(
                            result.status,
                            SubmitTransactionStatus::Success,
                            "{result:?}"
                        );
                        assert_eq!(result.priority_fee_payment.is_some(), paired);
                        assert_eq!(
                            records.try_recv().unwrap().transactions.len(),
                            1 + usize::from(paired)
                        );
                        if history {
                            assert!(statuses.try_recv().is_ok());
                        }
                        if id >= WARMUP {
                            timings[usize::from(paired)].push(duration);
                        }
                    }
                }
                for (label, values) in ["wallet", "paired"].into_iter().zip(&mut timings) {
                    values.sort_unstable();
                    let us = |percent: usize| {
                        values[(values.len() * percent / 100) - 1].as_secs_f64() * 1e6
                    };
                    eprintln!(
                        "unwrap={with_unwrap} prepared={prepared} history={history} {label} \
                         n={SAMPLES} p50={:.2}us p95={:.2}us p99={:.2}us",
                        us(50),
                        us(95),
                        us(99)
                    );
                }
            },
        );
    }
}
