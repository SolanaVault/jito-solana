//! Vault-only settlement. Both executions are speculative until the caller records
//! the ordered pair. The arb's real account locks stay held through the single commit.
use {
    super::*,
    solana_cost_model::transaction_cost::TransactionCost,
    solana_message::{SimpleAddressLoader, VersionedMessage, v1},
    solana_runtime::bank::{LoadAndExecuteTransactionsOutput, TxExecutionGuard},
    solana_svm::account_overrides::AccountOverrides,
    solana_transaction::sanitized::MessageHash,
};

type Tx = RuntimeTransaction<SanitizedTransaction>;

/// A recorder retry releases the payment's cost reservation and reprices the next
/// execution. The original arb's reservation is managed by the outer retry loop.
pub(super) struct PendingPair<'a> {
    bank: &'a Bank,
    pub transactions: [Tx; 2],
    pub receipt: PriorityFeePayment,
    pub net_lamports: i64,
    pub cost: Option<Result<TransactionCost, TransactionError>>,
}

impl Drop for PendingPair<'_> {
    fn drop(&mut self) {
        if let Some(cost) = &self.cost {
            QosService::remove_or_update_costs(
                std::iter::once(&self.transactions[1]),
                std::iter::once(cost),
                None,
                self.bank,
            );
        }
    }
}

// Before the ProgramData feature activates, every account key gets an
// implicit read lock. The two wallets are already in TX1. Include the
// System Program's derived lock before bundle checks and bank locking.
pub(super) fn include_payment_locks(bank: &Bank, arb: &mut Tx) {
    if !bank.feature_set.snapshot().loaderv3_programdata_size_floor {
        arb.add_programdata_read_lock(&solana_sdk_ids::system_program::id());
    }
}

fn payment_locks_covered(arb: &Tx, payment: &Tx) -> bool {
    payment.implicit_read_locks().iter().all(|key| {
        arb.implicit_read_locks().contains(key)
            || arb.message().account_keys().iter().any(|k| k == key)
    })
}

fn payment_transaction(
    bank: &Bank,
    signer: &Keypair,
    trader: &Pubkey,
    reimbursement: u64,
    priority_fee: u64,
) -> Result<Tx, String> {
    // Equal profits and blockhashes must still produce distinct messages. Use
    // the low bits of two fixed-width resource limits as a sequence number.
    // The minimum CU limit covers a single native System Program transfer.
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let id = SEQUENCE.fetch_add(1, Ordering::Relaxed) as u32;
    let mut config = v1::TransactionConfig::empty();
    config.priority_fee = Some(priority_fee);
    config.compute_unit_limit = Some(500 + (id & 1023));
    config.loaded_accounts_data_size_limit = Some(1024 + ((id >> 10) & 16383));
    let refund =
        solana_system_interface::instruction::transfer(&signer.pubkey(), trader, reimbursement);
    let message = v1::Message::try_compile_with_config(
        &signer.pubkey(),
        &[refund],
        bank.last_blockhash(),
        config,
    )
    .map_err(|e| format!("payment compile: {e:?}"))?;
    let tx = VersionedTransaction::try_new(VersionedMessage::V1(message), &[signer])
        .map_err(|e| format!("payment signing: {e}"))?;
    sanitize_transaction(bank, tx).map_err(|e| format!("payment sanitize: {e:?}"))
}

/// Return the debit charged *before* TX2 executes and its priority component.
/// The separate transfer in TX2 returns only TX1's actual fee to its signer.
fn payment_amounts(
    profit: Option<&observability::VaultProfit>,
    gross: u64,
    reimbursement: u64,
    payment_base_fee: u64,
) -> Result<(u64, u64), String> {
    let profit = profit.ok_or("unknown Vault arb profit")?;
    if profit.wsol_lamports != 0 {
        return Err("Vault arb must unwrap its WSOL gain before payment".into());
    }
    if i128::from(profit.net_lamports) != -i128::from(reimbursement) {
        return Err("Vault trader's SOL debit must equal the arb fee".into());
    }
    let net = gross
        .checked_sub(reimbursement)
        .ok_or("Vault gain cannot reimburse the arb fee")?;
    let priority_fee = net
        .checked_sub(payment_base_fee)
        .filter(|&fee| fee > 0)
        .ok_or("Vault profit does not cover the payment base fee")?;
    Ok((net, priority_fee))
}

pub(super) fn prepare<'a>(
    bank: &'a Bank,
    guard: &TxExecutionGuard<'_>,
    signer: &Keypair,
    arb: &Tx,
    profit: Option<&observability::VaultProfit>,
    output: &mut LoadAndExecuteTransactionsOutput,
    timings: &mut ExecuteTimings,
) -> Result<PendingPair<'a>, String> {
    let payer = signer.pubkey();
    // TX1 still holds the payment write lock. The bank contains its untouched
    // starting balance while the execution result contains the speculative credit.
    let reserve = bank.get_minimum_balance_for_rent_exemption(0);
    let mut before = bank
        .get_account(&payer)
        .ok_or("missing Vault payment wallet")?;
    let plain_wallet = |account: &solana_account::AccountSharedData| {
        solana_sdk_ids::system_program::check_id(account.owner())
            && account.data().is_empty()
            && !account.executable()
    };
    if !plain_wallet(&before) || before.lamports() != reserve {
        return Err("Vault payment wallet must hold exactly the rent-exempt minimum in a plain system account".into());
    }
    let arb_loaded = &output.processing_results[0]
        .processed_transaction()
        .and_then(|tx| tx.executed_transaction())
        .ok_or("missing Vault arb execution")?
        .loaded_transaction;
    if arb_loaded.fee_details.prioritization_fee() != 0 {
        return Err("Vault arb must leave all priority fees to TX2".into());
    }
    let reimbursement = arb_loaded.fee_details.total_fee();
    let trader = arb.message().fee_payer();
    let trader_after = arb_loaded
        .accounts
        .first()
        .filter(|(key, account)| key == trader && plain_wallet(account))
        .map(|(_, account)| account)
        .ok_or("invalid Vault trader account")?;
    let trader_before = trader_after
        .lamports()
        .checked_add(reimbursement)
        .ok_or("Vault trader balance overflow")?;
    let post_arb = arb_loaded
        .accounts
        .iter()
        .find(|(key, _)| *key == payer)
        .map(|(_, account)| account)
        .filter(|account| plain_wallet(account))
        .ok_or("missing or invalid post-arb payment wallet")?;
    let gross = post_arb
        .lamports()
        .checked_sub(reserve)
        .ok_or("negative Vault profit")?;
    let (net, priority_fee_lamports) = payment_amounts(
        profit,
        gross,
        reimbursement,
        bank.fee_structure().lamports_per_signature,
    )?;
    let net_lamports = i64::try_from(net).map_err(|_| "Vault profit overflow")?;

    // Check the fee alone. A later transfer failure cannot undo a fee debit.
    // Reject before signing if that debit could succeed without TX1's credit.
    // In particular a system account can pay its entire reserve down to zero.
    match solana_svm::account_loader::validate_fee_payer(
        &mut before,
        0,
        &mut TransactionErrorMetrics::default(),
        &bank.rent_collector().rent,
        net,
        bank.feature_set
            .snapshot()
            .relax_post_exec_min_balance_check,
    ) {
        Err(
            TransactionError::InsufficientFundsForRent { .. }
            | TransactionError::InsufficientFundsForFee,
        ) => (),
        Ok(()) => return Err("Vault payment could execute independently".into()),
        Err(err) => return Err(format!("invalid Vault payment wallet: {err:?}")),
    }
    let payment = payment_transaction(bank, signer, trader, reimbursement, priority_fee_lamports)?;
    // The outer batch holds both wallet write locks. The only other key
    // is the read-only System Program, which the bank reserves against writes.
    let message = payment.message();
    let keys = message.account_keys();
    let system = solana_sdk_ids::system_program::id();
    if keys.len() != 3
        || keys[0] != payer
        || keys[1] != *trader
        || keys[2] != system
        || !message.is_writable(1)
        || message.is_writable(2)
        || !bank.get_reserved_account_keys().contains(&system)
        || !payment_locks_covered(arb, &payment)
    {
        return Err("unexpected Vault payment accounts".into());
    }
    // Use both speculative post-images: a refund against the original bank
    // balance would credit the trader twice when the pair commits.
    let mut overrides = AccountOverrides::default();
    overrides.set_account(&payer, Some(post_arb.clone()));
    overrides.set_account(trader, Some(trader_after.clone()));
    let mut payment_output = guard.load_and_execute_transactions(
        &bank.prepare_unlocked_batch_from_single_tx(&payment),
        bank.max_processing_age(),
        timings,
        &mut TransactionErrorMetrics::default(),
        TransactionProcessingConfig {
            account_overrides: Some(&overrides),
            limit_to_load_programs: true,
            recording_config: ExecutionRecordingConfig {
                enable_transaction_balance_recording: output.balance_collector.is_some(),
                ..ExecutionRecordingConfig::new_single_setting(false)
            },
            drop_on_failure: true,
            all_or_nothing: true,
            strict_nonce_size_check: true,
            drop_noop_transactions: true,
            drop_bail_out_transactions: true,
            ..TransactionProcessingConfig::default()
        },
    );
    let [result] = payment_output.processing_results.as_slice() else {
        return Err("missing payment execution result".into());
    };
    result
        .flattened_result()
        .map_err(|e| format!("Vault payment execution: {e:?}"))?;
    let loaded = &result
        .processed_transaction()
        .and_then(|tx| tx.executed_transaction())
        .ok_or("Vault payment did not execute")?
        .loaded_transaction;
    if loaded.fee_details.prioritization_fee() != priority_fee_lamports
        || loaded.fee_details.total_fee() != net
        || loaded.accounts[0].1.lamports() != reserve
        || loaded.accounts[1].1.lamports() != trader_before
    {
        return Err("Vault payment fee or wallet balance mismatch".into());
    }

    // The lock-holding batch borrows arb. Build the contiguous commit slice
    // with the exact same resolved addresses, without looking up ALTs again.
    let mut first = RuntimeTransaction::<SanitizedTransaction>::try_create(
        arb.to_versioned_transaction(),
        MessageHash::Precomputed(*arb.message_hash()),
        Some(false),
        SimpleAddressLoader::Enabled(arb.get_loaded_addresses()),
        bank.get_reserved_account_keys(),
    )
    .map_err(|e| format!("Vault payment pair: {e:?}"))?;
    if !bank.feature_set.snapshot().loaderv3_programdata_size_floor {
        first.load_implicit_read_locks();
    }
    let receipt = PriorityFeePayment {
        signature: *payment.signature(),
        priority_fee_lamports,
    };
    let (mut costs, _) = QosService::select_and_accumulate_transaction_costs(
        bank,
        slice::from_ref(&payment),
        std::iter::once(Ok(())),
    );
    let cost = costs
        .pop()
        .expect("one cost per transaction")
        .map_err(|e| format!("Vault payment admission: {e:?}"))?;
    let pending = PendingPair {
        bank,
        transactions: [first, payment],
        receipt,
        net_lamports,
        cost: Some(Ok(cost)),
    };
    match (
        &mut output.balance_collector,
        payment_output.balance_collector,
    ) {
        (Some(arb), Some(payment)) => arb.append(payment),
        (None, None) => (),
        _ => return Err("Vault payment missing status balances".into()),
    }
    output
        .processing_results
        .append(&mut payment_output.processing_results);
    let counts = &mut output.processed_counts;
    let next = payment_output.processed_counts;
    counts.processed_transactions_count += next.processed_transactions_count;
    counts.processed_non_vote_transactions_count += next.processed_non_vote_transactions_count;
    counts.processed_with_successful_result_count += next.processed_with_successful_result_count;
    counts.signature_count += next.signature_count;
    Ok(pending)
}

#[cfg(test)]
mod tests;
