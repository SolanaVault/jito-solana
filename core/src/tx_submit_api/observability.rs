//! Vault-only accounting and diagnostics, kept apart from admission and execution policy.
use super::*;

const NATIVE_MINT: Pubkey = solana_pubkey::pubkey!("So11111111111111111111111111111111111111112");

#[derive(Debug, PartialEq, Eq)]
pub(super) struct VaultProfit {
    pub wsol_lamports: i64,
    pub net_lamports: i64,
}

/// Read under the transaction's account locks, immediately before execution. Account position
/// is deliberately irrelevant: snapshot/guard instructions and swap envelopes have different
/// layouts. Only writable WSOL accounts controlled by this transaction's fee payer count.
pub(super) struct VaultProfitSnapshot {
    payer: Pubkey,
    keys: Vec<Pubkey>,
    payer_lamports: u64,
    wsol_amount: i128,
    has_wsol: bool,
}

impl VaultProfitSnapshot {
    pub fn capture(bank: &Bank, tx: &RuntimeTransaction<SanitizedTransaction>) -> Option<Self> {
        Self::capture_for_program(bank, tx, settlement_program_id()?)
    }

    fn capture_for_program(
        bank: &Bank,
        tx: &RuntimeTransaction<SanitizedTransaction>,
        program_id: Pubkey,
    ) -> Option<Self> {
        let message = tx.message();
        if !message
            .program_instructions_iter()
            .any(|(program, _)| *program == program_id)
        {
            return None;
        }
        let payer = *message.fee_payer();
        let keys: Vec<_> = message
            .account_keys()
            .iter()
            .enumerate()
            .filter(|(index, _)| message.is_writable(*index))
            .map(|(_, key)| *key)
            .collect();
        let mut snapshot = Self {
            payer,
            keys,
            payer_lamports: 0,
            wsol_amount: 0,
            has_wsol: false,
        };
        for key in &snapshot.keys {
            if let Some(account) = bank.get_account(key) {
                if *key == payer {
                    snapshot.payer_lamports = account.lamports();
                }
                if let Some(amount) = owned_wsol_amount(&account, &payer) {
                    snapshot.has_wsol = true;
                    snapshot.wsol_amount += i128::from(amount);
                }
            }
        }
        Some(snapshot)
    }

    pub fn finish(
        &self,
        accounts: &[(Pubkey, solana_account::AccountSharedData)],
    ) -> Option<VaultProfit> {
        let mut payer_lamports = None;
        let mut wsol_amount = 0i128;
        let mut has_wsol = self.has_wsol;
        for key in &self.keys {
            // Missing post images are unknown, never zero profit. Closed/new accounts have
            // explicit zero/pre or post images and are handled by the same arithmetic.
            let (_, account) = accounts.iter().find(|(address, _)| address == key)?;
            if *key == self.payer {
                payer_lamports = Some(account.lamports());
            }
            if let Some(amount) = owned_wsol_amount(account, &self.payer) {
                has_wsol = true;
                wsol_amount += i128::from(amount);
            }
        }
        if !has_wsol {
            return None;
        }
        let wsol_delta = wsol_amount - self.wsol_amount;
        Some(VaultProfit {
            wsol_lamports: wsol_delta.try_into().ok()?,
            net_lamports: (wsol_delta + i128::from(payer_lamports?)
                - i128::from(self.payer_lamports))
            .try_into()
            .ok()?,
        })
    }
}

fn owned_wsol_amount(account: &impl ReadableAccount, payer: &Pubkey) -> Option<u64> {
    let (mint, owner, amount) = token_account_mint_owner_and_amount(account)?;
    (mint == NATIVE_MINT && owner == *payer).then_some(amount)
}

/// The runtime proves the top-level instruction and custom error. Retained stable logs add
/// the observed failure chain and guard emitter; absent/truncated logs leave those unknown.
/// A caught CPI failure followed by a different outer error must not be attributed to the CPI.
pub(super) fn submit_failure_provenance(
    error: &TransactionError,
    tx: &RuntimeTransaction<SanitizedTransaction>,
    logs: &[String],
) -> Option<LeaderSubmitFailureProvenance> {
    let TransactionError::InstructionError(index, instruction_error) = error else {
        return None;
    };
    let instruction = tx.message().instructions().get(usize::from(*index))?;
    let instruction_program_id = *tx
        .message()
        .account_keys()
        .get(usize::from(instruction.program_id_index))?;
    let mut result = LeaderSubmitFailureProvenance {
        instruction_index: Some(u32::from(*index)),
        instruction_program_id: Some(instruction_program_id),
        instruction_discriminator: instruction
            .data
            .get(..8)
            .and_then(|bytes| bytes.try_into().ok()),
        custom_error: match instruction_error {
            solana_instruction_error::InstructionError::Custom(code) => Some(*code),
            _ => None,
        },
        failed_program_id: None,
        profit_guard_program_id: None,
    };
    #[derive(Default)]
    struct Frame {
        program: Pubkey,
        guard: Option<Pubkey>,
        child: Option<(String, Pubkey, Option<Pubkey>)>,
    }
    let mut stack: Vec<Frame> = Vec::new();
    for log in logs {
        if let Some((program, depth)) = log
            .strip_prefix("Program ")
            .and_then(|line| line.split_once(" invoke ["))
        {
            if let (Ok(program), Some(depth)) = (
                program.parse::<Pubkey>(),
                depth
                    .strip_suffix(']')
                    .and_then(|s| s.parse::<usize>().ok()),
            ) {
                if depth == 0 {
                    continue;
                }
                stack.truncate(depth - 1);
                if let Some(parent) = stack.last_mut() {
                    parent.child = None;
                }
                stack.push(Frame {
                    program,
                    ..Frame::default()
                });
            }
            continue;
        }
        if log
            .strip_prefix("Program log: ")
            .is_some_and(solana_svm_log_collector::is_failure_marker)
        {
            if let Some(frame) = stack.last_mut() {
                frame.guard = Some(frame.program);
            }
            continue;
        }
        let Some((program, outcome)) = log
            .strip_prefix("Program ")
            .and_then(|line| line.split_once(' '))
        else {
            continue;
        };
        let Ok(program) = program.parse::<Pubkey>() else {
            continue;
        };
        if stack.last().map(|frame| frame.program) != Some(program) {
            continue;
        }
        if outcome == "success" {
            stack.pop();
            if let Some(parent) = stack.last_mut() {
                parent.child = None;
            }
        } else if let Some(error_text) = outcome.strip_prefix("failed: ") {
            let frame = stack.pop().unwrap();
            let child = frame.child.filter(|(text, _, _)| text == error_text);
            let failed = child.as_ref().map_or(program, |(_, failed, _)| *failed);
            let guard = frame
                .guard
                .or_else(|| child.and_then(|(_, _, guard)| guard));
            if stack.is_empty() && program == instruction_program_id {
                // Do not retain an unrelated earlier top-level failure or a different code.
                let matches_error = result.custom_error.map_or(true, |code| {
                    error_text == format!("custom program error: {code:#x}")
                });
                if matches_error {
                    result.failed_program_id = Some(failed);
                    result.profit_guard_program_id = guard;
                }
            } else if let Some(parent) = stack.last_mut() {
                parent.child = Some((error_text.to_string(), failed, guard));
            }
        }
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    const TEST_PROGRAM: Pubkey = Pubkey::new_from_array([41; 32]);
    use {
        super::*,
        solana_account::{AccountSharedData, WritableAccount},
        solana_genesis_config::create_genesis_config,
        solana_instruction::{AccountMeta, Instruction},
        solana_keypair::Keypair,
        solana_signer::Signer,
        solana_transaction::Transaction,
    };

    fn token(authority: Pubkey, mint: Pubkey, amount: u64) -> AccountSharedData {
        let mut data = vec![0; 165];
        data[..32].copy_from_slice(mint.as_ref());
        data[32..64].copy_from_slice(authority.as_ref());
        data[64..72].copy_from_slice(&amount.to_le_bytes());
        AccountSharedData::from(solana_account::Account {
            lamports: amount.saturating_add(2_039_280),
            data,
            owner: solana_pubkey::pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"),
            executable: false,
            rent_epoch: 0,
        })
    }

    fn setup(
        snapshot_first: bool,
    ) -> (
        Bank,
        RuntimeTransaction<SanitizedTransaction>,
        Pubkey,
        Pubkey,
    ) {
        let payer = Keypair::new();
        let bank = Bank::new_for_tests(&create_genesis_config(1_000_000).0);
        bank.store_account(
            &payer.pubkey(),
            &AccountSharedData::new(1_000_000, 0, &solana_system_interface::program::id()),
        );
        let wsol = Pubkey::new_unique();
        let other = Pubkey::new_unique();
        bank.store_account(&wsol, &token(payer.pubkey(), NATIVE_MINT, 100_000));
        bank.store_account(&other, &token(Pubkey::new_unique(), NATIVE_MINT, 900_000));
        let mut accounts = vec![
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new(Pubkey::new_unique(), false),
        ];
        if !snapshot_first {
            accounts.extend((0..3).map(|_| AccountMeta::new(Pubkey::new_unique(), false)));
        }
        accounts.push(AccountMeta::new(wsol, false));
        accounts.push(AccountMeta::new(other, false));
        let instruction = Instruction {
            program_id: TEST_PROGRAM,
            accounts,
            data: vec![7; 8],
        };
        let tx = Transaction::new_signed_with_payer(
            &[instruction],
            Some(&payer.pubkey()),
            &[&payer],
            bank.last_blockhash(),
        );
        let tx = sanitize_transaction(&bank, tx.into()).unwrap();
        (bank, tx, wsol, other)
    }

    #[test]
    fn profit_handles_snapshot_first_and_legacy_swap_accounts_and_fees() {
        for snapshot_first in [true, false] {
            let (bank, tx, wsol, other) = setup(snapshot_first);
            assert!(
                VaultProfitSnapshot::capture_for_program(&bank, &tx, Pubkey::new_unique())
                    .is_none()
            );
            let before =
                VaultProfitSnapshot::capture_for_program(&bank, &tx, TEST_PROGRAM).unwrap();
            let mut post: Vec<_> = before
                .keys
                .iter()
                .map(|key| (*key, bank.get_account(key).unwrap_or_default()))
                .collect();
            *post.iter_mut().find(|(key, _)| *key == wsol).unwrap() =
                (wsol, token(before.payer, NATIVE_MINT, 130_000));
            *post.iter_mut().find(|(key, _)| *key == other).unwrap() =
                (other, token(Pubkey::new_unique(), NATIVE_MINT, 500_000));
            post.iter_mut()
                .find(|(key, _)| *key == before.payer)
                .unwrap()
                .1
                .set_lamports(995_000);
            assert_eq!(
                before.finish(&post),
                Some(VaultProfit {
                    wsol_lamports: 30_000,
                    net_lamports: 25_000
                })
            );
            post.retain(|(key, _)| *key != wsol);
            assert_eq!(before.finish(&post), None);
        }
    }

    #[test]
    fn profit_counts_multiple_wsol_accounts_once_and_ignores_other_mints() {
        let (bank, tx, wsol, other) = setup(true);
        bank.store_account(
            &other,
            &token(*tx.message().fee_payer(), NATIVE_MINT, 20_000),
        );
        let before = VaultProfitSnapshot::capture_for_program(&bank, &tx, TEST_PROGRAM).unwrap();
        let mut post: Vec<_> = before
            .keys
            .iter()
            .map(|key| (*key, bank.get_account(key).unwrap_or_default()))
            .collect();
        *post.iter_mut().find(|(key, _)| *key == wsol).unwrap() =
            (wsol, token(before.payer, NATIVE_MINT, 140_000));
        *post.iter_mut().find(|(key, _)| *key == other).unwrap() =
            (other, AccountSharedData::default());
        assert_eq!(
            before.finish(&post),
            Some(VaultProfit {
                wsol_lamports: 20_000,
                net_lamports: 20_000
            })
        );
        assert_eq!(
            owned_wsol_amount(
                &token(before.payer, Pubkey::new_unique(), 999),
                &before.payer
            ),
            None
        );
        let mut spoof = token(before.payer, NATIVE_MINT, 999);
        spoof.set_owner(Pubkey::new_unique());
        assert_eq!(owned_wsol_amount(&spoof, &before.payer), None);
    }

    #[test]
    fn provenance_reports_instruction_and_proven_guard_without_full_logs() {
        let (_, tx, _, _) = setup(true);
        let p = TEST_PROGRAM;
        let error = TransactionError::InstructionError(
            0,
            solana_instruction_error::InstructionError::Custom(6026),
        );
        let logs = vec![
            format!("Program {p} invoke [1]"),
            "Program log: PROFIT_GUARD_FAILURE".into(),
            format!("Program {p} failed: custom program error: 0x178a"),
        ];
        let proof = submit_failure_provenance(&error, &tx, &logs).unwrap();
        assert_eq!(proof.instruction_program_id, Some(p));
        assert_eq!(proof.instruction_discriminator, Some([7; 8]));
        assert_eq!(proof.instruction_index, Some(0));
        assert_eq!(proof.custom_error, Some(6026));
        assert_eq!(proof.failed_program_id, Some(p));
        assert_eq!(proof.profit_guard_program_id, Some(p));
        let unknown = submit_failure_provenance(&error, &tx, &[]).unwrap();
        assert_eq!(unknown.instruction_program_id, Some(p));
        assert_eq!(unknown.failed_program_id, None);
        assert_eq!(unknown.profit_guard_program_id, None);
        assert!(submit_failure_provenance(&TransactionError::AccountInUse, &tx, &logs).is_none());
    }

    #[test]
    fn provenance_handles_nested_failure_and_a_caught_cpi_with_different_outer_error() {
        let (_, tx, _, _) = setup(false);
        let outer = TEST_PROGRAM;
        let inner = Pubkey::new_unique();
        let error = TransactionError::InstructionError(
            0,
            solana_instruction_error::InstructionError::Custom(6026),
        );
        let mut logs = vec![
            format!("Program {outer} invoke [1]"),
            format!("Program {inner} invoke [2]"),
            format!("Program {inner} failed: custom program error: 0x178a"),
            format!("Program {outer} failed: custom program error: 0x178a"),
        ];
        assert_eq!(
            submit_failure_provenance(&error, &tx, &logs)
                .unwrap()
                .failed_program_id,
            Some(inner)
        );
        logs[2] = format!("Program {inner} failed: custom program error: 0x1");
        assert_eq!(
            submit_failure_provenance(&error, &tx, &logs)
                .unwrap()
                .failed_program_id,
            Some(outer)
        );
        logs.pop(); // Truncated before the outer failure: no proven propagated chain.
        assert_eq!(
            submit_failure_provenance(&error, &tx, &logs)
                .unwrap()
                .failed_program_id,
            None
        );
    }
}
